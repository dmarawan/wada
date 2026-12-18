//! The root-only record of a Linux preparation, `/var/lib/wada/prepare-linux.json`.
//! It is saved before each change, so it always covers every change made.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::files::{self, at};
use super::{Change, Generator, Plan, graphics, hyperv, initramfs, services};

pub const DIR: &str = "/var/lib/wada";
pub const PATH: &str = "/var/lib/wada/prepare-linux.json";
const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub version: u32,
    /// Wada created `/var/lib/wada` for this journal; undo removes it if empty.
    pub created_dir: bool,
    /// Rerun after undo when set.
    pub generator: Option<Generator>,
    /// `systemctl daemon-reload` after undo.
    pub daemon_reload: bool,
    /// In the order made. Undo reverses them from the end.
    pub changes: Vec<Change>,
    /// Commands that finished during the apply.
    pub ran: Vec<String>,
}

impl Journal {
    pub fn new(plan: &Plan, created_dir: bool) -> Self {
        Self {
            version: VERSION,
            created_dir,
            generator: plan.generator,
            daemon_reload: plan.daemon_reload,
            changes: vec![],
            ran: vec![],
        }
    }

    pub fn commands(&self, root: &Path) -> Vec<&'static [&'static str]> {
        Plan {
            generator: self.generator,
            daemon_reload: self.daemon_reload,
            ..Plan::default()
        }
        .commands(root)
    }

    // Undo deletes and rewrites files from this record, so it may only name
    // the files Wada itself writes, with contents matching their hashes.
    fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "unknown journal version");
        let mut seen = vec![];
        for change in &self.changes {
            match change {
                Change::File {
                    path,
                    contents,
                    sha256,
                    ..
                } => {
                    ensure!(
                        initramfs::is_dropin(path)
                            || services::is_dropin(path)
                            || graphics::is_wadas(path)
                            || hyperv::is_wadas(path),
                        "the journal names {path}, which Wada never writes"
                    );
                    ensure!(files::sha256(contents.as_bytes()) == *sha256);
                    seen.push(path.as_str());
                }
                Change::Fstab {
                    before,
                    before_sha256,
                    after,
                    after_sha256,
                } => {
                    ensure!(files::sha256(before.as_bytes()) == *before_sha256);
                    ensure!(files::sha256(after.as_bytes()) == *after_sha256);
                    seen.push("/etc/fstab");
                }
            }
        }
        let count = seen.len();
        seen.sort_unstable();
        seen.dedup();
        ensure!(seen.len() == count, "the journal names a file twice");
        Ok(())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let journal: Self = serde_json::from_slice(bytes)?;
        journal.validate()?;
        Ok(journal)
    }
}

/// Whether a journal exists. Fails with `PermissionDenied` for a normal user.
pub fn exists(root: &Path) -> io::Result<bool> {
    let path = at(root, PATH).map_err(io::Error::other)?;
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn load(root: &Path) -> Result<Option<Journal>> {
    files::read_optional(&at(root, PATH)?)?
        .map(|bytes| Journal::decode(&bytes).with_context(|| format!("{PATH} is damaged")))
        .transpose()
}

pub fn save(root: &Path, journal: &Journal) -> Result<()> {
    files::put(root, PATH, &serde_json::to_vec_pretty(journal)?, 0o600)
}

pub fn delete(root: &Path, created_dir: bool) -> Result<()> {
    files::delete(root, PATH)?;
    if created_dir {
        let dir = at(root, DIR)?;
        match fs::remove_dir(&dir) {
            Ok(()) => files::sync_dir(dir.parent().context("no parent")?)?,
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {}
            Err(e) => return Err(e).context("removing /var/lib/wada"),
        }
    }
    Ok(())
}

/// Held while applying or undoing, so two runs never interleave.
pub struct Lock {
    _dir: File,
    pub created: bool,
}

pub fn lock(root: &Path, create: bool) -> Result<Lock> {
    let dir = at(root, DIR)?;
    let mut created = false;
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
                files::sync_dir(dir.parent().context("no parent")?)?;
                created = true;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating {DIR}")),
        }
    }
    let meta = fs::symlink_metadata(&dir).with_context(|| format!("opening {DIR}"))?;
    ensure!(meta.is_dir(), "{DIR} is not a directory");
    ensure!(
        meta.permissions().mode() & 0o022 == 0,
        "{DIR} is writable by other users. Fix its permissions first"
    );
    let file = File::open(&dir)?;
    // Tests run in threads, and a test that spawns a process forks them
    // all: the child shares this descriptor until it execs, so a lock just
    // dropped can still be held for a moment. wada prepare itself has one
    // thread, and spawn returns only after the child has exec'd.
    let attempts = if cfg!(test) { 200 } else { 1 };
    for attempt in 1..=attempts {
        // SAFETY: flock on a descriptor this function owns, without blocking.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err).context("locking /var/lib/wada");
        }
        if attempt == attempts {
            bail!("another wada prepare is running");
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(Lock {
        _dir: file,
        created,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn sample() -> Journal {
        let contents = "[Unit]\nConditionVirtualization=no\n";
        Journal {
            version: VERSION,
            created_dir: true,
            generator: Some(Generator::Mkinitcpio),
            daemon_reload: true,
            changes: vec![
                Change::File {
                    path: "/etc/systemd/system/tlp.service.d/90-wada.conf".into(),
                    contents: contents.into(),
                    sha256: files::sha256(contents.as_bytes()),
                    created_dir: true,
                },
                Change::Fstab {
                    before: "a\n".into(),
                    before_sha256: files::sha256(b"a\n"),
                    after: "b\n".into(),
                    after_sha256: files::sha256(b"b\n"),
                },
            ],
            ran: vec!["systemctl daemon-reload".into()],
        }
    }

    #[test]
    fn round_trip_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("var/lib")).unwrap();
        assert!(!exists(root).unwrap());
        assert_eq!(load(root).unwrap(), None);
        let lock = lock(root, true).unwrap();
        assert!(lock.created);
        save(root, &sample()).unwrap();
        assert!(exists(root).unwrap());
        assert_eq!(load(root).unwrap(), Some(sample()));
        let meta = fs::metadata(root.join("var/lib/wada/prepare-linux.json")).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        let meta = fs::metadata(root.join("var/lib/wada")).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);
        // A second run is locked out while the first holds the lock.
        let err = super::lock(root, true).err().unwrap();
        assert!(err.to_string().contains("another wada prepare"));
        drop(lock);
        assert!(!super::lock(root, true).unwrap().created);
        delete(root, true).unwrap();
        assert!(!root.join("var/lib/wada").exists());
    }

    #[test]
    fn refuses_journals_naming_other_files_or_bad_hashes() {
        let mut journal = sample();
        let Change::File { path, .. } = &mut journal.changes[0] else {
            unreachable!()
        };
        *path = "/etc/shadow".into();
        let err = Journal::decode(&serde_json::to_vec(&journal).unwrap()).unwrap_err();
        assert!(err.to_string().contains("never writes"));

        let mut journal = sample();
        let Change::Fstab { after, .. } = &mut journal.changes[1] else {
            unreachable!()
        };
        *after = "c\n".into();
        assert!(Journal::decode(&serde_json::to_vec(&journal).unwrap()).is_err());

        let mut journal = sample();
        journal.changes.push(journal.changes[0].clone());
        assert!(Journal::decode(&serde_json::to_vec(&journal).unwrap()).is_err());

        let mut value = serde_json::to_value(sample()).unwrap();
        value["extra"] = 1.into();
        assert!(Journal::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(Journal::decode(b"{").is_err());
    }
}
