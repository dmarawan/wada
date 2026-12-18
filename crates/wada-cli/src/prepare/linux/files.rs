//! File operations inside the prepared system's root. Paths are absolute
//! inside that system (`/etc/fstab`) and are joined to the root here.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

use super::Change;

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `path` (absolute inside the system) under `root`. Refuses `..` and
/// relative paths, so a joined path never leaves the root by name.
pub fn at(root: &Path, path: &str) -> Result<PathBuf> {
    let path = Path::new(path);
    ensure!(
        path.is_absolute()
            && path
                .components()
                .skip(1)
                .all(|c| matches!(c, Component::Normal(_))),
        "{} is not a plain absolute path",
        path.display()
    );
    Ok(root.join(path.strip_prefix("/")?))
}

/// Reads a file if it exists. Missing is `None`, any other error fails.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Plans a new Wada file. Nothing when the file already holds exactly these
/// contents; a refusal when anything else is there.
pub fn plan(root: &Path, path: &str, contents: &str) -> Result<Option<Change>> {
    let full = at(root, path)?;
    let dir = full.parent().context("file without a directory")?;
    match fs::symlink_metadata(&full) {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_file() && fs::read(&full)? == contents.as_bytes(),
                "{path} exists and was not written by Wada (or was changed). Review or remove it, then retry"
            );
            return Ok(None);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("checking {path}")),
    }
    let created_dir = match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => false,
        Ok(_) => bail!("{} is not a directory", dir.display()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = dir.parent().context("directory without a parent")?;
            ensure!(
                fs::symlink_metadata(parent).is_ok_and(|m| m.is_dir()),
                "{} is missing. Is this the right system?",
                parent.display()
            );
            true
        }
        Err(e) => return Err(e).with_context(|| format!("checking {}", dir.display())),
    };
    Ok(Some(Change::File {
        path: path.to_owned(),
        contents: contents.to_owned(),
        sha256: sha256(contents.as_bytes()),
        created_dir,
    }))
}

/// Two new files in one missing directory: only the first creates it, and
/// undo, which runs from the end, leaves its removal to that first one.
pub fn share_dirs(changes: &mut [Change]) {
    let mut created: Vec<String> = vec![];
    for change in changes {
        if let Change::File {
            path, created_dir, ..
        } = change
            && *created_dir
        {
            let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or_default();
            if created.iter().any(|d| d == dir) {
                *created_dir = false;
            } else {
                created.push(dir.to_owned());
            }
        }
    }
}

pub fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("syncing {}", dir.display()))
}

// The real directory must still be inside the real root, so a symlinked
// directory cannot carry a write elsewhere.
fn inside(root: &Path, dir: &Path) -> Result<()> {
    let real = dir.canonicalize()?;
    ensure!(
        real.starts_with(root.canonicalize()?),
        "{} leads outside the system root",
        dir.display()
    );
    Ok(())
}

fn temp_name(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!(".{name}.wada-tmp"))
}

// A complete temporary file, synced, so a crash leaves either nothing or all
// of it under the final name.
fn write_temp(path: &Path, bytes: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<PathBuf> {
    let temp = temp_name(path);
    if fs::symlink_metadata(&temp).is_ok_and(|m| m.is_file()) {
        fs::remove_file(&temp)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)
        .with_context(|| format!("creating {}", temp.display()))?;
    if let Some((uid, gid)) = owner {
        fchown(&file, Some(uid), Some(gid))?;
    }
    // The umask may have narrowed the mode given at creation.
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(temp)
}

/// Creates a new file atomically, never replacing anything.
pub fn create(root: &Path, path: &str, contents: &[u8], created_dir: bool) -> Result<()> {
    let full = at(root, path)?;
    let dir = full.parent().context("file without a directory")?;
    if created_dir {
        match fs::DirBuilder::new().mode(0o755).create(dir) {
            Ok(()) => sync_dir(dir.parent().context("directory without a parent")?)?,
            Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
        }
    }
    inside(root, dir)?;
    let temp = write_temp(&full, contents, 0o644, None)?;
    // A hard link never replaces an existing file, unlike rename.
    let linked = fs::hard_link(&temp, &full).with_context(|| format!("creating {path}"));
    fs::remove_file(&temp)?;
    linked?;
    sync_dir(dir)
}

/// Writes a file atomically with `mode`, replacing any earlier version.
pub fn put(root: &Path, path: &str, contents: &[u8], mode: u32) -> Result<()> {
    let full = at(root, path)?;
    let dir = full.parent().context("file without a directory")?;
    inside(root, dir)?;
    let temp = write_temp(&full, contents, mode, None)?;
    fs::rename(&temp, &full).with_context(|| format!("writing {path}"))?;
    sync_dir(dir)
}

/// Removes a file Wada owns outright, such as its journal.
pub fn delete(root: &Path, path: &str) -> Result<()> {
    let full = at(root, path)?;
    let dir = full.parent().context("file without a directory")?;
    inside(root, dir)?;
    fs::remove_file(&full).with_context(|| format!("removing {path}"))?;
    sync_dir(dir)
}

/// Replaces an existing file atomically, keeping its mode and owner.
pub fn replace(root: &Path, path: &str, contents: &[u8]) -> Result<()> {
    let full = at(root, path)?;
    let dir = full.parent().context("file without a directory")?;
    inside(root, dir)?;
    let meta = fs::symlink_metadata(&full)?;
    ensure!(meta.is_file(), "{path} is not a regular file");
    let temp = write_temp(
        &full,
        contents,
        meta.mode() & 0o7777,
        Some((meta.uid(), meta.gid())),
    )?;
    fs::rename(&temp, &full).with_context(|| format!("replacing {path}"))?;
    sync_dir(dir)
}

/// Fine to remove: absent (an interrupted apply never wrote it), or a regular
/// file whose contents still hash to what Wada wrote.
pub fn check_removable(root: &Path, path: &str, sha: &str) -> Result<()> {
    let full = at(root, path)?;
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("checking {path}")),
        Ok(meta) => {
            ensure!(
                meta.is_file() && sha256(&fs::read(&full)?) == sha,
                "{path} changed after Wada wrote it. Compare it with the journal and fix it by hand"
            );
            Ok(())
        }
    }
}

/// Removes the temporary file an interrupted write may have left behind.
pub fn clean_temp(root: &Path, path: &str) -> Result<()> {
    let temp = temp_name(&at(root, path)?);
    if fs::symlink_metadata(&temp).is_ok_and(|m| m.is_file()) {
        fs::remove_file(&temp).with_context(|| format!("removing {}", temp.display()))?;
    }
    Ok(())
}

/// Removes a Wada file, and its directory when Wada created that and it is
/// empty again. A directory that now holds someone else's files stays.
pub fn remove(root: &Path, path: &str, sha: &str, created_dir: bool) -> Result<()> {
    check_removable(root, path, sha)?;
    let full = at(root, path)?;
    let dir = full.parent().context("file without a directory")?;
    if fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    inside(root, dir)?;
    clean_temp(root, path)?;
    if fs::symlink_metadata(&full).is_ok() {
        fs::remove_file(&full).with_context(|| format!("removing {path}"))?;
    }
    sync_dir(dir)?;
    if created_dir {
        match fs::remove_dir(dir) {
            Ok(()) => sync_dir(dir.parent().context("directory without a parent")?)?,
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", dir.display())),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_stay_under_the_root() {
        let root = Path::new("/tmp/fake");
        assert_eq!(at(root, "/etc/fstab").unwrap(), root.join("etc/fstab"));
        assert!(at(root, "etc/fstab").is_err());
        assert!(at(root, "/etc/../../x").is_err());
    }

    #[test]
    fn plan_skips_identical_and_refuses_foreign() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc")).unwrap();
        let change = plan(root, "/etc/x.d/a.conf", "A\n").unwrap().unwrap();
        assert!(matches!(
            &change,
            Change::File {
                created_dir: true,
                ..
            }
        ));
        fs::create_dir(root.join("etc/x.d")).unwrap();
        assert!(matches!(
            plan(root, "/etc/x.d/a.conf", "A\n").unwrap(),
            Some(Change::File {
                created_dir: false,
                ..
            })
        ));
        fs::write(root.join("etc/x.d/a.conf"), "A\n").unwrap();
        assert_eq!(plan(root, "/etc/x.d/a.conf", "A\n").unwrap(), None);
        fs::write(root.join("etc/x.d/a.conf"), "B\n").unwrap();
        let err = plan(root, "/etc/x.d/a.conf", "A\n").unwrap_err();
        assert!(err.to_string().contains("not written by Wada"));
        assert!(plan(root, "/var/x.d/a.conf", "A\n").is_err());
    }

    #[test]
    fn create_never_replaces_and_remove_keeps_foreign_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc")).unwrap();
        create(root, "/etc/d/w.conf", b"W\n", true).unwrap();
        assert_eq!(fs::read(root.join("etc/d/w.conf")).unwrap(), b"W\n");
        assert!(create(root, "/etc/d/w.conf", b"X\n", false).is_err());
        assert_eq!(fs::read(root.join("etc/d/w.conf")).unwrap(), b"W\n");
        assert!(!root.join("etc/d/.w.conf.wada-tmp").exists());
        fs::write(root.join("etc/d/user.conf"), "U").unwrap();
        remove(root, "/etc/d/w.conf", &sha256(b"W\n"), true).unwrap();
        assert!(root.join("etc/d/user.conf").exists());
        assert!(!root.join("etc/d/w.conf").exists());
        // Removing what is already gone is fine; a changed file is not.
        remove(root, "/etc/d/w.conf", &sha256(b"W\n"), true).unwrap();
        fs::write(root.join("etc/d/w.conf"), "changed").unwrap();
        assert!(remove(root, "/etc/d/w.conf", &sha256(b"W\n"), true).is_err());
        assert!(root.join("etc/d/w.conf").exists());
    }
}
