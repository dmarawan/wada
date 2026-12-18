//! One atomic snapshot and one persistent lock inode per hardware WWID.
//! A crash can leave the previous snapshot or the next one. Neither
//! permits another launch until release is durable.
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Consent, auth};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    boot: String,
    pid: i32,
    ticks: u64,
}

impl Owner {
    fn current() -> Result<Self> {
        let pid = std::process::id().try_into()?;
        Ok(Self {
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .to_owned(),
            pid,
            ticks: auth::start_ticks(pid)?,
        })
    }

    fn alive(&self) -> Result<bool> {
        Ok(self.boot == Self::current()?.boot
            && auth::start_ticks(self.pid).ok() == Some(self.ticks))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Intent,
    Suppressed,
    PrimaryCreated,
    Staged,
    Binding,
    Inactive,
    Claimed,
    Verified,
    Starting,
    Paused,
    Running,
    Stopping,
    Releasing,
    Released,
    Quarantined,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub device: u64,
    pub inode: u64,
    pub length: u64,
}

impl From<wada_core::firewall::private::FileIdentity> for Identity {
    fn from(id: wada_core::firewall::private::FileIdentity) -> Self {
        Self {
            device: id.device,
            inode: id.inode,
            length: id.len,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Record {
    pub owner: Owner,
    pub consent: Consent,
    pub digest: String,
    pub phase: Phase,
    pub primary: Option<Identity>,
    pub backup: Option<Identity>,
    #[serde(default)]
    pub resources: super::mapping::Resources,
    #[serde(default)]
    pub generation: Option<String>,
}

impl Record {
    pub fn intent(consent: Consent) -> Result<Self> {
        Ok(Self {
            owner: Owner::current()?,
            digest: consent.digest()?,
            consent,
            phase: Phase::Intent,
            primary: None,
            backup: None,
            resources: Default::default(),
            generation: None,
        })
    }
}

pub struct Lock {
    _file: File,
    path: PathBuf,
}

fn key(wwid: &str) -> String {
    format!("{:x}", Sha256::digest(wwid))
}

pub fn sync_dir(path: &Path) -> Result<()> {
    Ok(File::open(path)?.sync_all()?)
}

pub fn write_atomic(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let dir = path.parent().context("missing parent")?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
    }
    sync_dir(dir)
}

fn read(path: &Path) -> Result<Record> {
    let record: Record = serde_json::from_reader(
        File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?,
    )?;
    ensure!(
        record.digest == record.consent.digest()?,
        "corrupt registry digest"
    );
    ensure!(
        path.file_stem().context("registry key")?.to_str()
            == Some(key(&record.consent.plan.wwid).as_str()),
        "misplaced registry record"
    );
    Ok(record)
}

impl Lock {
    fn acquire(dir: &Path, wwid: &str) -> Result<Self> {
        let base = dir.join(key(wwid));
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(base.with_extension("lock"))?;
        // SAFETY: file stays open for the lifetime of the reservation.
        ensure!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "disk already reserved"
        );
        Ok(Self {
            _file: file,
            path: base.with_extension("json"),
        })
    }

    pub fn reserve(dir: &Path, wwid: &str) -> Result<Self> {
        let lock = Self::acquire(dir, wwid)?;
        if lock.path.try_exists()? {
            ensure!(
                read(&lock.path)?.phase == Phase::Released,
                "disk needs recovery"
            );
        }
        Ok(lock)
    }

    pub fn previous(&self, enrollment: &str) -> Result<Option<String>> {
        if !self.path.try_exists()? {
            return Ok(None);
        }
        let last = read(&self.path)?;
        ensure!(last.phase == Phase::Released);
        Ok(last
            .generation
            .filter(|_| last.consent.enrollment == enrollment))
    }

    pub fn save(&self, record: &Record) -> Result<()> {
        ensure!(
            self.path.file_stem().and_then(|s| s.to_str())
                == Some(key(&record.consent.plan.wwid).as_str())
        );
        write_atomic(&self.path, &serde_json::to_vec(record)?, true)
    }

    pub fn transition(&self, record: &mut Record, phase: Phase) -> Result<()> {
        use Phase::*;
        ensure!(
            matches!(
                (record.phase, phase),
                (Intent, Suppressed)
                    | (Suppressed, PrimaryCreated)
                    | (PrimaryCreated, Staged)
                    | (Staged, Binding)
                    | (Binding, Inactive)
                    | (Inactive, Claimed)
                    | (Claimed, Verified)
                    | (Verified, Starting)
                    | (Starting, Paused)
                    | (Paused, Running)
                    | (Running, Stopping)
                    | (Stopping, Releasing)
                    | (Releasing, Released)
            ),
            "invalid registry transition"
        );
        record.phase = phase;
        self.save(record)
    }
}

pub fn records(dir: &Path) -> Result<Vec<Record>> {
    let mut records = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|s| s == "json") {
            records.push(read(&path)?);
        }
    }
    Ok(records)
}

pub fn reconcile(dir: &Path) -> Result<()> {
    for prior in records(dir)? {
        if matches!(prior.phase, Phase::Released | Phase::Quarantined) {
            continue;
        }
        let lock = Lock::acquire(dir, &prior.consent.plan.wwid)?;
        let mut record = read(&lock.path)?;
        if record.phase != Phase::Released {
            ensure!(!record.owner.alive()?, "session owner still alive");
            // Never replay a map, undo a rule, or unlink an inode on a
            // guess. Keep the evidence even if the boot ID changed.
            record.phase = Phase::Quarantined;
            lock.save(&record)?;
        }
    }
    Ok(())
}
