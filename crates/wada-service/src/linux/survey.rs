//! Enrollment is an administrator's binding to verified preparation and
//! boot records. Nothing sent over the socket selects a file or a device.
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wada_core::firewall::planner::{self, Loops, Plan, PrivateEsp};
use wada_core::firewall::{Device, Installation, KernelDisk, validate};
use wada_core::gpt::{self, strict};
use wada_core::guid::Guid;
use wada_core::host::linux;
use wada_core::scan::{Scan, Source, Usage, scan_disk};

use super::{PRIVATE, policy, registry::Identity};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    uid: u32,
    node: String,
    pub wwid: String,
    gpt_sha256: String,
    system: String,
    esp: String,
    dedicated: Vec<String>,
    private_guid: [u8; 16],
    private_sha256: String,
}

fn asset(path: &Path) -> Result<File> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    ensure!(m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.mode() & 0o077 == 0);
    Ok(f)
}

pub fn enroll(id: &str, uid: u32) -> Result<Enrollment> {
    let file = asset(&Path::new("/etc/wada/installations").join(id))?;
    ensure!(file.metadata()?.len() <= 16384);
    let config: Enrollment = serde_json::from_reader(file)?;
    ensure!(config.uid == uid);
    ensure!(policy::identifier(&config.wwid) && policy::identifier(&config.node));
    Ok(config)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Partition {
    pub slot: u32,
    pub guid: String,
    pub device: String,
    pub offset: u64,
    pub length: u64,
    pub writable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub wwid: String,
    pub disk: String,
    pub device: String,
    pub sequence: u64,
    pub gpt_sha256: String,
    pub geometry: [u64; 3],
    pub partitions: Vec<Partition>,
    pub esp: Identity,
    pub esp_sha256: String,
    pub private_guid: String,
    pub esp_slot: u32,
    pub metadata_sha256: [String; 2],
    pub rules: String,
}

// Include the entire logical PMBR, both headers and both complete arrays.
// Only use locations and lengths after strict::read has checked their bounds.
pub(super) fn fingerprint(
    source: &mut (impl Read + io::Seek),
    kernel: &KernelDisk,
) -> Result<String> {
    let l = kernel.geometry.logical;
    let mut hash = Sha256::new();
    hash.update(gpt::read_at(source, 0, l as usize)?);
    for offset in [l, kernel.geometry.bytes - l] {
        let h = gpt::read_at(source, offset, l as usize)?;
        let array = u64::from_le_bytes(h[72..80].try_into()?)
            .checked_mul(l)
            .context("array address")?;
        let count = u32::from_le_bytes(h[80..84].try_into()?);
        ensure!((128..=8192).contains(&count));
        hash.update(h);
        hash.update(gpt::read_at(source, array, count as usize * 128)?);
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) fn dev(n: u64) -> Device {
    Device {
        major: libc::major(n),
        minor: libc::minor(n),
    }
}

fn scan(file: &mut File, kernel: &KernelDisk, claimed: Option<&str>) -> Result<Scan> {
    // Only read this enrolled disk. T37 checks the host root separately.
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    let devnum_of = |path: &Path| {
        let m = fs::metadata(path).ok()?;
        m.file_type()
            .is_block_device()
            .then(|| dev(m.rdev()).to_string())
    };
    let running_system = linux::root_partitions(Path::new("/sys"), &mountinfo, devnum_of);
    // The root's own disk is not scanned here: the firewall accepts a root
    // on another disk from its sysfs chain alone (T37).
    let root = linux::root_stack(Path::new("/sys"), &mountinfo, devnum_of);
    let mounts = linux::parse_mountinfo(&mountinfo);
    let mut disk = scan_disk(file, kernel.path.clone(), &[kernel.geometry.logical]);
    disk.size = Some(kernel.geometry.bytes);
    for p in &mut disk.partitions {
        let k = kernel
            .partitions
            .iter()
            .find(|k| k.number == p.number)
            .context("partition missing")?;
        let sys = Path::new("/sys/dev/block")
            .join(k.device.to_string())
            .canonicalize()?;
        let path = Path::new("/dev").join(sys.file_name().context("partition node")?);
        let meta = fs::symlink_metadata(&path)?;
        ensure!(meta.file_type().is_block_device() && dev(meta.rdev()) == k.device);
        p.path = Some(path.display().to_string());
        if let Some(points) = mounts.get(&k.device.to_string()) {
            p.in_use
                .extend(points.iter().map(|at| Usage::Mounted { at: at.clone() }));
        }
        for entry in fs::read_dir(sys.join("holders"))? {
            let holder = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid holder"))?;
            if Some(holder.as_str()) == claimed {
                continue;
            }
            p.in_use.push(Usage::HeldBy { device: holder });
        }
    }
    Ok(Scan {
        disks: vec![disk],
        source: Source::Host {
            running_system,
            root,
        },
    })
}

pub struct Survey {
    pub summary: Summary,
    pub plan: Plan,
    pub layout: wada_core::firewall::ValidatedLayout,
    pub private: PrivateEsp,
    // Keep both identities pinned through the final check and staging.
    _source: File,
    _esp: File,
}

pub fn survey(config: &Enrollment, id: &str, session: &str) -> Result<Survey> {
    inspect(config, id, session, None)
}

pub fn revalidate(record: &super::Record, holder: &str) -> Result<()> {
    let c = &record.consent;
    ensure!(c.digest()? == record.digest);
    let config = enroll(&c.enrollment, c.caller.uid)?;
    let fresh = inspect(&config, &c.enrollment, &c.id, Some(holder))?;
    ensure!(fresh.summary == c.plan, "drift under claim");
    Ok(())
}

fn inspect(config: &Enrollment, id: &str, session: &str, claimed: Option<&str>) -> Result<Survey> {
    let sys = Path::new("/sys/block").join(&config.node);
    let wwid = || -> Result<String> {
        let path = if sys.join("wwid").try_exists()? {
            "wwid"
        } else {
            "device/wwid"
        };
        Ok(fs::read_to_string(sys.join(path))?.trim().to_owned())
    };
    let sequence =
        || -> Result<u64> { Ok(fs::read_to_string(sys.join("diskseq"))?.trim().parse()?) };
    ensure!(wwid()? == config.wwid);
    let seq = sequence()?;
    let kernel = linux::kernel_disk(&sys)?;
    ensure!(fs::read_dir(sys.join("slaves"))?.next().is_none());
    ensure!(fs::read_dir(sys.join("holders"))?.next().is_none());
    let mut source = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&kernel.path)?;
    let meta = source.metadata()?;
    ensure!(meta.file_type().is_block_device() && dev(meta.rdev()) == kernel.device);
    let table = strict::read(&mut source, kernel.geometry)?;
    let gpt_sha256 = fingerprint(&mut source, &kernel)?;
    ensure!(
        gpt_sha256 == config.gpt_sha256,
        "enrollment no longer matches GPT"
    );
    let find = |s: &String| {
        table
            .partitions
            .iter()
            .find(|p| p.unique_guid.to_string() == *s)
            .context("unenrolled GUID")
    };
    let slot = find(&config.esp)?.number;
    let installation = Installation {
        esp: find(&config.esp)?.unique_guid,
        system: find(&config.system)?.unique_guid,
        dedicated: config
            .dedicated
            .iter()
            .map(|s| Ok(find(s)?.unique_guid))
            .collect::<Result<_>>()?,
        source: table,
    };
    let scan = scan(&mut source, &kernel, claimed)?;
    let layout = validate(&mut source, &kernel, &scan, &installation)?;
    let mut guests = installation.dedicated.clone();
    guests.push(installation.system);
    let private = PrivateEsp {
        slot,
        guid: Guid::from_bytes(config.private_guid),
    };
    // Symbolic numbers only. Activation re-plans with verified actual bindings.
    let symbolic = |minor| Device { major: 7, minor };
    let plan = planner::plan(
        &layout,
        &guests,
        private,
        Loops {
            primary: symbolic(1_000_000),
            esp: symbolic(1_000_001),
            backup: symbolic(1_000_002),
        },
    )?;
    let mut partitions = Vec::new();
    for p in &layout.table().partitions {
        let k = kernel
            .partitions
            .iter()
            .find(|k| k.number == p.number)
            .context("slot")?;
        partitions.push(Partition {
            slot: p.number,
            guid: p.unique_guid.to_string(),
            device: k.device.to_string(),
            offset: k.offset_bytes,
            length: k.size_bytes,
            writable: guests.contains(&p.unique_guid),
        });
    }
    let real = partitions
        .iter()
        .find(|p| p.slot == slot)
        .context("ESP slot")?;
    let esp = asset(&Path::new(PRIVATE).join(format!("{id}.esp")))?;
    let m = esp.metadata()?;
    ensure!(m.len() == real.length && m.mode() & 0o700 == 0o600);
    let mut hash = Sha256::new();
    io::copy(&mut (&esp).take(m.len()), &mut hash)?;
    let esp_sha256 = format!("{:x}", hash.finalize());
    ensure!(esp_sha256 == config.private_sha256, "private ESP changed");
    let rules = policy::rules(&config.wwid, session, &partitions)?;
    let g = kernel.geometry;
    let summary = Summary {
        wwid: config.wwid.clone(),
        disk: layout.table().disk_guid.to_string(),
        device: kernel.device.to_string(),
        sequence: seq,
        gpt_sha256,
        geometry: [g.bytes, g.logical, g.physical],
        partitions,
        esp: Identity {
            device: m.dev(),
            inode: m.ino(),
            length: m.len(),
        },
        esp_sha256,
        private_guid: private.guid.to_string(),
        esp_slot: slot,
        metadata_sha256: [plan.primary(), plan.backup()]
            .map(|b| format!("{:x}", Sha256::digest(b))),
        rules,
    };
    if claimed.is_some() {
        policy::guarded(&summary, session)?;
    } else {
        policy::preflight(&summary)?;
    }
    ensure!(
        wwid()? == config.wwid
            && sequence()? == seq
            && fingerprint(&mut source, &kernel)? == summary.gpt_sha256
    );
    Ok(Survey {
        summary,
        plan,
        layout,
        private,
        _source: source,
        _esp: esp,
    })
}
