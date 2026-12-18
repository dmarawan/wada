//! Read-only input to the partition firewall. A validated snapshot is not a
//! launch authorization. The supervisor must repeat these checks under claim.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Seek};

use thiserror::Error;

use crate::gpt::strict::{self, Geometry};
use crate::gpt::{GptError, GptPartition, GptTable, read_at};
use crate::guid::{Guid, types};
use crate::ntfs::{WindowsState, windows_state};
use crate::probe::{Filesystem, PROBE_LEN, probe};
use crate::scan::{DiskScan, Layer, Scan, Source, TableKind, Usage};

pub mod esp;
pub mod planner;
#[cfg(target_os = "linux")]
pub mod prepared;
#[cfg(target_os = "linux")]
pub mod private;
pub mod vmdk;

/// Kernel device number. No paths or free-form target strings enter a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Device {
    pub major: u32,
    pub minor: u32,
}

impl Device {
    // Linux dev_t has 12 major and 20 minor bits. Reject truncation and
    // aliases before formatting a device number for device-mapper.
    fn valid(self) -> bool {
        (1..4096).contains(&self.major) && self.minor < 1 << 20
    }
}

impl fmt::Display for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}

#[derive(Debug, Clone)]
pub struct KernelPartition {
    pub number: u32,
    pub device: Device,
    pub offset_bytes: u64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct KernelDisk {
    pub path: String,
    pub device: Device,
    pub geometry: Geometry,
    /// Direct children of this device, including those the VM will never see.
    pub partitions: Vec<KernelPartition>,
}

/// Identities from the caller's verified native preparation and boot records.
/// Dedicated MSR/recovery volumes require independent attribution. Their type
/// or proximity to the system volume is never enough.
#[derive(Debug, Clone)]
pub struct Installation {
    /// Recorded at selection time. Bind the GUIDs to slots, ranges, types
    /// and flags even if a rescan sees the same IDs after repartitioning.
    pub source: GptTable,
    pub system: Guid,
    pub esp: Guid,
    pub dedicated: Vec<Guid>,
}

#[derive(Debug, Error)]
pub enum Rejection {
    #[error(transparent)]
    Gpt(#[from] GptError),
    #[error("the kernel and GPT partition sets or devices disagree")]
    Kernel,
    #[error("kernel extent differs for partition {0}")]
    Extent(u32),
    #[error("the scan is incomplete or stale")]
    StaleScan,
    #[error("the running system is unknown or stacked")]
    Root,
    #[error("the installation does not identify this disk, ESP and guest partitions")]
    Identity,
    #[error("unsupported or ambiguous storage on partition {0}")]
    Unsupported(u32),
    #[error("partition {0} is in use")]
    Busy(u32),
    #[error("cannot establish a single clean Windows installation (partition {0})")]
    Windows(u32),
    #[error("cannot read partition {0}: {1}")]
    Probe(u32, std::io::Error),
}

#[derive(Debug)]
pub struct ValidatedLayout {
    kernel: KernelDisk,
    installation: Installation,
}

impl ValidatedLayout {
    pub fn kernel(&self) -> &KernelDisk {
        &self.kernel
    }
    pub fn table(&self) -> &GptTable {
        &self.installation.source
    }
    pub fn installation(&self) -> &Installation {
        &self.installation
    }
}

/// Compare *all* slots by number, never by enumeration order. Treat the
/// supplied table as untrusted so callers can also use this on diagnostic data.
pub fn check_extents(table: &GptTable, kernel: &KernelDisk) -> Result<(), Rejection> {
    kernel.geometry.validate()?;
    let sector = table.sector_size;
    if !kernel.device.valid()
        || kernel.geometry.logical != sector
        || table.partitions.len() != kernel.partitions.len()
    {
        return Err(Rejection::Kernel);
    }
    let mut devices = HashSet::from([kernel.device]);
    let mut slots = HashMap::new();
    for p in &kernel.partitions {
        if !p.device.valid()
            || p.number == 0
            || slots.insert(p.number, p).is_some()
            || !devices.insert(p.device)
        {
            return Err(Rejection::Kernel);
        }
    }
    for p in &table.partitions {
        let k = slots.remove(&p.number).ok_or(Rejection::Kernel)?;
        if p.first_lba > p.last_lba
            || p.last_lba >= kernel.geometry.bytes / sector
            || p.offset(sector) != k.offset_bytes
            || p.size(sector) != k.size_bytes
        {
            return Err(Rejection::Extent(p.number));
        }
    }
    Ok(())
}

fn scanned_disk<'a>(scan: &'a Scan, path: &str) -> Result<&'a DiskScan, Rejection> {
    let mut disks = scan.disks.iter().filter(|d| d.path == path);
    let disk = disks.next().ok_or(Rejection::StaleScan)?;
    if disks.next().is_some() || disk.table != TableKind::Gpt || disk.error.is_some() {
        return Err(Rejection::StaleScan);
    }
    Ok(disk)
}

/// Accept the running system only when Wada can name the one partition it
/// lives on and every device in between: `/` mounted from the partition
/// itself, or from a single LUKS mapping of it (T37). LVM, RAID, several
/// partitions or any other layer stay refused, since part of them could be
/// on the guest's disk without Wada seeing it.
fn check_root(scan: &Scan, kernel: &KernelDisk) -> Result<(), Rejection> {
    let Source::Host {
        running_system,
        root,
    } = &scan.source
    else {
        return Ok(());
    };
    let ([leaf], Some(stack)) = (running_system.as_slice(), root) else {
        return Err(Rejection::Root);
    };
    if stack.partition != *leaf || !matches!(stack.fstype.as_str(), "ext4" | "xfs" | "btrfs") {
        return Err(Rejection::Root);
    }
    let mapping = match stack.layers.as_slice() {
        [] => None,
        [Layer::Luks { device }] => Some(device),
        _ => return Err(Rejection::Root),
    };
    // On another disk, the whole chain is off the guest's disk: sysfs has
    // shown it is a single chain, so nothing of it can reach this disk.
    if stack.disk_device != kernel.device.to_string() {
        return Ok(());
    }
    // On this disk, the scan of its partitions must agree with sysfs.
    if leaf.disk != kernel.path {
        return Err(Rejection::Root);
    }
    let disk = scanned_disk(scan, &leaf.disk)?;
    let part = disk
        .partitions
        .iter()
        .find(|p| p.number == leaf.number)
        .ok_or(Rejection::Root)?;
    let agrees = match mapping {
        None => {
            matches!(
                part.filesystem,
                Filesystem::Ext | Filesystem::Xfs | Filesystem::Btrfs
            ) && part
                .in_use
                .iter()
                .any(|u| matches!(u, Usage::Mounted { at } if at == "/"))
                && !part
                    .in_use
                    .iter()
                    .any(|u| matches!(u, Usage::HeldBy { .. }))
        }
        Some(mapping) => {
            part.filesystem == Filesystem::Luks
                && part.in_use
                    == [Usage::HeldBy {
                        device: mapping.clone(),
                    }]
        }
    };
    if !agrees {
        return Err(Rejection::Root);
    }
    Ok(())
}

/// Read the specified disk, compare it with its kernel and scan snapshots,
/// and establish the set eligible for later approval. For image-only callers,
/// supply equivalent synthetic kernel extents and a Source::Images scan.
pub fn validate<R: Read + Seek>(
    reader: &mut R,
    kernel: &KernelDisk,
    scan: &Scan,
    installation: &Installation,
) -> Result<ValidatedLayout, Rejection> {
    let table = strict::read(reader, kernel.geometry)?;
    check_extents(&table, kernel)?;
    check_root(scan, kernel)?;
    let disk = scanned_disk(scan, &kernel.path)?;
    if disk.size != Some(kernel.geometry.bytes) || disk.partitions.len() != table.partitions.len() {
        return Err(Rejection::StaleScan);
    }
    if installation.source != table {
        return Err(Rejection::Identity);
    }
    let mut required = HashSet::from([installation.system, installation.esp]);
    required.extend(&installation.dedicated);
    if required.len() != 2 + installation.dedicated.len() {
        return Err(Rejection::Identity);
    }
    let sector = table.sector_size;
    for p in &table.partitions {
        let seen = disk
            .partitions
            .iter()
            .find(|s| s.number == p.number)
            .ok_or(Rejection::StaleScan)?;
        if (matches!(scan.source, Source::Host { .. }) && seen.path.is_none())
            || seen.type_guid != p.type_guid
            || seen.name != p.name
            || seen.offset != p.offset(sector)
            || seen.size != p.size(sector)
        {
            return Err(Rejection::StaleScan);
        }
        let len = seen.size.min(PROBE_LEN as u64) as usize;
        let head = read_at(reader, seen.offset, len).map_err(|e| Rejection::Probe(p.number, e))?;
        let fs = probe(&head);
        if seen.filesystem != fs {
            return Err(Rejection::StaleScan);
        }
        // Restrict v1 to known basic partition types. In particular, do not
        // silently treat a dynamic disk or RAID member as unrelated data.
        if !matches!(
            p.type_guid,
            types::EFI_SYSTEM
                | types::MICROSOFT_RESERVED
                | types::MICROSOFT_BASIC_DATA
                | types::WINDOWS_RECOVERY
                | types::LINUX_FILESYSTEM
                | types::LINUX_ROOT_X86_64
                | types::LINUX_ROOT_ARM64
                | types::LINUX_HOME
                | types::LINUX_SWAP
                | types::LINUX_LUKS
                | types::LINUX_XBOOTLDR
        ) || matches!(fs, Filesystem::Lvm | Filesystem::LinuxRaid)
            || (p.type_guid == types::MICROSOFT_BASIC_DATA && fs == Filesystem::Unknown)
        {
            return Err(Rejection::Unsupported(p.number));
        }
        // Do not use doctor's per-disk grouping. Even an omitted NTFS
        // partition could be a second installation or hide hibernation.
        let system = match fs {
            Filesystem::Ntfs => match windows_state(reader, seen.offset, seen.size) {
                WindowsState::Clean { system_volume } => system_volume,
                _ => return Err(Rejection::Windows(p.number)),
            },
            Filesystem::BitLocker => return Err(Rejection::Windows(p.number)),
            _ => false,
        };
        if system != (p.unique_guid == installation.system) {
            return Err(Rejection::Windows(p.number));
        }
        if required.remove(&p.unique_guid) {
            if p.unique_guid != installation.esp && !seen.in_use.is_empty() {
                return Err(Rejection::Busy(p.number));
            }
            check_member(p, fs, installation)?;
        }
    }
    if !required.is_empty() {
        return Err(Rejection::Identity);
    }
    Ok(ValidatedLayout {
        kernel: kernel.clone(),
        installation: installation.clone(),
    })
}

fn check_member(
    p: &GptPartition,
    fs: Filesystem,
    installation: &Installation,
) -> Result<(), Rejection> {
    let valid = if p.unique_guid == installation.esp {
        p.type_guid == types::EFI_SYSTEM && fs == Filesystem::Fat
    } else if p.unique_guid == installation.system {
        p.type_guid == types::MICROSOFT_BASIC_DATA && fs == Filesystem::Ntfs
    } else {
        matches!(
            (p.type_guid, fs),
            (types::MICROSOFT_RESERVED, Filesystem::Unknown)
                | (types::WINDOWS_RECOVERY, Filesystem::Ntfs)
        )
    };
    if !valid {
        return Err(Rejection::Identity);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
