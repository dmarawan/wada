//! Scans one disk: its partition table, and what is on each partition.

use std::io::{self, Read, Seek};

use serde::Serialize;

use crate::classify::{Role, classify};
use crate::gpt::{self, PartitionTable};
use crate::guid::{Guid, types};
use crate::ntfs::{self, WindowsState};
use crate::probe::{Filesystem, PROBE_LEN, probe};

#[derive(Debug, Clone, Serialize)]
pub struct DiskScan {
    /// `/dev/nvme0n1`, or an image file's path.
    pub path: String,
    pub model: Option<String>,
    pub size: Option<u64>,
    pub table: TableKind,
    /// Set when the disk could not be read; the scan is then empty.
    pub error: Option<String>,
    /// The disk could not be opened because this user may not read it.
    pub access_denied: bool,
    pub partitions: Vec<PartitionScan>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TableKind {
    Gpt,
    Mbr,
    None,
    Unreadable,
}

#[derive(Debug, Clone, Serialize)]
pub struct PartitionScan {
    pub number: u32,
    /// The partition's device node (`/dev/nvme0n1p3`), when it has one.
    pub path: Option<String>,
    pub type_guid: Guid,
    pub type_name: Option<&'static str>,
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub filesystem: Filesystem,
    pub role: Role,
    /// How the running system is using this partition right now.
    pub in_use: Vec<Usage>,
    /// For NTFS and BitLocker volumes: whether Windows is hibernated.
    pub windows_state: Option<WindowsState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Usage {
    Mounted {
        at: String,
    },
    Swap,
    /// Another device is built on it, such as an open LUKS mapping or RAID.
    HeldBy {
        device: String,
    },
}

/// A partition, named by its disk's `path` and its GPT entry number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionRef {
    pub disk: String,
    pub number: u32,
}

/// The devices between the filesystem at `/` and the one partition it
/// lives on, each the only holder of the one below it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootStack {
    pub partition: PartitionRef,
    /// The partition's disk, as "major:minor".
    pub disk_device: String,
    /// The devices above the partition, lowest first. Empty when `/` is
    /// mounted from the partition itself.
    pub layers: Vec<Layer>,
    /// The filesystem type at `/`, as the kernel names it, such as `btrfs`.
    pub fstype: String,
}

/// One device in a [`RootStack`], by its kernel name such as `dm-0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer {
    /// An open LUKS volume: a device-mapper device whose UUID starts with
    /// `CRYPT-LUKS`, which cryptsetup gives every LUKS1 and LUKS2 mapping.
    Luks { device: String },
    /// Anything else: LVM, other device-mapper targets, md, loop.
    Other { device: String },
}

/// The disks `doctor` looks at, and where they come from.
#[derive(Debug, Clone)]
pub struct Scan {
    pub disks: Vec<DiskScan>,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// This computer's disks.
    Host {
        /// The partitions the running system lives on: on Linux, every
        /// partition under `/` (several when the root is on LVM or RAID over
        /// more than one partition); on Windows, the one holding the
        /// `Windows` directory. Empty when Wada could not find them.
        running_system: Vec<PartitionRef>,
        /// How `/` sits on its partition, when that is one chain Wada could
        /// follow link by link (Linux only; `None` on Windows or when the
        /// chain branches, loops or is missing).
        root: Option<RootStack>,
    },
    /// Disk image files. No system is running from them.
    Images,
}

impl Scan {
    pub fn running_system(&self) -> &[PartitionRef] {
        match &self.source {
            Source::Host { running_system, .. } => running_system,
            Source::Images => &[],
        }
    }
}

impl DiskScan {
    pub fn unreadable(path: String, error: String) -> DiskScan {
        DiskScan {
            path,
            model: None,
            size: None,
            table: TableKind::Unreadable,
            error: Some(error),
            access_denied: false,
            partitions: Vec::new(),
        }
    }

    /// The disk or image at `path` could not be opened.
    pub fn open_failed(path: String, err: &io::Error) -> DiskScan {
        DiskScan {
            access_denied: err.kind() == io::ErrorKind::PermissionDenied,
            ..DiskScan::unreadable(path, err.to_string())
        }
    }
}

/// Reads the partition table of `reader` and probes every partition.
/// Only reads: `reader` should be opened read-only.
pub fn scan_disk<R: Read + Seek>(reader: &mut R, path: String, sector_sizes: &[u64]) -> DiskScan {
    let table = match gpt::read_table(reader, sector_sizes) {
        Ok(table) => table,
        Err(err) => return DiskScan::unreadable(path, err.to_string()),
    };

    let gpt = match table {
        PartitionTable::Gpt(gpt) => gpt,
        PartitionTable::Mbr | PartitionTable::None => {
            return DiskScan {
                path,
                model: None,
                size: None,
                table: if matches!(table, PartitionTable::Mbr) {
                    TableKind::Mbr
                } else {
                    TableKind::None
                },
                error: None,
                access_denied: false,
                partitions: Vec::new(),
            };
        }
    };

    let partitions = gpt
        .partitions
        .iter()
        .map(|part| {
            let offset = part.offset(gpt.sector_size);
            let size = part.size(gpt.sector_size);
            let len = PROBE_LEN.min(usize::try_from(size).unwrap_or(PROBE_LEN));
            let filesystem = gpt::read_at(reader, offset, len)
                .map(|head| probe(&head))
                .unwrap_or(Filesystem::Unknown);
            let windows_state = match filesystem {
                Filesystem::Ntfs => Some(ntfs::windows_state(reader, offset, size)),
                Filesystem::BitLocker => Some(WindowsState::Unknown {
                    reason: "the volume is encrypted with BitLocker, so Wada cannot read it"
                        .to_owned(),
                }),
                _ => None,
            };
            PartitionScan {
                number: part.number,
                path: None,
                type_guid: part.type_guid,
                type_name: types::name(&part.type_guid),
                name: part.name.clone(),
                offset,
                size,
                filesystem,
                role: classify(&part.type_guid, filesystem),
                in_use: Vec::new(),
                windows_state,
            }
        })
        .collect();

    DiskScan {
        path,
        model: None,
        size: None,
        table: TableKind::Gpt,
        error: None,
        access_denied: false,
        partitions,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::gpt::COMMON_SECTOR_SIZES;
    use crate::testutil::{DiskImage, Part};

    #[test]
    fn scans_a_dual_boot_disk() {
        let image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(Part::new(types::EFI_SYSTEM, 2048, 4095, "EFI").with_fs(Filesystem::Fat))
            .partition(Part::new(types::MICROSOFT_RESERVED, 4096, 6143, "MSR"))
            .partition(
                Part::new(types::MICROSOFT_BASIC_DATA, 6144, 40959, "Windows")
                    .with_fs(Filesystem::Ntfs),
            )
            .partition(
                Part::new(types::LINUX_FILESYSTEM, 40960, 120000, "arch")
                    .with_fs(Filesystem::Btrfs),
            )
            .build();

        let scan = scan_disk(
            &mut Cursor::new(image),
            "disk.img".into(),
            &COMMON_SECTOR_SIZES,
        );
        assert_eq!(scan.table, TableKind::Gpt);
        let roles: Vec<Role> = scan.partitions.iter().map(|p| p.role).collect();
        assert_eq!(
            roles,
            [
                Role::Esp,
                Role::MicrosoftReserved,
                Role::WindowsVolume,
                Role::LinuxVolume
            ]
        );
        assert_eq!(scan.partitions[3].filesystem, Filesystem::Btrfs);
        // Only NTFS volumes are read for Windows' state. This one has an NTFS
        // signature and nothing else, so its state cannot be known.
        assert!(scan.partitions[0].windows_state.is_none());
        assert!(matches!(
            scan.partitions[2].windows_state,
            Some(WindowsState::Unknown { .. })
        ));
    }

    #[test]
    fn a_broken_table_is_reported_not_fatal() {
        let mut image = DiskImage::new(1024 * 1024, 512)
            .partition(Part::new(types::EFI_SYSTEM, 2048, 4095, "EFI"))
            .build();
        image[512 + 40] ^= 1;
        let scan = scan_disk(&mut Cursor::new(image), "x".into(), &COMMON_SECTOR_SIZES);
        assert_eq!(scan.table, TableKind::Unreadable);
        assert!(scan.error.unwrap().contains("checksum"));
    }
}
