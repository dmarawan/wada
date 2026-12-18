//! Whether a Linux guest may have some partitions of a disk that Windows
//! also uses, from what Windows reports, and which volumes Wada must lock for
//! the session. Nothing here calls Windows, so it is tested on every platform.
//! See docs/design/windows-host-vmware.md.

use thiserror::Error;

use super::windows_data::Volume;
use crate::gpt::GptTable;
use crate::guid::Guid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    /// The partition's GPT entry number.
    pub slot: u32,
    /// `\\?\Volume{GUID}\`.
    pub volume: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AdmitError {
    #[error("an approved partition is not on this disk")]
    Missing,
    #[error("this disk holds the running Windows or its boot partition")]
    SystemDisk,
    #[error(
        "partition {slot} is mounted at {path}: remove its drive letter or mount point in Disk Management first"
    )]
    Mounted { slot: u32, path: String },
    #[error("partition {slot} is part of a volume that does not match it exactly")]
    Shared { slot: u32 },
}

/// `disk` is the drive number the table was read from. `system` names the
/// volumes of the running Windows and of its boot (system) partition.
pub fn admit(
    disk: u32,
    table: &GptTable,
    approved: &[Guid],
    volumes: &[Volume],
    system: &[String],
) -> Result<Vec<Lock>, AdmitError> {
    let on_disk = |v: &Volume| v.extents.iter().any(|e| e.disk_number == disk);
    if volumes
        .iter()
        .any(|v| on_disk(v) && system.iter().any(|s| s.eq_ignore_ascii_case(&v.name)))
    {
        return Err(AdmitError::SystemDisk);
    }
    let mut ranges = Vec::new();
    for id in approved {
        let p = table
            .partitions
            .iter()
            .find(|p| p.unique_guid == *id)
            .ok_or(AdmitError::Missing)?;
        let start = p.first_lba * table.sector_size;
        let stop = (p.last_lba + 1) * table.sector_size;
        ranges.push((p.number, start, stop));
    }
    let mut locks: Vec<Lock> = Vec::new();
    for v in volumes {
        for &(slot, start, stop) in &ranges {
            let touches = v
                .extents
                .iter()
                .any(|e| e.disk_number == disk && e.offset < stop && start < e.offset + e.length);
            if !touches {
                continue;
            }
            let exact = matches!(v.extents.as_slice(),
                [e] if e.disk_number == disk && e.offset == start && e.offset + e.length == stop);
            if !exact || locks.iter().any(|l| l.slot == slot) {
                return Err(AdmitError::Shared { slot });
            }
            if let Some(path) = v.mount_paths.first() {
                return Err(AdmitError::Mounted {
                    slot,
                    path: path.clone(),
                });
            }
            locks.push(Lock {
                slot,
                volume: v.name.clone(),
            });
        }
    }
    locks.sort_by_key(|l| l.slot);
    Ok(locks)
}

/// Why Hyper-V may not have a whole disk.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WholeDiskError {
    #[error("this disk holds the running Windows or its boot partition")]
    SystemDisk,
    #[error(
        "Windows uses this disk: {volume} is mounted at {path}; remove its drive letter or mount point in Disk Management first"
    )]
    Mounted { volume: String, path: String },
    #[error("{volume} spans this disk and another; taking this disk away would break it")]
    Spanned { volume: String },
}

/// Whether Hyper-V may have all of disk `disk`, which Windows must take
/// offline for that: no volume of the running Windows, none with a drive
/// letter or mount path (a page file needs one), and none that also lives
/// on another disk. Returns the disk's volumes, which Wada locks before it
/// takes the disk offline: a lock fails while anything has a volume open.
pub fn admit_whole(
    disk: u32,
    volumes: &[Volume],
    system: &[String],
) -> Result<Vec<String>, WholeDiskError> {
    let mut on_disk = Vec::new();
    for v in volumes {
        if !v.extents.iter().any(|e| e.disk_number == disk) {
            continue;
        }
        if system.iter().any(|s| s.eq_ignore_ascii_case(&v.name)) {
            return Err(WholeDiskError::SystemDisk);
        }
        on_disk.push(v);
    }
    for v in &on_disk {
        if let Some(path) = v.mount_paths.first() {
            return Err(WholeDiskError::Mounted {
                volume: v.name.clone(),
                path: path.clone(),
            });
        }
        if v.extents.iter().any(|e| e.disk_number != disk) {
            return Err(WholeDiskError::Spanned {
                volume: v.name.clone(),
            });
        }
    }
    Ok(on_disk.iter().map(|v| v.name.clone()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpt::GptPartition;
    use crate::guid::types;
    use crate::host::windows_data::Extent;

    const MIB: u64 = 1 << 20;

    fn guid(n: u32) -> Guid {
        Guid::from_fields(n, 1, 2, [3; 8])
    }

    /// D:, E:, the Linux ESP and the Linux partition, 1 GiB each, on disk 0.
    fn table() -> GptTable {
        let kinds = [
            types::MICROSOFT_BASIC_DATA,
            types::MICROSOFT_BASIC_DATA,
            types::EFI_SYSTEM,
            types::LINUX_FILESYSTEM,
        ];
        GptTable {
            sector_size: 512,
            disk_guid: guid(99),
            partitions: kinds
                .iter()
                .enumerate()
                .map(|(i, &kind)| {
                    let first = (1 + 1024 * i as u64) * MIB / 512;
                    GptPartition {
                        number: i as u32 + 1,
                        type_guid: kind,
                        unique_guid: guid(i as u32 + 1),
                        first_lba: first,
                        last_lba: first + 1024 * MIB / 512 - 1,
                        attributes: 0,
                        name: String::new(),
                    }
                })
                .collect(),
        }
    }

    fn volume(name: &str, disk: u32, slot: u64, mounts: &[&str]) -> Volume {
        Volume {
            name: format!(r"\\?\Volume{{{name}}}\"),
            mount_paths: mounts.iter().map(|m| m.to_string()).collect(),
            extents: vec![Extent {
                disk_number: disk,
                offset: (1 + 1024 * (slot - 1)) * MIB,
                length: 1024 * MIB,
            }],
        }
    }

    fn persons_volumes() -> Vec<Volume> {
        vec![
            volume("c", 1, 3, &[r"C:\"]),
            volume("sys", 1, 1, &[]),
            volume("d", 0, 1, &[r"D:\"]),
            volume("e", 0, 2, &[r"E:\"]),
            volume("esp", 0, 3, &[]),
        ]
    }

    fn system() -> Vec<String> {
        vec![r"\\?\Volume{c}\".into(), r"\\?\Volume{sys}\".into()]
    }

    #[test]
    fn locks_the_esp_and_leaves_windows_drives_alone() {
        let locks = admit(
            0,
            &table(),
            &[guid(3), guid(4)],
            &persons_volumes(),
            &system(),
        );
        assert_eq!(
            locks.unwrap(),
            [Lock {
                slot: 3,
                volume: r"\\?\Volume{esp}\".into()
            }]
        );
    }

    #[test]
    fn refuses_mounted_shared_missing_and_system() {
        let t = table();
        let v = persons_volumes();
        assert_eq!(
            admit(0, &t, &[guid(1)], &v, &system()),
            Err(AdmitError::Mounted {
                slot: 1,
                path: r"D:\".into()
            })
        );
        let mut lettered = v.clone();
        lettered[4].mount_paths.push(r"Z:\".into());
        assert!(matches!(
            admit(0, &t, &[guid(3)], &lettered, &system()),
            Err(AdmitError::Mounted { slot: 3, .. })
        ));
        // A volume that covers only part of the partition, or two of them.
        let mut partial = v.clone();
        partial[4].extents[0].length -= MIB;
        assert_eq!(
            admit(0, &t, &[guid(3)], &partial, &system()),
            Err(AdmitError::Shared { slot: 3 })
        );
        let mut spanned = v.clone();
        let extra = spanned[4].extents[0];
        spanned[4].extents.push(Extent {
            disk_number: 1,
            ..extra
        });
        assert_eq!(
            admit(0, &t, &[guid(3)], &spanned, &system()),
            Err(AdmitError::Shared { slot: 3 })
        );
        let mut twice = v.clone();
        twice.push(volume("esp2", 0, 3, &[]));
        assert_eq!(
            admit(0, &t, &[guid(3)], &twice, &system()),
            Err(AdmitError::Shared { slot: 3 })
        );
        assert_eq!(
            admit(0, &t, &[guid(42)], &v, &system()),
            Err(AdmitError::Missing)
        );
        // The Windows disk itself, by its C: or its boot partition.
        assert_eq!(
            admit(1, &t, &[guid(3)], &v, &system()),
            Err(AdmitError::SystemDisk)
        );
        // The same volume names in another case are the same volumes.
        let upper: Vec<String> = system().iter().map(|s| s.to_uppercase()).collect();
        assert_eq!(
            admit(1, &t, &[guid(3)], &v, &upper),
            Err(AdmitError::SystemDisk)
        );
    }

    #[test]
    fn hyper_v_gets_a_disk_only_windows_does_not_use() {
        let v = persons_volumes();
        // The person's layout: D: and E: share the disk with Linux.
        assert_eq!(
            admit_whole(0, &v, &system()),
            Err(WholeDiskError::Mounted {
                volume: r"\\?\Volume{d}\".into(),
                path: r"D:\".into()
            })
        );
        assert_eq!(
            admit_whole(1, &v, &system()),
            Err(WholeDiskError::SystemDisk)
        );
        // Linux alone on disk 2: its ESP's volume is locked, nothing else.
        let alone = vec![
            volume("c", 1, 3, &[r"C:\"]),
            volume("sys", 1, 1, &[]),
            volume("esp", 2, 1, &[]),
        ];
        assert_eq!(
            admit_whole(2, &alone, &system()),
            Ok(vec![r"\\?\Volume{esp}\".to_owned()])
        );
        assert_eq!(admit_whole(3, &alone, &system()), Ok(vec![]));
        let mut spanned = alone.clone();
        let extra = spanned[2].extents[0];
        spanned[2].extents.push(Extent {
            disk_number: 3,
            ..extra
        });
        assert_eq!(
            admit_whole(2, &spanned, &system()),
            Err(WholeDiskError::Spanned {
                volume: r"\\?\Volume{esp}\".into()
            })
        );
    }
}
