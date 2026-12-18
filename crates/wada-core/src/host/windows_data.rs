//! The plain-logic half of the Windows host scanner: it turns what the Windows
//! APIs return into Wada's types. Nothing here calls Windows, so these
//! functions build and are tested on every platform.

use crate::scan::{DiskScan, PartitionRef, Usage};

/// A volume Windows knows about, as `FindFirstVolumeW` and friends describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// `\\?\Volume{GUID}\`.
    pub name: String,
    /// Drive letters and mounted folders, such as `C:\` or `D:\Games\`.
    pub mount_paths: Vec<String>,
    /// Where the volume lives on the disks. Usually one extent; more for
    /// spanned or striped volumes on dynamic disks.
    pub extents: Vec<Extent>,
}

/// One `DISK_EXTENT`: a run of bytes on `\\.\PhysicalDrive{disk_number}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub disk_number: u32,
    pub offset: u64,
    pub length: u64,
}

/// The name Wada gives a partition on a Windows host: the disk it opened and
/// the partition's GPT entry number, which is the number Linux uses too
/// (`/dev/sda3` is entry 3). Windows' own partition numbers can differ, so
/// they are not used.
pub fn partition_path(disk_path: &str, number: u32) -> String {
    format!("{disk_path} partition {number}")
}

/// Fills in each partition's `path`, and records every Windows volume that
/// lies on it as a use of that partition.
///
/// A volume counts when one of its extents overlaps the partition, not only
/// when it starts where the partition starts: on dynamic disks the volumes sit
/// inside a larger partition, and they still mean Windows is using it.
///
/// A volume with no drive letter or folder is still Windows' to use (it can be
/// mounted at any moment), so it is recorded by its volume name.
pub fn apply_volumes(scan: &mut DiskScan, disk_number: u32, volumes: &[Volume]) {
    let disk_path = scan.path.clone();
    for part in &mut scan.partitions {
        part.path = Some(partition_path(&disk_path, part.number));
        for volume in volumes {
            if !volume
                .extents
                .iter()
                .any(|e| e.disk_number == disk_number && overlaps(e, part.offset, part.size))
            {
                continue;
            }
            if volume.mount_paths.is_empty() {
                part.in_use.push(Usage::Mounted {
                    at: volume.name.clone(),
                });
            } else {
                for at in &volume.mount_paths {
                    part.in_use.push(Usage::Mounted { at: at.clone() });
                }
            }
        }
    }
}

/// The partition that holds the start of `volume`, among scanned disks given
/// with their disk numbers.
pub fn locate_volume(volume: &Volume, disks: &[(u32, &DiskScan)]) -> Option<PartitionRef> {
    let first = volume.extents.first()?;
    disks
        .iter()
        .filter(|(number, _)| *number == first.disk_number)
        .find_map(|(_, disk)| {
            disk.partitions
                .iter()
                .find(|p| overlaps(first, p.offset, p.size))
                .map(|p| PartitionRef {
                    disk: disk.path.clone(),
                    number: p.number,
                })
        })
}

fn overlaps(extent: &Extent, offset: u64, size: u64) -> bool {
    let extent_end = extent.offset.saturating_add(extent.length.max(1));
    let part_end = offset.saturating_add(size.max(1));
    extent.offset < part_end && offset < extent_end
}

/// Byte layout of `VOLUME_DISK_EXTENTS` and `DISK_EXTENT` (checked against
/// the `windows-sys` definitions in `windows.rs`).
pub const EXTENTS_HEADER: usize = 8;
pub const EXTENT_SIZE: usize = 24;

/// Bytes needed for a `VOLUME_DISK_EXTENTS` holding `count` extents.
pub fn disk_extents_len(count: u32) -> usize {
    EXTENTS_HEADER + EXTENT_SIZE * count.max(1) as usize
}

/// Parses a `VOLUME_DISK_EXTENTS` buffer. Extents that do not fit in `buf`
/// are left out.
pub fn parse_disk_extents(buf: &[u8]) -> Vec<Extent> {
    let Some(count) = u32_at(buf, 0) else {
        return Vec::new();
    };
    (0..count as usize)
        .map_while(|i| {
            let at = EXTENTS_HEADER + i * EXTENT_SIZE;
            Some(Extent {
                disk_number: u32_at(buf, at)?,
                offset: u64::try_from(i64_at(buf, at + 8)?).ok()?,
                length: u64::try_from(i64_at(buf, at + 16)?).ok()?,
            })
        })
        .collect()
}

/// Byte offsets in `DISK_GEOMETRY_EX`.
pub const GEOMETRY_BYTES_PER_SECTOR: usize = 20;
pub const GEOMETRY_DISK_SIZE: usize = 24;

/// (logical sector size, disk size) from a `DISK_GEOMETRY_EX` buffer.
pub fn parse_geometry(buf: &[u8]) -> (Option<u64>, Option<u64>) {
    let sector = u32_at(buf, GEOMETRY_BYTES_PER_SECTOR)
        .filter(|s| *s > 0)
        .map(u64::from);
    let size = i64_at(buf, GEOMETRY_DISK_SIZE)
        .and_then(|s| u64::try_from(s).ok())
        .filter(|s| *s > 0);
    (sector, size)
}

/// Byte offsets in `STORAGE_DEVICE_DESCRIPTOR`.
pub const DESCRIPTOR_VENDOR_OFFSET: usize = 12;
pub const DESCRIPTOR_PRODUCT_OFFSET: usize = 16;

/// The disk's model ("Samsung SSD 980 PRO 1TB") from a
/// `STORAGE_DEVICE_DESCRIPTOR` buffer: vendor and product, which are stored as
/// NUL-terminated ASCII strings at offsets the descriptor gives.
pub fn parse_device_model(buf: &[u8]) -> Option<String> {
    let string_at = |field: usize| {
        let offset = u32_at(buf, field)? as usize;
        if offset == 0 || offset >= buf.len() {
            return None;
        }
        let bytes = &buf[offset..];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let text = String::from_utf8_lossy(&bytes[..end]).trim().to_owned();
        (!text.is_empty()).then_some(text)
    };
    let vendor = string_at(DESCRIPTOR_VENDOR_OFFSET);
    let product = string_at(DESCRIPTOR_PRODUCT_OFFSET);
    match (vendor, product) {
        (Some(v), Some(p)) if !p.starts_with(&v) => Some(format!("{v} {p}")),
        (_, Some(p)) => Some(p),
        (v, None) => v,
    }
}

/// Byte offset of `SerialNumberOffset` in `STORAGE_DEVICE_DESCRIPTOR`.
pub const DESCRIPTOR_SERIAL_OFFSET: usize = 24;

/// The disk's serial number from a `STORAGE_DEVICE_DESCRIPTOR` buffer, trimmed.
/// Virtual disks often have none.
pub fn parse_serial(buf: &[u8]) -> Option<String> {
    let offset = u32_at(buf, DESCRIPTOR_SERIAL_OFFSET)? as usize;
    if offset == 0 || offset >= buf.len() {
        return None;
    }
    let bytes = &buf[offset..];
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// Byte offset of `BytesPerPhysicalSector` in
/// `STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR`.
pub const ALIGNMENT_PHYSICAL: usize = 20;

pub fn parse_physical_sector(buf: &[u8]) -> Option<u64> {
    u32_at(buf, ALIGNMENT_PHYSICAL)
        .filter(|s| s.is_power_of_two() && *s >= 512)
        .map(u64::from)
}

/// Splits a `REG_MULTI_SZ`-style list (strings separated by NULs, ending with
/// an empty string), as `GetVolumePathNamesForVolumeNameW` returns it.
pub fn split_multi_sz(wide: &[u16]) -> Vec<String> {
    wide.split(|&c| c == 0)
        .take_while(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// A NUL-terminated UTF-16 string.
pub fn from_wide(wide: &[u16]) -> String {
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    let bytes = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn i64_at(buf: &[u8], at: usize) -> Option<i64> {
    let bytes = buf.get(at..at.checked_add(8)?)?;
    Some(i64::from_le_bytes(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::gpt::COMMON_SECTOR_SIZES;
    use crate::guid::types;
    use crate::probe::Filesystem;
    use crate::scan::scan_disk;
    use crate::testutil::{DiskImage, Part};

    const MIB: u64 = 1024 * 1024;

    /// ESP at 1 MiB, MSR, Windows at 3 MiB, Linux at 20 MiB (512-byte sectors).
    fn disk(path: &str) -> DiskScan {
        let image = DiskImage::new(64 * MIB as usize, 512)
            .partition(Part::new(types::EFI_SYSTEM, 2048, 4095, "EFI").with_fs(Filesystem::Fat))
            .partition(Part::new(types::MICROSOFT_RESERVED, 4096, 6143, "MSR"))
            .partition(
                Part::new(types::MICROSOFT_BASIC_DATA, 6144, 40959, "Windows")
                    .with_fs(Filesystem::Ntfs),
            )
            .partition(
                Part::new(types::LINUX_FILESYSTEM, 40960, 120000, "arch").with_fs(Filesystem::Ext),
            )
            .build();
        scan_disk(&mut Cursor::new(image), path.into(), &COMMON_SECTOR_SIZES)
    }

    fn volume(name: &str, mounts: &[&str], disk_number: u32, offset: u64, length: u64) -> Volume {
        Volume {
            name: name.into(),
            mount_paths: mounts.iter().map(|m| (*m).to_owned()).collect(),
            extents: vec![Extent {
                disk_number,
                offset,
                length,
            }],
        }
    }

    fn mounted(at: &str) -> Usage {
        Usage::Mounted { at: at.into() }
    }

    #[test]
    fn marks_the_partitions_windows_uses() {
        let mut scan = disk(r"\\.\PhysicalDrive0");
        let volumes = [
            volume(r"\\?\Volume{esp}\", &[], 0, MIB, MIB),
            volume(
                r"\\?\Volume{c}\",
                &[r"C:\", r"D:\mnt\"],
                0,
                3 * MIB,
                17 * MIB,
            ),
            // The same offset on another disk is a different partition.
            volume(r"\\?\Volume{other}\", &[r"E:\"], 1, 20 * MIB, MIB),
        ];
        apply_volumes(&mut scan, 0, &volumes);

        let parts = &scan.partitions;
        assert_eq!(
            parts[0].path.as_deref(),
            Some(r"\\.\PhysicalDrive0 partition 1")
        );
        assert_eq!(parts[0].in_use, [mounted(r"\\?\Volume{esp}\")]);
        assert!(parts[1].in_use.is_empty());
        assert_eq!(parts[2].in_use, [mounted(r"C:\"), mounted(r"D:\mnt\")]);
        assert!(parts[3].in_use.is_empty());
        assert_eq!(
            parts[3].path.as_deref(),
            Some(r"\\.\PhysicalDrive0 partition 4")
        );
    }

    #[test]
    fn a_volume_inside_a_partition_counts() {
        // Dynamic disks: the volume starts inside the partition, not at its start.
        let mut scan = disk(r"\\.\PhysicalDrive2");
        let mut spanned = volume(r"\\?\Volume{span}\", &[r"F:\"], 2, 30 * MIB, MIB);
        spanned.extents.push(Extent {
            disk_number: 3,
            offset: MIB,
            length: MIB,
        });
        apply_volumes(&mut scan, 2, &[spanned]);
        assert_eq!(scan.partitions[3].in_use, [mounted(r"F:\")]);
        assert!(scan.partitions[2].in_use.is_empty());
    }

    #[test]
    fn adjacent_volumes_do_not_count() {
        let mut scan = disk(r"\\.\PhysicalDrive0");
        // Ends exactly where the Linux partition starts.
        apply_volumes(&mut scan, 0, &[volume("v", &[], 0, 19 * MIB, MIB)]);
        assert_eq!(scan.partitions[2].in_use, [mounted("v")]);
        assert!(scan.partitions[3].in_use.is_empty());
    }

    #[test]
    fn finds_the_partition_of_a_volume() {
        let d0 = disk(r"\\.\PhysicalDrive0");
        let d1 = disk(r"\\.\PhysicalDrive1");
        let windows = volume(r"\\?\Volume{c}\", &[r"C:\"], 1, 3 * MIB, 17 * MIB);
        assert_eq!(
            locate_volume(&windows, &[(0, &d0), (1, &d1)]),
            Some(PartitionRef {
                disk: r"\\.\PhysicalDrive1".into(),
                number: 3,
            })
        );
        let elsewhere = volume("x", &[], 5, 3 * MIB, MIB);
        assert_eq!(locate_volume(&elsewhere, &[(0, &d0)]), None);
    }

    #[test]
    fn parses_disk_extents() {
        let mut buf = vec![0u8; disk_extents_len(2)];
        buf[0..4].copy_from_slice(&2u32.to_le_bytes());
        buf[8..12].copy_from_slice(&1u32.to_le_bytes());
        buf[16..24].copy_from_slice(&(3 * MIB as i64).to_le_bytes());
        buf[24..32].copy_from_slice(&(MIB as i64).to_le_bytes());
        buf[32..36].copy_from_slice(&4u32.to_le_bytes());
        buf[40..48].copy_from_slice(&512i64.to_le_bytes());
        buf[48..56].copy_from_slice(&1024i64.to_le_bytes());
        assert_eq!(
            parse_disk_extents(&buf),
            [
                Extent {
                    disk_number: 1,
                    offset: 3 * MIB,
                    length: MIB
                },
                Extent {
                    disk_number: 4,
                    offset: 512,
                    length: 1024
                },
            ]
        );
        // The header says 2, but only one fits: the second is left out.
        assert_eq!(parse_disk_extents(&buf[..32]).len(), 1);
        assert!(parse_disk_extents(&[]).is_empty());
    }

    #[test]
    fn parses_geometry() {
        let mut buf = vec![0u8; 40];
        buf[20..24].copy_from_slice(&4096u32.to_le_bytes());
        buf[24..32].copy_from_slice(&(512 * MIB as i64).to_le_bytes());
        assert_eq!(parse_geometry(&buf), (Some(4096), Some(512 * MIB)));
        assert_eq!(parse_geometry(&buf[..10]), (None, None));
    }

    #[test]
    fn parses_the_device_model() {
        let mut buf = vec![0u8; 128];
        buf[12..16].copy_from_slice(&64u32.to_le_bytes());
        buf[16..20].copy_from_slice(&80u32.to_le_bytes());
        buf[64..68].copy_from_slice(b"ATA ");
        buf[80..96].copy_from_slice(b"WDC WD10EZEX    ");
        assert_eq!(
            parse_device_model(&buf).as_deref(),
            Some("ATA WDC WD10EZEX")
        );

        // NVMe disks usually have no vendor string.
        buf[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_device_model(&buf).as_deref(), Some("WDC WD10EZEX"));

        // Offsets out of range are ignored.
        buf[16..20].copy_from_slice(&4000u32.to_le_bytes());
        assert_eq!(parse_device_model(&buf), None);
    }

    #[test]
    fn splits_volume_path_lists() {
        let wide: Vec<u16> = "C:\\\0D:\\Games\\\0\0".encode_utf16().collect();
        assert_eq!(split_multi_sz(&wide), [r"C:\", r"D:\Games\"]);
        assert!(split_multi_sz(&[0, 0]).is_empty());
        assert!(split_multi_sz(&[]).is_empty());
        let name: Vec<u16> = "C:\\Windows\0junk".encode_utf16().collect();
        assert_eq!(from_wide(&name), r"C:\Windows");
    }
}
