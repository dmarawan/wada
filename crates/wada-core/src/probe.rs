//! Recognizes a filesystem from the first bytes of a partition.
//!
//! Only signatures are checked, so this never needs to mount anything.

use std::fmt;

use serde::Serialize;

/// How many bytes from the start of a partition `probe` looks at.
/// Btrfs keeps its superblock at 64 KiB, which sets the size.
pub const PROBE_LEN: usize = 0x10048;

/// The magic number of an md superblock, version 1.
const MD_MAGIC: u32 = 0xa92b_4efc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Filesystem {
    Ntfs,
    /// A BitLocker-encrypted volume (Windows).
    BitLocker,
    Fat,
    ExFat,
    /// ext2, ext3 or ext4.
    Ext,
    Btrfs,
    Xfs,
    /// A LUKS-encrypted volume (Linux).
    Luks,
    /// An LVM physical volume (Linux).
    Lvm,
    /// A member of a Linux software RAID (md) array.
    LinuxRaid,
    Swap,
    Unknown,
}

impl fmt::Display for Filesystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Filesystem::Ntfs => "NTFS",
            Filesystem::BitLocker => "BitLocker",
            Filesystem::Fat => "FAT",
            Filesystem::ExFat => "exFAT",
            Filesystem::Ext => "ext4",
            Filesystem::Btrfs => "Btrfs",
            Filesystem::Xfs => "XFS",
            Filesystem::Luks => "LUKS",
            Filesystem::Lvm => "LVM",
            Filesystem::LinuxRaid => "Linux RAID",
            Filesystem::Swap => "swap",
            Filesystem::Unknown => "unknown",
        })
    }
}

/// Identifies the filesystem whose first bytes are `buf`. `buf` may be shorter
/// than [`PROBE_LEN`] for small partitions; signatures past its end are skipped.
pub fn probe(buf: &[u8]) -> Filesystem {
    let at = |offset: usize, magic: &[u8]| buf.get(offset..offset + magic.len()) == Some(magic);

    // Boot-sector signatures first: they sit where other filesystems keep
    // arbitrary data, so they must not be shadowed by the checks below.
    if at(3, b"NTFS    ") {
        Filesystem::Ntfs
    } else if at(3, b"-FVE-FS-") {
        Filesystem::BitLocker
    } else if at(3, b"EXFAT   ") {
        Filesystem::ExFat
    } else if at(82, b"FAT32   ") || at(54, b"FAT16   ") || at(54, b"FAT12   ") {
        Filesystem::Fat
    } else if at(0, b"LUKS\xBA\xBE") {
        Filesystem::Luks
    } else if (0..4)
        .any(|sector| at(sector * 512, b"LABELONE") && at(sector * 512 + 24, b"LVM2 001"))
    {
        // LVM writes its label in one of the first four sectors.
        Filesystem::Lvm
    } else if [0, 4096]
        .iter()
        .any(|&offset| at(offset, &MD_MAGIC.to_le_bytes()) && at(offset + 4, &1u32.to_le_bytes()))
    {
        // md metadata 1.1 sits at the start and 1.2 (mdadm's default) at
        // 4 KiB. Metadata 0.90 and 1.0 sit at the end, where `probe` does not
        // look; the member then starts with the array's own filesystem.
        Filesystem::LinuxRaid
    } else if at(0, b"XFSB") {
        Filesystem::Xfs
    } else if at(4086, b"SWAPSPACE2") || at(4086, b"SWAP-SPACE") {
        Filesystem::Swap
    } else if at(0x10040, b"_BHRfS_M") {
        Filesystem::Btrfs
    } else if at(1080, &0xEF53u16.to_le_bytes()) {
        Filesystem::Ext
    } else {
        Filesystem::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::stamp;

    #[test]
    fn recognizes_every_signature() {
        for fs in [
            Filesystem::Ntfs,
            Filesystem::BitLocker,
            Filesystem::Fat,
            Filesystem::ExFat,
            Filesystem::Ext,
            Filesystem::Btrfs,
            Filesystem::Xfs,
            Filesystem::Luks,
            Filesystem::Lvm,
            Filesystem::LinuxRaid,
            Filesystem::Swap,
        ] {
            let mut buf = vec![0u8; PROBE_LEN];
            stamp(&mut buf, fs);
            assert_eq!(probe(&buf), fs);
        }
    }

    #[test]
    fn short_or_empty_buffers_are_unknown() {
        assert_eq!(probe(&[]), Filesystem::Unknown);
        assert_eq!(probe(&[0u8; 4096]), Filesystem::Unknown);
    }
}
