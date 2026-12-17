//! Works out what a partition is for, from its type GUID and filesystem.

use serde::Serialize;

use crate::guid::{Guid, types};
use crate::probe::Filesystem;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// The EFI system partition, which holds every OS's bootloader.
    Esp,
    MicrosoftReserved,
    WindowsRecovery,
    /// An NTFS or BitLocker volume: Windows itself or a Windows data drive.
    WindowsVolume,
    /// A Linux filesystem (root, home or data), or an LVM or RAID member
    /// that holds one.
    LinuxVolume,
    /// A LUKS container, usually an encrypted Linux root.
    LinuxEncrypted,
    LinuxSwap,
    /// Anything else, such as a FAT or exFAT data partition.
    Other,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::Esp => "EFI system",
            Role::MicrosoftReserved => "Microsoft reserved",
            Role::WindowsRecovery => "Windows recovery",
            Role::WindowsVolume => "Windows",
            Role::LinuxVolume => "Linux",
            Role::LinuxEncrypted => "Linux (encrypted)",
            Role::LinuxSwap => "Linux swap",
            Role::Other => "Other",
        }
    }

    pub fn is_windows(self) -> bool {
        matches!(self, Role::WindowsVolume)
    }

    pub fn is_linux(self) -> bool {
        matches!(self, Role::LinuxVolume | Role::LinuxEncrypted)
    }
}

pub fn classify(type_guid: &Guid, fs: Filesystem) -> Role {
    let t = *type_guid;
    if t == types::EFI_SYSTEM {
        return Role::Esp;
    }
    if t == types::MICROSOFT_RESERVED {
        return Role::MicrosoftReserved;
    }
    if t == types::WINDOWS_RECOVERY {
        return Role::WindowsRecovery;
    }
    if t == types::LINUX_SWAP {
        return Role::LinuxSwap;
    }
    // The filesystem decides the rest: some Linux installers mark their
    // partitions "basic data", and data drives of either OS can use any type.
    match fs {
        Filesystem::Ntfs | Filesystem::BitLocker => Role::WindowsVolume,
        Filesystem::Ext
        | Filesystem::Btrfs
        | Filesystem::Xfs
        | Filesystem::Lvm
        | Filesystem::LinuxRaid => Role::LinuxVolume,
        Filesystem::Luks => Role::LinuxEncrypted,
        Filesystem::Swap => Role::LinuxSwap,
        Filesystem::Fat | Filesystem::ExFat | Filesystem::Unknown => Role::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_guid_wins_for_system_partitions() {
        assert_eq!(classify(&types::EFI_SYSTEM, Filesystem::Fat), Role::Esp);
        assert_eq!(
            classify(&types::WINDOWS_RECOVERY, Filesystem::Ntfs),
            Role::WindowsRecovery
        );
    }

    #[test]
    fn filesystem_decides_data_partitions() {
        assert_eq!(
            classify(&types::MICROSOFT_BASIC_DATA, Filesystem::Ntfs),
            Role::WindowsVolume
        );
        assert_eq!(
            classify(&types::MICROSOFT_BASIC_DATA, Filesystem::Ext),
            Role::LinuxVolume
        );
        assert_eq!(
            classify(&types::LINUX_FILESYSTEM, Filesystem::Luks),
            Role::LinuxEncrypted
        );
        assert_eq!(
            classify(&types::LINUX_FILESYSTEM, Filesystem::Lvm),
            Role::LinuxVolume
        );
        assert_eq!(
            classify(&types::LINUX_FILESYSTEM, Filesystem::LinuxRaid),
            Role::LinuxVolume
        );
        assert_eq!(
            classify(&types::MICROSOFT_BASIC_DATA, Filesystem::ExFat),
            Role::Other
        );
    }
}
