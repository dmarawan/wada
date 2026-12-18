//! Hyper-V mode B: Linux on a disk it shares with Windows. Hyper-V
//! would take the whole disk, so Wada serves the guest the same view
//! VMware gets from its descriptor, over NBD on a Hyper-V socket: Wada's
//! copies of the GPT, the approved partitions on the physical disk, and
//! zeros, refusing writes, everywhere else. The guest's initramfs connects
//! before it looks for its root, so the kernel and initramfs come
//! from Wada's boot disk, copied from the ESP at every start.

use thiserror::Error;

use crate::firewall::vmdk::{Extent as Row, VmdkPlan};
use crate::guid::Guid;
use crate::host::vmware::boot_disk::{self, BootDiskError, LIMINE};
use crate::limine::{Kernel, NativeEntry};
use crate::nbd::{Export, Extent, PlanError, Source};
use crate::pe;

const SECTOR: u64 = 512;

#[derive(Debug, Error)]
pub enum SharedError {
    #[error(
        "the native entry sets no kernel command line and its image has none built in; \
         Wada cannot add wada.nbd to it"
    )]
    NoCmdline,
    #[error("the native kernel command line {0:?} cannot be passed on: {1}")]
    Cmdline(String, &'static str),
    #[error(transparent)]
    BootDisk(#[from] BootDiskError),
}

/// The vsock port the guest connects to: the enrollment id, eight hex
/// digits, so each enrollment has its own.
pub fn port(id: &str) -> Option<u32> {
    if id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let port = u32::from_str_radix(id, 16).ok()?;
    (port != 0 && port != u32::MAX).then_some(port)
}

/// The Hyper-V socket service that a Linux guest's vsock `port` reaches on
/// the host (Microsoft's template for Linux guests).
pub fn service_id(port: u32) -> Guid {
    Guid::from_fields(
        port,
        0xfacb,
        0x11e6,
        [0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3],
    )
}

/// The VMware plan as an NBD export: the same extents at the same offsets.
pub fn export(plan: &VmdkPlan) -> Result<Export, PlanError> {
    let mut extents = Vec::with_capacity(plan.rows().len());
    for row in plan.rows() {
        let start = row.start * SECTOR;
        let len = row.sectors * SECTOR;
        let source = match row.extent {
            Row::Head => Source::Private(plan.head().to_vec()),
            Row::Tail => Source::Private(plan.tail().to_vec()),
            Row::Hole => Source::Zero,
            Row::Partition { .. } => Source::Disk {
                offset: start,
                writable: true,
            },
        };
        extents.push(Extent { start, len, source });
    }
    Export::new(plan.sectors() * SECTOR, extents)
}

/// The files of the native entry that the boot disk needs, as paths on
/// the ESP, in the order [`boot_disk`] takes them.
pub fn boot_files(entry: &NativeEntry) -> Vec<&str> {
    match &entry.kernel {
        Kernel::Linux { kernel, modules } => std::iter::once(kernel.as_str())
            .chain(modules.iter().map(String::as_str))
            .collect(),
        Kernel::Efi { image } => vec![image.as_str()],
    }
}

/// The native command line plus `wada.nbd=<port>`.
pub fn cmdline(entry: &NativeEntry, files: &[Vec<u8>], port: u32) -> Result<String, SharedError> {
    let native = match (&entry.cmdline, &entry.kernel) {
        (Some(c), _) => c.clone(),
        (None, Kernel::Efi { .. }) => files
            .first()
            .and_then(|image| pe::uki_cmdline(image))
            .ok_or(SharedError::NoCmdline)?,
        (None, Kernel::Linux { .. }) => return Err(SharedError::NoCmdline),
    };
    if native.chars().any(char::is_control) {
        return Err(SharedError::Cmdline(native, "it has control characters"));
    }
    if native
        .split_ascii_whitespace()
        .any(|a| a.starts_with("wada.nbd="))
    {
        return Err(SharedError::Cmdline(native, "it already has wada.nbd"));
    }
    Ok(format!("{} wada.nbd={port}", native.trim()))
}

/// Wada's boot disk for mode B: Limine, set to boot the copied kernel at
/// once with `cmdline`. `files` are the contents of [`boot_files`].
pub fn boot_disk(
    entry: &NativeEntry,
    files: &[Vec<u8>],
    cmdline: &str,
) -> Result<Vec<u8>, SharedError> {
    let mut names = Vec::new();
    let mut conf = String::from(
        "# Written by Wada. Boots the PC's own default kernel, copied from the\n\
         # shared ESP, with wada.nbd so its initramfs reaches the disk through Wada.\n\
         timeout: 0\n\
         quiet: yes\n\
         \n\
         /Linux through Wada\n",
    );
    match &entry.kernel {
        Kernel::Linux { .. } => {
            conf.push_str("    protocol: linux\n    path: boot():/WADA/KERNEL\n");
            names.push("WADA/KERNEL".to_owned());
            for i in 1..files.len() {
                conf.push_str(&format!("    module_path: boot():/WADA/INITRD{i}\n"));
                names.push(format!("WADA/INITRD{i}"));
            }
        }
        Kernel::Efi { .. } => {
            conf.push_str("    protocol: efi\n    path: boot():/WADA/LINUX.EFI\n");
            names.push("WADA/LINUX.EFI".to_owned());
        }
    }
    conf.push_str(&format!("    cmdline: {cmdline}\n"));
    let mut all: Vec<(&str, &[u8])> = vec![
        ("EFI/BOOT/BOOTX64.EFI", LIMINE),
        ("EFI/BOOT/limine.conf", conf.as_bytes()),
    ];
    all.extend(
        names
            .iter()
            .map(String::as_str)
            .zip(files.iter().map(Vec::as_slice)),
    );
    let payload: u64 = all.iter().map(|(_, b)| b.len() as u64).sum();
    Ok(boot_disk::disk(&all, boot_disk::disk_bytes_for(payload))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fat::Fat32;
    use crate::firewall::vmdk;
    use crate::gpt::strict::Geometry;
    use crate::gpt::{GptPartition, GptTable};
    use crate::guid::types;
    use std::io::Cursor;

    #[test]
    fn each_enrollment_has_its_own_port_and_service() {
        assert_eq!(port("e1353b85"), Some(0xe135_3b85));
        assert_eq!(port("00000000"), None);
        assert_eq!(port("ffffffff"), None);
        assert_eq!(port("e1353b8"), None);
        assert_eq!(port("+1353b85"), None);
        assert_eq!(
            service_id(0x2a).to_string().to_ascii_lowercase(),
            "0000002a-facb-11e6-bd58-64006a7986d3"
        );
    }

    fn linux(cmdline: Option<&str>) -> NativeEntry {
        NativeEntry {
            name: "linux".into(),
            kernel: Kernel::Linux {
                kernel: "/vmlinuz-linux".into(),
                modules: vec!["/initramfs-linux.img".into()],
            },
            cmdline: cmdline.map(str::to_owned),
        }
    }

    #[test]
    fn adds_wada_nbd_to_the_native_command_line() {
        let e = linux(Some("root=/dev/mapper/root rw "));
        assert_eq!(boot_files(&e), ["/vmlinuz-linux", "/initramfs-linux.img"]);
        assert_eq!(
            cmdline(&e, &[], 42).unwrap(),
            "root=/dev/mapper/root rw wada.nbd=42"
        );
        assert!(matches!(
            cmdline(&linux(None), &[], 42),
            Err(SharedError::NoCmdline)
        ));
        assert!(matches!(
            cmdline(&linux(Some("quiet wada.nbd=1")), &[], 42),
            Err(SharedError::Cmdline(..))
        ));
        assert!(matches!(
            cmdline(&linux(Some("quiet\nprotocol: efi")), &[], 42),
            Err(SharedError::Cmdline(..))
        ));
        let uki = NativeEntry {
            name: "linux".into(),
            kernel: Kernel::Efi {
                image: "/EFI/Linux/omarchy_linux.efi".into(),
            },
            cmdline: None,
        };
        let image = pe::tests::image(&[(".cmdline", b"root=UUID=1 quiet\0")]);
        assert_eq!(
            cmdline(&uki, &[image], 7).unwrap(),
            "root=UUID=1 quiet wada.nbd=7"
        );
        assert!(matches!(
            cmdline(&uki, &[vec![0; 64]], 7),
            Err(SharedError::NoCmdline)
        ));
    }

    #[test]
    fn the_boot_disk_holds_the_kernel_and_a_config_that_boots_it() {
        let e = linux(Some("rw"));
        let kernel = vec![0xaa; 3 << 20];
        let initrd = vec![0xbb; 5 << 20];
        let disk = boot_disk(&e, &[kernel.clone(), initrd.clone()], "rw wada.nbd=9").unwrap();
        assert!(disk.len() as u64 >= 38 << 20);
        assert!((disk.len() as u64).is_multiple_of(1 << 20));
        let volume = &disk[1 << 20..disk.len() - (1 << 20)];
        let mut fat = Fat32::open(Cursor::new(volume), volume.len() as u64).unwrap();
        let mut read = |path: &str| {
            let entry = fat.find(path).unwrap();
            fat.read_file(&entry).unwrap()
        };
        assert_eq!(read("/WADA/KERNEL"), kernel);
        assert_eq!(read("/WADA/INITRD1"), initrd);
        let conf = String::from_utf8(read("/EFI/BOOT/limine.conf")).unwrap();
        assert!(conf.contains("protocol: linux\n    path: boot():/WADA/KERNEL\n"));
        assert!(conf.contains("module_path: boot():/WADA/INITRD1\n"));
        assert!(conf.ends_with("    cmdline: rw wada.nbd=9\n"));
    }

    #[test]
    fn the_export_matches_the_vmware_plan() {
        // A 64 MiB disk: Windows data, then the Linux ESP and root.
        let mib = (1u64 << 20) / SECTOR;
        let kinds = [
            types::MICROSOFT_BASIC_DATA,
            types::EFI_SYSTEM,
            types::LINUX_FILESYSTEM,
        ];
        let table = GptTable {
            sector_size: SECTOR,
            disk_guid: Guid::from_fields(9, 9, 9, [9; 8]),
            partitions: kinds
                .iter()
                .enumerate()
                .map(|(i, &t)| GptPartition {
                    number: i as u32 + 1,
                    type_guid: t,
                    unique_guid: Guid::from_fields(i as u32 + 1, 0, 0, [1; 8]),
                    first_lba: mib + 16 * mib * i as u64,
                    last_lba: mib + 16 * mib * (i as u64 + 1) - 1,
                    attributes: 0,
                    name: String::new(),
                })
                .collect(),
        };
        let geometry = Geometry {
            bytes: 64 << 20,
            logical: 512,
            physical: 512,
            alignment_offset: 0,
        };
        let (head, tail) = crate::firewall::planner::encode::metadata(&table, geometry).unwrap();
        let approved = [
            table.partitions[1].unique_guid,
            table.partitions[2].unique_guid,
        ];
        let plan = vmdk::plan(&table, geometry, &approved, head, tail).unwrap();
        let export = format!("{:?}", export(&plan).unwrap());
        // Windows' partition reads as zeros; the Linux ones map in place.
        assert!(export.contains("start: 1048576, len: 16777216, source: Zero"));
        assert!(export.contains(
            "start: 17825792, len: 16777216, source: Disk { offset: 17825792, writable: true }"
        ));
        assert!(export.contains(
            "start: 34603008, len: 16777216, source: Disk { offset: 34603008, writable: true }"
        ));
        assert_eq!(export.matches("writable: true").count(), 2);
    }
}
