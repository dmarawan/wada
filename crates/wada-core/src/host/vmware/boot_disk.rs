//! The VM's own boot disk. A new VM's firmware has no boot entries,
//! so it only looks for the fallback loader `EFI/BOOT/BOOTX64.EFI`, which
//! many Linux installs (Omarchy's Limine among them) do not have. Instead of
//! adding one to the person's ESP, Wada gives the VM a second, small disk:
//! a GPT with one ESP holding Limine as the fallback loader, set to start at
//! once the loader the PC's firmware starts natively, by the shared ESP's
//! partition GUID. The person's disk is never written, and a bootloader
//! update on the ESP needs nothing from Wada. VMware attaches the disk
//! independent-nonpersistent from a read-only file: what the guest writes
//! there is gone at power-off.

use std::io::{Cursor, Write};

use thiserror::Error;

use crate::fat::format::{FormatError, FormatOptions, format};
use crate::firewall::planner::encode;
use crate::gpt::strict::Geometry;
use crate::gpt::{GptPartition, GptTable};
use crate::guid::{Guid, types};
use crate::vhdx;

/// Files in the VM folder for the boot disk.
pub const BOOT_IMAGE: &str = "boot.img";
pub const BOOT_DESCRIPTOR: &str = "boot.vmdk";

/// Limine 11.4.1, x86-64 UEFI, unmodified; see assets/limine/README.md.
pub const LIMINE: &[u8] = include_bytes!("../../../assets/limine/BOOTX64.EFI");
pub const LIMINE_VERSION: &str = "11.4.1";
#[cfg(test)]
const LIMINE_SHA256: &str = "333f7a69379b1f47e019be215885cdc078b9edd6e9255cbe2f706d6c5ec0ef06";

const SECTOR: u64 = 512;
const MIB: u64 = 1 << 20;
/// FAT32 needs 65525 clusters; with 512-byte clusters that is 32 MiB of
/// data, plus its FATs. 36 MiB leaves room, and 1 MiB of GPT at each end.
const DISK_BYTES: u64 = 38 * MIB;
/// Fixed identities: the disk is the same for every VM and is rebuilt at
/// every start, so nothing about the host leaks into it.
const DISK_GUID: Guid = Guid::from_fields(
    0x5741_4441,
    0x0b00,
    0x4d30,
    [0x9a, 0x11, 0x57, 0x41, 0x44, 0x41, 0x42, 0x44],
);
const PARTITION_GUID: Guid = Guid::from_fields(
    0x5741_4441,
    0x0b00,
    0x4d30,
    [0x9a, 0x11, 0x57, 0x41, 0x44, 0x41, 0x45, 0x50],
);
const VOLUME_ID: u32 = 0x5741_4441;

#[derive(Debug, Error)]
pub enum BootDiskError {
    #[error(
        "the firmware's boot entry names {0:?}, which Wada cannot hand to Limine: it needs an \
         absolute .efi path of printable ASCII without $, #, quotes or empty parts"
    )]
    Path(String),
    #[error("could not write the boot disk's FAT volume: {0}")]
    Fat(#[from] FormatError),
    #[error("could not write the boot disk's partition table: {0}")]
    Gpt(String),
    #[error("could not encode the boot disk as VHDX: {0}")]
    Vhdx(#[from] vhdx::Error),
}

/// What the VM boots: the file at `path` on the partition `esp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootTarget {
    pub esp: Guid,
    pub path: String,
}

impl BootTarget {
    fn check(&self) -> Result<(), BootDiskError> {
        let p = &self.path;
        let bad = || BootDiskError::Path(p.clone());
        let b = p.as_bytes();
        if !p.starts_with('/')
            || p.len() > 255
            || b.len() < 6
            || !b[b.len() - 4..].eq_ignore_ascii_case(b".efi")
            || !p.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
            || p.contains(['$', '#', '"', '\'', '\\'])
            || p[1..]
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(bad());
        }
        Ok(())
    }
}

/// Limine's config: no menu, no wait, straight to the native loader.
pub fn limine_conf(target: &BootTarget) -> Result<String, BootDiskError> {
    target.check()?;
    let guid = target.esp.to_string().to_ascii_lowercase();
    Ok(format!(
        "# Written by Wada. Starts the bootloader the PC's firmware starts\n\
         # natively, from the shared ESP, so the VM boots like the PC does.\n\
         timeout: 0\n\
         quiet: yes\n\
         \n\
         /Boot the shared disk\n    \
         protocol: efi\n    \
         path: guid({guid}):{}\n",
        target.path
    ))
}

/// The whole boot disk: GPT, one ESP with Limine and its config, GPT
/// backup. The same target always gives the same bytes.
pub fn image(target: &BootTarget) -> Result<Vec<u8>, BootDiskError> {
    let conf = limine_conf(target)?;
    disk(
        &[
            ("EFI/BOOT/BOOTX64.EFI", LIMINE),
            ("EFI/BOOT/limine.conf", conf.as_bytes()),
        ],
        DISK_BYTES,
    )
}

/// Write the same GPT and ESP into a fixed VHDX. See [`vhdx::write_fixed`]
/// for destination and seed requirements.
pub fn write_vhdx(
    target: &BootTarget,
    out: &mut impl Write,
    seed: &[u8],
) -> Result<(), BootDiskError> {
    vhdx::write_fixed(&mut Cursor::new(image(target)?), out, seed)?;
    Ok(())
}

/// The smallest boot disk, in whole MiB, that holds `payload` bytes of
/// files besides Limine, with room for FAT's own structures.
pub fn disk_bytes_for(payload: u64) -> u64 {
    let needed = payload + LIMINE.len() as u64 + payload / 32 + 8 * MIB;
    needed.next_multiple_of(MIB).max(DISK_BYTES)
}

/// A boot disk of `bytes` (whole MiB, at least the default size): GPT, one
/// ESP holding `files`, GPT backup.
pub fn disk(files: &[(&str, &[u8])], bytes: u64) -> Result<Vec<u8>, BootDiskError> {
    partition_disk(types::EFI_SYSTEM, files, bytes)
}

// The Windows test needs a partition type Windows gives a drive letter.
#[cfg(test)]
fn gpt_image(type_guid: Guid, files: &[(&str, &[u8])]) -> Result<Vec<u8>, BootDiskError> {
    partition_disk(type_guid, files, DISK_BYTES)
}

fn partition_disk(
    type_guid: Guid,
    files: &[(&str, &[u8])],
    bytes: u64,
) -> Result<Vec<u8>, BootDiskError> {
    if bytes < DISK_BYTES || !bytes.is_multiple_of(MIB) {
        return Err(BootDiskError::Gpt(format!(
            "a boot disk of {bytes} bytes is not a whole number of MiB from 38 MiB"
        )));
    }
    let sectors = bytes / SECTOR;
    let first = MIB / SECTOR;
    let last = sectors - 1 - first;
    let table = GptTable {
        sector_size: SECTOR,
        disk_guid: DISK_GUID,
        partitions: vec![GptPartition {
            number: 1,
            type_guid,
            unique_guid: PARTITION_GUID,
            first_lba: first,
            last_lba: last,
            attributes: 0,
            name: "Wada boot".into(),
        }],
    };
    let geometry = Geometry {
        bytes,
        logical: SECTOR,
        physical: SECTOR,
        alignment_offset: 0,
    };
    let (primary, backup) =
        encode::metadata(&table, geometry).map_err(|e| BootDiskError::Gpt(e.to_string()))?;
    let volume = format(
        &FormatOptions {
            volume_bytes: (last - first + 1) * SECTOR,
            sector_size: SECTOR,
            volume_id: VOLUME_ID,
            hidden_sectors: first as u32,
            min_free_bytes: 0,
        },
        files,
    )?;
    let mut disk = primary;
    disk.extend_from_slice(&volume);
    disk.extend_from_slice(&backup);
    debug_assert_eq!(disk.len() as u64, bytes);
    Ok(disk)
}

/// The descriptor that serves [`BOOT_IMAGE`] read-only.
pub fn descriptor() -> String {
    let sectors = DISK_BYTES / SECTOR;
    let cylinders = sectors / (16 * 63);
    format!(
        "# Disk DescriptorFile\nversion=1\nencoding=\"UTF-8\"\nCID=fffffffe\n\
         parentCID=ffffffff\ncreateType=\"monolithicFlat\"\n\n# Extent description\n\
         RDONLY {sectors} FLAT \"{BOOT_IMAGE}\" 0\n\n# The Disk Data Base\n#DDB\n\n\
         ddb.adapterType = \"ide\"\nddb.geometry.cylinders = \"{cylinders}\"\n\
         ddb.geometry.heads = \"16\"\nddb.geometry.sectors = \"63\"\n\
         ddb.virtualHWVersion = \"4\"\n"
    )
}

#[cfg(test)]
mod tests;
