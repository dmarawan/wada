//! Seed a *fresh* OVMF 4M authenticated variable store. No efibootmgr,
//! host NVRAM or editing of guest-written variables. See UEFI 2.10 §3.1.3,
//! §10.3.5 and EDK II MdeModulePkg/Include/Guid/VariableFormat.h.

use super::{BootTarget, Error};
use crate::guid::Guid;

const STORE: Guid = Guid::from_fields(
    0xaaf32c78,
    0x947b,
    0x439a,
    [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
);
const GLOBAL: Guid = Guid::from_fields(
    0x8be4df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
const LOADER: &str = r"\EFI\Microsoft\Boot\bootmgfw.efi";

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn load_option(esp: BootTarget) -> Vec<u8> {
    let mut path = vec![4, 1, 42, 0]; // MEDIA_HARDDRIVE_DP
    path.extend(esp.slot.to_le_bytes());
    path.extend(esp.first_lba.to_le_bytes());
    path.extend(esp.blocks.to_le_bytes());
    path.extend(esp.guid.as_bytes());
    path.extend([2, 2]); // GPT, GUID signature
    let loader = utf16(LOADER);
    path.extend([4, 4]); // MEDIA_FILEPATH_DP
    path.extend(((loader.len() + 4) as u16).to_le_bytes());
    path.extend(loader);
    path.extend([0x7f, 0xff, 4, 0]);

    let mut option = 1u32.to_le_bytes().to_vec(); // LOAD_OPTION_ACTIVE
    option.extend((path.len() as u16).to_le_bytes());
    option.extend(utf16("Wada Windows"));
    option.extend(path);
    option
}

fn variable(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    let name = utf16(name);
    let start = out.len();
    out.extend([0xaa, 0x55, 0x3f, 0]); // valid, added
    out.extend(7u32.to_le_bytes()); // NV | BOOTSERVICE_ACCESS | RUNTIME_ACCESS
    out.resize(start + 36, 0); // no authenticated update metadata
    out.extend((name.len() as u32).to_le_bytes());
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(GLOBAL.as_bytes());
    out.extend(name);
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0xff);
}

pub(super) fn seed(template: &mut [u8], esp: BootTarget) -> Result<(), Error> {
    // Only support this known blank 4M template. Never overwrite existing
    // variables or interpret arbitrary variable chains from a previous VM.
    const FV_HEADER: usize = 72;
    const START: usize = FV_HEADER + 28;
    const END: usize = 0x40000;
    if template.len() != 0x84000
        || &template[40..44] != b"_FVH"
        || template[48..50] != (FV_HEADER as u16).to_le_bytes()
        || &template[72..88] != STORE.as_bytes()
        || template[88..92] != ((END - FV_HEADER) as u32).to_le_bytes()
        || template[92..94] != [0x5a, 0xfe]
        || template[START..END].iter().any(|&b| b != 0xff)
    {
        return Err(Error::Firmware);
    }
    let mut entries = vec![];
    variable(&mut entries, "Boot0000", &load_option(esp));
    variable(&mut entries, "BootOrder", &[0, 0]);
    template[START..START + entries.len()].copy_from_slice(&entries);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_option_selects_the_private_partition_and_windows_loader() {
        let esp = BootTarget {
            slot: 3,
            first_lba: 256,
            blocks: 65536,
            guid: Guid::from_bytes([0xbb; 16]),
        };
        let option = load_option(esp);
        assert_eq!(&option[..4], &[1, 0, 0, 0]);
        let path = &option[6 + utf16("Wada Windows").len()..];
        assert_eq!(option[4..6], (path.len() as u16).to_le_bytes());
        assert_eq!(&path[..8], &[4, 1, 42, 0, 3, 0, 0, 0]);
        assert_eq!(path[8..16], 256u64.to_le_bytes());
        assert_eq!(path[16..24], 65536u64.to_le_bytes());
        assert_eq!(path[24..40], [0xbb; 16]);
        assert_eq!(&path[40..44], &[2, 2, 4, 4]);
        assert_eq!(
            &path[46..path.len() - 4],
            utf16(r"\EFI\Microsoft\Boot\bootmgfw.efi")
        );
        assert_eq!(&path[path.len() - 4..], &[0x7f, 0xff, 4, 0]);
        assert!(seed(&mut [0; 128], esp).is_err());
    }
}
