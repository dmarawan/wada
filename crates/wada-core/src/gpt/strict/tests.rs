use super::*;
use crate::gpt::{PartitionTable, read_table};
use crate::guid::types;
use crate::testutil::{DiskImage, Part};
use std::io::Cursor;

const GEOMETRY: Geometry = Geometry {
    bytes: 128 * 1024,
    logical: 512,
    physical: 4096,
    alignment_offset: 0,
};
const BACK: usize = GEOMETRY.bytes as usize - 512;
const ARRAY: usize = 16384;

fn disk() -> Vec<u8> {
    DiskImage::new(GEOMETRY.bytes as usize, 512)
        .partition(Part::new(types::EFI_SYSTEM, 40, 79, "esp"))
        .empty_entry()
        .partition(Part::new(types::LINUX_FILESYSTEM, 80, 159, "host"))
        .build()
}

fn rehash(header: &mut [u8]) {
    header[16..20].fill(0);
    let crc = crc32(&header[..92]);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
}

fn read_image(bytes: &[u8]) -> Result<GptTable, GptError> {
    read(&mut Cursor::new(bytes), GEOMETRY)
}

#[test]
fn requires_pmbr_and_every_checksum_but_diagnostics_can_read_a_lone_primary() {
    let mut bytes = disk();
    assert_eq!(read_image(&bytes).unwrap().partitions[1].number, 3);
    for i in [
        446,
        450,
        454,
        458,
        466,
        510,
        512 + 16,
        1024,
        BACK - ARRAY,
        BACK + 16,
    ] {
        bytes[i] ^= 1;
        assert!(read_image(&bytes).is_err(), "offset {i}");
        bytes[i] ^= 1;
    }
    bytes[BACK..].fill(0);
    assert!(read_image(&bytes).is_err());
    assert!(matches!(
        read_table(&mut Cursor::new(bytes), &[512]),
        Ok(PartitionTable::Gpt(_))
    ));
}

#[test]
fn accepts_the_protective_mbr_windows_writes() {
    // Sector 0 of a disk that Windows' diskpart converted to GPT: a disk
    // signature at 440 and a record sized 0xFFFFFFFF on a small disk.
    let mut bytes = disk();
    bytes[440..446].copy_from_slice(&[0xcb, 0xcb, 0x64, 0x04, 0, 0]);
    bytes[446..462].copy_from_slice(&[
        0x00, 0x00, 0x02, 0x00, 0xee, 0xfe, 0x3f, 0x81, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
    ]);
    assert_eq!(read_image(&bytes).unwrap().partitions.len(), 2);
    // Any other size, or a second record, is still refused.
    bytes[458..462].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    assert!(read_image(&bytes).is_err());
    bytes[458..462].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[462 + 4] = 0x83;
    assert!(read_image(&bytes).is_err());
}

#[test]
fn rejects_inconsistent_or_dangerous_headers_even_with_valid_crc() {
    for (at, field, value) in [
        (512, 24, 2u64),
        (512, 32, 254),
        (BACK, 24, 1),
        (BACK, 32, 2),
        (512, 40, 33),
        (BACK, 48, 223),
        (512, 72, 1),
        (BACK, 72, 224),
        (512, 72, u64::MAX),
        (BACK, 72, u64::MAX - 20),
        (BACK, 40, 35),
        (BACK, 56, 0xac),
        (512, 80, u64::MAX),
    ] {
        let mut bytes = disk();
        bytes[at + field..at + field + 8].copy_from_slice(&value.to_le_bytes());
        rehash(&mut bytes[at..]);
        assert!(read_image(&bytes).is_err(), "header {at} field {field}");
    }
    let mut bytes = disk();
    bytes[BACK - ARRAY + 56] ^= 1;
    let crc = crc32(&bytes[BACK - ARRAY..BACK]);
    bytes[BACK + 88..BACK + 92].copy_from_slice(&crc.to_le_bytes());
    rehash(&mut bytes[BACK..]);
    assert!(read_image(&bytes).is_err());
}

#[test]
fn rejects_overlaps_bad_ids_and_unaligned_or_out_of_range_entries_in_both_copies() {
    for (field, value) in [
        (16, 0u64),
        (16, 1),
        (16, 0xab),
        (32, 32),
        (32, 72),
        (32, 160),
        (40, u64::MAX),
        (48, 8),
        (56, 0xd800),
    ] {
        let mut bytes = disk();
        for (array, header) in [(1024, 512), (BACK - ARRAY, BACK)] {
            let start = array + 2 * 128 + field;
            bytes[start..start + 8].copy_from_slice(&value.to_le_bytes());
            let crc = crc32(&bytes[array..array + ARRAY]);
            bytes[header + 88..header + 92].copy_from_slice(&crc.to_le_bytes());
            rehash(&mut bytes[header..]);
        }
        assert!(read_image(&bytes).is_err(), "field {field} value {value}");
    }
}

/// A partition may end or start inside a physical sector whose rest is free
/// (such as an ESP one 512-byte sector past 2 GiB), never one that holds
/// another partition or GPT metadata.
#[test]
fn physical_sectors_are_never_shared() {
    let image = |a: (u64, u64), b: (u64, u64)| {
        let bytes = DiskImage::new(GEOMETRY.bytes as usize, 512)
            .partition(Part::new(types::EFI_SYSTEM, a.0, a.1, "esp"))
            .partition(Part::new(types::LINUX_FILESYSTEM, b.0, b.1, "host"))
            .build();
        read_image(&bytes)
    };
    for ok in [
        ((40, 82), (88, 159)),
        ((40, 79), (81, 159)),
        ((40, 79), (80, 158)),
        ((40, 79), (80, 215)),
    ] {
        image(ok.0, ok.1).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
    }
    for shared in [
        // With the other partition.
        ((40, 82), (83, 159)),
        ((40, 87), (85, 159)),
        // With the primary entry array (LBAs 2 to 33) or the backup one.
        ((34, 79), (80, 159)),
        ((35, 79), (80, 159)),
        ((40, 79), (80, 217)),
    ] {
        assert!(image(shared.0, shared.1).is_err(), "{shared:?}");
    }
}

#[test]
fn rejects_invalid_geometry_and_changed_capacity_before_reading() {
    for geometry in [
        Geometry {
            logical: 0,
            ..GEOMETRY
        },
        Geometry {
            logical: 4096,
            physical: 512,
            ..GEOMETRY
        },
        Geometry {
            physical: 8192,
            ..GEOMETRY
        },
        Geometry {
            alignment_offset: 512,
            ..GEOMETRY
        },
        Geometry {
            bytes: u64::MAX,
            ..GEOMETRY
        },
        Geometry {
            bytes: GEOMETRY.bytes - 512,
            ..GEOMETRY
        },
        Geometry {
            bytes: 4096,
            ..GEOMETRY
        },
    ] {
        assert!(geometry.validate().is_err());
    }
    let mut bytes = disk();
    bytes.truncate(BACK - 1);
    assert!(read_image(&bytes).is_err());
}
