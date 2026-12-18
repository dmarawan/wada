//! Encode only the first and last MiB. No allocation scales with disk size.

use std::io::{self, Read, Seek, SeekFrom};

use super::{MIB, PlanError, SLOTS};
use crate::crc32::crc32;
use crate::gpt::GptTable;
use crate::gpt::strict::{self, Geometry};

const ENTRY: usize = 128;
const ARRAY: usize = ENTRY * SLOTS as usize;
const HEADER: usize = 92;

pub(crate) fn metadata(
    view: &GptTable,
    geometry: Geometry,
) -> Result<(Vec<u8>, Vec<u8>), PlanError> {
    let mut primary = vec![0; MIB as usize];
    let mut backup = vec![0; MIB as usize];
    let sector = geometry.logical as usize;
    let last = geometry.bytes / geometry.logical - 1;
    protective_mbr(&mut primary[..512], last);

    let array = &mut primary[2 * sector..2 * sector + ARRAY];
    for p in &view.partitions {
        let offset = (p.number as usize - 1) * ENTRY;
        let entry = &mut array[offset..offset + ENTRY];
        entry[..16].copy_from_slice(p.type_guid.as_bytes());
        entry[16..32].copy_from_slice(p.unique_guid.as_bytes());
        entry[32..40].copy_from_slice(&p.first_lba.to_le_bytes());
        entry[40..48].copy_from_slice(&p.last_lba.to_le_bytes());
        entry[48..56].copy_from_slice(&p.attributes.to_le_bytes());
        for (dest, unit) in entry[56..]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(p.name.encode_utf16())
        {
            *dest = unit.to_le_bytes();
        }
    }
    let header_at = backup.len() - sector;
    backup[header_at - ARRAY..header_at].copy_from_slice(array);
    let checksum = crc32(array);
    let first_usable = MIB / geometry.logical;
    let last_usable = last - first_usable;
    let backup_array = last - ARRAY as u64 / geometry.logical;
    for (h, here, other, entries) in [
        (&mut primary[sector..sector + HEADER], 1, last, 2),
        (
            &mut backup[header_at..header_at + HEADER],
            last,
            1,
            backup_array,
        ),
    ] {
        h[..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&(HEADER as u32).to_le_bytes());
        h[24..32].copy_from_slice(&here.to_le_bytes());
        h[32..40].copy_from_slice(&other.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(view.disk_guid.as_bytes());
        h[72..80].copy_from_slice(&entries.to_le_bytes());
        h[80..84].copy_from_slice(&SLOTS.to_le_bytes());
        h[84..88].copy_from_slice(&(ENTRY as u32).to_le_bytes());
        h[88..92].copy_from_slice(&checksum.to_le_bytes());
        let crc = crc32(h);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
    }

    // The strict reader checks both copies byte for byte and requires every
    // unused slot to be zero. Equality includes each retained slot number.
    let mut reader = Metadata {
        primary: &primary,
        backup: &backup,
        bytes: geometry.bytes,
        pos: 0,
    };
    if strict::read(&mut reader, geometry)? != *view {
        return Err(PlanError::Mismatch);
    }
    Ok((primary, backup))
}

fn protective_mbr(mbr: &mut [u8], last: u64) {
    mbr[447..450].copy_from_slice(&[0, 2, 0]);
    mbr[450] = 0xee;
    // Conventional 255 heads and 63 sectors per track. UEFI specifies
    // all ones when the last LBA cannot be represented in CHS.
    let cylinder = last / (255 * 63);
    let end = if cylinder > 1023 {
        [0xff; 3]
    } else {
        [
            (last / 63 % 255) as u8,
            (last % 63 + 1) as u8 | ((cylinder >> 2) as u8 & 0xc0),
            cylinder as u8,
        ]
    };
    mbr[451..454].copy_from_slice(&end);
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    mbr[458..462].copy_from_slice(&u32::try_from(last).unwrap_or(u32::MAX).to_le_bytes());
    mbr[510..512].copy_from_slice(&[0x55, 0xaa]);
}

/// A sparse read-only view for the independent parser. Any read outside
/// the two private regions is an error, even on a multi-terabyte image.
pub(crate) struct Metadata<'a> {
    pub(crate) primary: &'a [u8],
    pub(crate) backup: &'a [u8],
    pub(crate) bytes: u64,
    pub(crate) pos: u64,
}

impl Seek for Metadata<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.pos = match from {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
            SeekFrom::End(n) => self.bytes.checked_add_signed(n),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

impl Read for Metadata<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let base = self.bytes - self.backup.len() as u64;
        let mut source = if self.pos >= self.bytes {
            return Ok(0);
        } else if self.pos >= base {
            &self.backup[(self.pos - base) as usize..]
        } else if self.pos < self.primary.len() as u64 {
            &self.primary[self.pos as usize..]
        } else {
            return Err(io::Error::other("GPT references non-metadata bytes"));
        };
        let n = source.read(buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}
