//! Admission requires agreement of both copies. Unlike the diagnostic reader,
//! never guess the sector size, fall back to a surviving copy or repair one.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};

use super::{
    GptError, GptTable, MAX_ENTRY_ARRAY, decode_entries, guid_at, read_at, u32_at, u64_at,
};
use crate::crc32::crc32;
use crate::guid::Guid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    pub bytes: u64,
    pub logical: u64,
    pub physical: u64,
    pub alignment_offset: u64,
}

impl Geometry {
    pub fn validate(self) -> Result<(), GptError> {
        if !matches!(
            (self.logical, self.physical),
            (512, 512 | 4096) | (4096, 4096)
        ) || self.alignment_offset != 0
            || !self.bytes.is_multiple_of(self.physical)
            || self.bytes < 4 * self.logical + 2 * 16384
        {
            return Err(GptError::Invalid("unsupported disk geometry"));
        }
        Ok(())
    }
}

/// Only the understood GPT 1.0 format is eligible for projection.
pub fn read<R: Read + Seek>(reader: &mut R, geometry: Geometry) -> Result<GptTable, GptError> {
    geometry.validate()?;
    if reader.seek(SeekFrom::End(0))? != geometry.bytes {
        return Err(GptError::Invalid("source and reported capacity differ"));
    }
    let sector = geometry.logical;
    let last = geometry.bytes / sector - 1;
    let mbr = read_at(reader, 0, sector as usize)?;
    check_pmbr(&mbr, last)?;

    let primary = read_at(reader, sector, sector as usize)?;
    let backup = read_at(reader, geometry.bytes - sector, sector as usize)?;
    let a = check_header(&primary, 1, last, sector)?;
    let b = check_header(&backup, last, 1, sector)?;
    if primary[40..72] != backup[40..72] || primary[80..92] != backup[80..92] {
        return Err(GptError::Invalid(
            "GPT copies describe different disks or arrays",
        ));
    }
    let entries = read_at(reader, a.offset, a.bytes)?;
    let mirror = read_at(reader, b.offset, b.bytes)?;
    if crc32(&entries) != u32_at(&primary, 88) || crc32(&mirror) != u32_at(&backup, 88) {
        return Err(GptError::BadEntriesChecksum);
    }
    if entries != mirror {
        return Err(GptError::Invalid("GPT entry arrays differ"));
    }
    let disk_guid = guid_at(&primary, 56);
    check_entries(
        &entries,
        disk_guid,
        u64_at(&primary, 40),
        u64_at(&primary, 48),
        geometry,
    )?;
    Ok(GptTable {
        sector_size: sector,
        disk_guid,
        partitions: decode_entries(&entries, 128)?,
    })
}

fn check_pmbr(mbr: &[u8], last: u64) -> Result<(), GptError> {
    // CHS encodings vary across tools. Check the authoritative LBA fields
    // and reject any secondary record, including a hybrid MBR. Bytes before
    // the first record are boot code and a disk signature, which UEFI
    // ignores and Windows fills in. Windows also sizes the record 0xFFFFFFFF
    // on every disk; that still covers the whole disk.
    let size = u32_at(mbr, 458);
    if mbr[510..512] != [0x55, 0xaa]
        || mbr[446] != 0
        || mbr[450] != 0xee
        || u32_at(mbr, 454) != 1
        || (size != u32::try_from(last).unwrap_or(u32::MAX) && size != u32::MAX)
        || mbr[462..510]
            .iter()
            .chain(&mbr[512..])
            .any(|&byte| byte != 0)
    {
        return Err(GptError::Invalid(
            "missing, hybrid or invalid protective MBR",
        ));
    }
    Ok(())
}

struct Array {
    offset: u64,
    bytes: usize,
}

fn check_header(h: &[u8], here: u64, other: u64, sector: u64) -> Result<Array, GptError> {
    if &h[..8] != b"EFI PART"
        || u32_at(h, 8) != 0x10000
        || u32_at(h, 12) != 92
        || u32_at(h, 20) != 0
        || h[92..].iter().any(|&b| b != 0)
    {
        return Err(GptError::Invalid(
            "unsupported GPT header or reserved fields",
        ));
    }
    let mut checked = h[..92].to_vec();
    checked[16..20].fill(0);
    if crc32(&checked) != u32_at(h, 16) {
        return Err(GptError::BadHeaderChecksum);
    }
    if u64_at(h, 24) != here || u64_at(h, 32) != other {
        return Err(GptError::Invalid("incorrect GPT header locations"));
    }
    let first = u64_at(h, 40);
    let last = u64_at(h, 48);
    let array = u64_at(h, 72);
    let bytes = u64::from(u32_at(h, 80)) * 128;
    if u32_at(h, 84) != 128 || !(16384..=MAX_ENTRY_ARRAY).contains(&bytes) {
        return Err(GptError::Invalid("unsupported GPT entry array dimensions"));
    }
    // Check in LBAs before multiplying any untrusted address by sector size.
    let end = array
        .checked_add(bytes.div_ceil(sector))
        .ok_or(GptError::Invalid("entry array address overflow"))?;
    if first > last
        || first < 2
        || last >= here.max(other)
        || (here == 1 && (array < 2 || end > first))
        || (here != 1 && (array <= last || end > here))
    {
        return Err(GptError::Invalid(
            "GPT metadata overlaps usable space or exceeds disk",
        ));
    }
    Ok(Array {
        offset: array * sector,
        bytes: bytes as usize,
    })
}

fn check_entries(
    entries: &[u8],
    disk: Guid,
    first: u64,
    last: u64,
    geometry: Geometry,
) -> Result<(), GptError> {
    let mut ids = HashSet::from([Guid::ZERO, disk]);
    if disk.is_zero() {
        return Err(GptError::Invalid("zero disk GUID"));
    }
    let mut ranges = Vec::new();
    let alignment = geometry.physical / geometry.logical;
    for e in entries.as_chunks::<128>().0 {
        if guid_at(e, 0).is_zero() {
            if e.iter().any(|&b| b != 0) {
                return Err(GptError::Invalid("nonempty unused GPT slot"));
            }
            continue;
        }
        if !ids.insert(guid_at(e, 16)) {
            return Err(GptError::Invalid("zero or duplicate partition identity"));
        }
        if u64_at(e, 48) & 0x0000_ffff_ffff_fff8 != 0 {
            return Err(GptError::Invalid("reserved GPT attribute bits"));
        }
        let start = u64_at(e, 32);
        let stop = u64_at(e, 40);
        if start < first || stop > last || start > stop {
            return Err(GptError::Invalid("partition outside usable range"));
        }
        // The drive rewrites whole physical sectors. A partition's first and
        // last physical sectors may hold free space, never GPT metadata;
        // sharing with another partition is checked below.
        if start / alignment * alignment < first || (stop / alignment + 1) * alignment - 1 > last {
            return Err(GptError::Invalid("partition shares a physical sector"));
        }
        // Never admit a name the diagnostic decoder would replace or truncate.
        let units = e[56..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&p| u16::from_le_bytes(p));
        if char::decode_utf16(units.take_while(|&u| u != 0)).any(|c| c.is_err()) {
            return Err(GptError::Invalid("invalid UTF-16 partition name"));
        }
        ranges.push((start, stop));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[0].1 >= w[1].0) {
        return Err(GptError::Invalid("overlapping partitions"));
    }
    if ranges
        .windows(2)
        .any(|w| w[0].1 / alignment >= w[1].0 / alignment)
    {
        return Err(GptError::Invalid("partition shares a physical sector"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
