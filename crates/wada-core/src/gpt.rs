//! Read-only parsing of GPT partition tables.
//!
//! Works on anything that implements `Read + Seek`: a block device opened
//! read-only, or a disk image file in tests.

use std::io::{self, Read, Seek, SeekFrom};

use serde::Serialize;
use thiserror::Error;

use crate::crc32::crc32;
use crate::guid::Guid;

pub mod strict;

/// Sector sizes tried, in order, when the caller does not know the real one.
pub const COMMON_SECTOR_SIZES: [u64; 2] = [512, 4096];

/// The largest partition entry array Wada will read (real tables use 16 KiB).
const MAX_ENTRY_ARRAY: u64 = 1024 * 1024;

#[derive(Debug, Error)]
pub enum GptError {
    #[error("could not read the disk: {0}")]
    Io(#[from] io::Error),
    #[error("the GPT header checksum is wrong")]
    BadHeaderChecksum,
    #[error("the GPT partition entries checksum is wrong")]
    BadEntriesChecksum,
    #[error("the GPT header is not valid: {0}")]
    Invalid(&'static str),
}

/// What sits at the start of a disk.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PartitionTable {
    Gpt(GptTable),
    /// An old-style MBR table, which Wada does not support yet.
    Mbr,
    /// No partition table Wada recognizes.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GptTable {
    pub sector_size: u64,
    pub disk_guid: Guid,
    pub partitions: Vec<GptPartition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GptPartition {
    /// 1-based position in the entry array: the number Linux puts after the
    /// disk name (`sda3`, `nvme0n1p3`).
    pub number: u32,
    pub type_guid: Guid,
    pub unique_guid: Guid,
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
}

impl GptPartition {
    pub fn offset(&self, sector_size: u64) -> u64 {
        self.first_lba * sector_size
    }

    pub fn size(&self, sector_size: u64) -> u64 {
        (self.last_lba + 1 - self.first_lba) * sector_size
    }
}

/// Reads the partition table, trying each sector size until a GPT header is
/// found. Pass the device's logical block size when it is known.
pub fn read_table<R: Read + Seek>(
    reader: &mut R,
    sector_sizes: &[u64],
) -> Result<PartitionTable, GptError> {
    let mbr = read_at(reader, 0, 512)?;
    let has_signature = mbr[510] == 0x55 && mbr[511] == 0xAA;
    let protective = has_signature && (0..4).any(|i| mbr[446 + i * 16 + 4] == 0xEE);

    for &sector_size in sector_sizes {
        let header = match read_at(reader, sector_size, sector_size as usize) {
            Ok(header) => header,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => continue,
            Err(err) => return Err(err.into()),
        };
        if &header[..8] == b"EFI PART" {
            return parse_gpt(reader, &header, sector_size).map(PartitionTable::Gpt);
        }
    }

    if has_signature && !protective {
        Ok(PartitionTable::Mbr)
    } else {
        Ok(PartitionTable::None)
    }
}

fn parse_gpt<R: Read + Seek>(
    reader: &mut R,
    header: &[u8],
    sector_size: u64,
) -> Result<GptTable, GptError> {
    let header_size = u32_at(header, 12) as usize;
    if header_size < 92 || header_size > header.len() {
        return Err(GptError::Invalid("header size out of range"));
    }
    let mut checked = header[..header_size].to_vec();
    checked[16..20].fill(0);
    if crc32(&checked) != u32_at(header, 16) {
        return Err(GptError::BadHeaderChecksum);
    }

    let disk_guid = guid_at(header, 56);
    let entries_lba = u64_at(header, 72);
    let entry_count = u64::from(u32_at(header, 80));
    let entry_size = u64::from(u32_at(header, 84));
    let entries_crc = u32_at(header, 88);

    if entry_size < 128 || entry_size % 8 != 0 {
        return Err(GptError::Invalid("entry size out of range"));
    }
    let array_len = entry_count * entry_size;
    if array_len > MAX_ENTRY_ARRAY {
        return Err(GptError::Invalid("entry array too large"));
    }

    let array = read_at(reader, entries_lba * sector_size, array_len as usize)?;
    if crc32(&array) != entries_crc {
        return Err(GptError::BadEntriesChecksum);
    }

    Ok(GptTable {
        sector_size,
        disk_guid,
        partitions: decode_entries(&array, entry_size as usize)?,
    })
}

fn decode_entries(array: &[u8], entry_size: usize) -> Result<Vec<GptPartition>, GptError> {
    let mut partitions = Vec::new();
    for (index, entry) in array.chunks_exact(entry_size).enumerate() {
        let type_guid = guid_at(entry, 0);
        if type_guid.is_zero() {
            continue;
        }
        let first_lba = u64_at(entry, 32);
        let last_lba = u64_at(entry, 40);
        if last_lba < first_lba {
            return Err(GptError::Invalid("a partition ends before it starts"));
        }
        partitions.push(GptPartition {
            number: index as u32 + 1,
            type_guid,
            unique_guid: guid_at(entry, 16),
            first_lba,
            last_lba,
            attributes: u64_at(entry, 48),
            name: utf16_name(&entry[56..128]),
        });
    }

    Ok(partitions)
}

/// Reads exactly `len` bytes at `offset`.
pub fn read_at<R: Read + Seek>(reader: &mut R, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn u32_at(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().expect("8 bytes"))
}

fn guid_at(buf: &[u8], at: usize) -> Guid {
    Guid::from_bytes(buf[at..at + 16].try_into().expect("16 bytes"))
}

fn utf16_name(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::guid::types;
    use crate::testutil::{DiskImage, Part};

    #[test]
    fn reads_partitions_from_an_image() {
        let image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(Part::new(types::EFI_SYSTEM, 2048, 4095, "EFI"))
            .partition(Part::new(
                types::MICROSOFT_BASIC_DATA,
                4096,
                65535,
                "Basic data partition",
            ))
            .build();

        let table = read_table(&mut Cursor::new(image), &COMMON_SECTOR_SIZES).unwrap();
        let PartitionTable::Gpt(gpt) = table else {
            panic!("expected GPT, got {table:?}");
        };
        assert_eq!(gpt.sector_size, 512);
        assert_eq!(gpt.partitions.len(), 2);
        assert_eq!(gpt.partitions[0].number, 1);
        assert_eq!(gpt.partitions[0].type_guid, types::EFI_SYSTEM);
        assert_eq!(gpt.partitions[1].name, "Basic data partition");
        assert_eq!(gpt.partitions[1].size(512), 61440 * 512);
    }

    #[test]
    fn finds_gpt_on_4k_sector_disks() {
        let image = DiskImage::new(64 * 1024 * 1024, 4096)
            .partition(Part::new(types::LINUX_FILESYSTEM, 256, 8191, "root"))
            .build();
        let table = read_table(&mut Cursor::new(image), &COMMON_SECTOR_SIZES).unwrap();
        let PartitionTable::Gpt(gpt) = table else {
            panic!("expected GPT");
        };
        assert_eq!(gpt.sector_size, 4096);
        assert_eq!(gpt.partitions[0].offset(4096), 256 * 4096);
    }

    #[test]
    fn keeps_partition_numbers_when_entries_have_gaps() {
        let image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(Part::new(types::EFI_SYSTEM, 2048, 4095, "EFI"))
            .empty_entry()
            .partition(Part::new(types::LINUX_FILESYSTEM, 4096, 8191, "root"))
            .build();
        let PartitionTable::Gpt(gpt) =
            read_table(&mut Cursor::new(image), &COMMON_SECTOR_SIZES).unwrap()
        else {
            panic!("expected GPT");
        };
        let numbers: Vec<u32> = gpt.partitions.iter().map(|p| p.number).collect();
        assert_eq!(numbers, [1, 3]);
    }

    #[test]
    fn rejects_a_corrupted_header() {
        let mut image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(Part::new(types::EFI_SYSTEM, 2048, 4095, "EFI"))
            .build();
        image[512 + 40] ^= 0xFF;
        let err = read_table(&mut Cursor::new(image), &COMMON_SECTOR_SIZES).unwrap_err();
        assert!(matches!(err, GptError::BadHeaderChecksum));
    }

    #[test]
    fn rejects_corrupted_entries() {
        let mut image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(Part::new(types::EFI_SYSTEM, 2048, 4095, "EFI"))
            .build();
        image[2 * 512 + 60] ^= 0xFF;
        let err = read_table(&mut Cursor::new(image), &COMMON_SECTOR_SIZES).unwrap_err();
        assert!(matches!(err, GptError::BadEntriesChecksum));
    }

    #[test]
    fn recognizes_plain_mbr_and_blank_disks() {
        let mut mbr = vec![0u8; 1024 * 1024];
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        mbr[446 + 4] = 0x07; // NTFS partition type, not protective
        assert!(matches!(
            read_table(&mut Cursor::new(mbr), &COMMON_SECTOR_SIZES).unwrap(),
            PartitionTable::Mbr
        ));

        let blank = vec![0u8; 1024 * 1024];
        assert!(matches!(
            read_table(&mut Cursor::new(blank), &COMMON_SECTOR_SIZES).unwrap(),
            PartitionTable::None
        ));
    }
}
