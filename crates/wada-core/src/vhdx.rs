//! Fixed, standalone MS-VHDX v1 images. All offsets are in bytes.
//! See [MS-VHDX] sections 2.2 (headers), 2.5 (BAT) and 2.6 (metadata).
//!
//! [MS-VHDX]: https://learn.microsoft.com/openspecs/windows_protocols/ms-vhdx/

use std::io::{self, Read, Seek, SeekFrom, Write};

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::guid::Guid;

const MIB: u64 = 1 << 20;
const SLOT: usize = 64 << 10;
const LOG: u64 = MIB;
const METADATA: u64 = 2 * MIB;
const BAT: u64 = 3 * MIB;
const LOGICAL: u32 = 512;
const PHYSICAL: u32 = 4096;
// A bitmap holds 2^23 bits, each describing one logical sector.
const CHUNK_RATIO: u64 = (1 << 23) * LOGICAL as u64 / MIB;

const BAT_ID: Guid = Guid::from_fields(
    0x2dc27766,
    0xf623,
    0x4200,
    [0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08],
);
const METADATA_ID: Guid = Guid::from_fields(
    0x8b7ca206,
    0x4790,
    0x4b9a,
    [0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e],
);
const PARAMETERS: Guid = Guid::from_fields(
    0xcaa16737,
    0xfa36,
    0x4d43,
    [0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b],
);
const SIZE: Guid = Guid::from_fields(
    0x2fa54224,
    0xcd1b,
    0x4876,
    [0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8],
);
const PAGE_83: Guid = Guid::from_fields(
    0xbeca12ab,
    0xb2e6,
    0x4523,
    [0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46],
);
const LOGICAL_ID: Guid = Guid::from_fields(
    0x8141bf1d,
    0xa96f,
    0x4709,
    [0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f],
);
const PHYSICAL_ID: Guid = Guid::from_fields(
    0xcda348c7,
    0x445d,
    0x4471,
    [0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56],
);

#[derive(Debug, Error)]
pub enum Error {
    #[error("a fixed VHDX needs a whole number of MiB from 1 MiB to 64 TiB, got {0} bytes")]
    Size(u64),
    #[error("VHDX image I/O failed: {0}")]
    Io(#[from] io::Error),
}

/// Encode the whole raw image into an empty destination. Use a different seed
/// for each distinct disk revision so the write GUIDs change with its contents.
/// Discard partial output on error.
pub fn write_fixed(
    raw: &mut (impl Read + Seek),
    out: &mut impl Write,
    seed: &[u8],
) -> Result<(), Error> {
    let size = raw.seek(SeekFrom::End(0))?;
    if size == 0 || size > 64 << 40 || !size.is_multiple_of(MIB) {
        return Err(Error::Size(size));
    }
    raw.rewind()?;
    let blocks = size / MIB;
    // Standalone disks have a bitmap slot between chunks, none after the last.
    // At 64 TiB this is still under 513 MiB, within a u32 region length.
    let entries = blocks + (blocks - 1) / CHUNK_RATIO;
    let bat_len = (entries * 8).next_multiple_of(MIB);
    let mut buf = vec![0; MIB as usize];
    headers(&mut buf, seed, bat_len as u32);
    out.write_all(&buf)?;
    buf.fill(0);
    out.write_all(&buf)?; // Empty log, LogGuid is zero in both headers.
    metadata(&mut buf, size, seed);
    out.write_all(&buf)?;
    write_bat(out, &mut buf, blocks, bat_len)?;
    if io::copy(&mut raw.take(size), out)? != size {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "raw image shrank").into());
    }
    out.flush()?;
    Ok(())
}

fn write_bat(out: &mut impl Write, buf: &mut [u8], blocks: u64, bat_len: u64) -> io::Result<()> {
    let mut block = 0;
    for page in 0..bat_len / MIB {
        buf.fill(0);
        for (i, entry) in buf.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            if block == blocks {
                break;
            }
            let slot = page * (MIB / 8) + i as u64;
            if slot % (CHUNK_RATIO + 1) == CHUNK_RATIO {
                continue; // SB_BLOCK_NOT_PRESENT
            }
            let offset = BAT + bat_len + block * MIB;
            *entry = (offset | 6).to_le_bytes(); // PAYLOAD_BLOCK_FULLY_PRESENT
            block += 1;
        }
        out.write_all(buf)?;
    }
    Ok(())
}

fn id(seed: &[u8], purpose: &[u8]) -> Guid {
    let hash = Sha256::new()
        .chain_update(b"Wada VHDX v1")
        .chain_update(purpose)
        .chain_update(seed)
        .finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash[..16]);
    // Version 8 (application-defined), RFC variant, little-endian GUID fields.
    bytes[7] = bytes[7] & 0x0f | 0x80;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    Guid::from_bytes(bytes)
}

fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f63b78 * (crc & 1));
        }
    }
    !crc
}

fn seal(buf: &mut [u8]) {
    let checksum = crc32c(buf);
    buf[4..8].copy_from_slice(&checksum.to_le_bytes());
}

fn headers(buf: &mut [u8], seed: &[u8], bat_len: u32) {
    buf[..16].copy_from_slice(b"vhdxfileW\0a\0d\0a\0");
    for sequence in [1u64, 2] {
        let start = sequence as usize * SLOT;
        let h = &mut buf[start..start + 4096];
        h[..4].copy_from_slice(b"head");
        h[8..16].copy_from_slice(&sequence.to_le_bytes());
        h[16..32].copy_from_slice(id(seed, b"file").as_bytes());
        h[32..48].copy_from_slice(id(seed, b"data").as_bytes());
        h[66..68].copy_from_slice(&1u16.to_le_bytes());
        h[68..72].copy_from_slice(&(MIB as u32).to_le_bytes());
        h[72..80].copy_from_slice(&LOG.to_le_bytes());
        seal(h);
    }

    let table = &mut buf[3 * SLOT..4 * SLOT];
    table[..4].copy_from_slice(b"regi");
    table[8..12].copy_from_slice(&2u32.to_le_bytes());
    for (entry, (guid, offset, len)) in table[16..]
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip([(BAT_ID, BAT, bat_len), (METADATA_ID, METADATA, MIB as u32)])
    {
        entry[..16].copy_from_slice(guid.as_bytes());
        entry[16..24].copy_from_slice(&offset.to_le_bytes());
        entry[24..28].copy_from_slice(&len.to_le_bytes());
        entry[28..32].copy_from_slice(&1u32.to_le_bytes());
    }
    seal(table);
    buf.copy_within(3 * SLOT..4 * SLOT, 4 * SLOT);
}

fn metadata(buf: &mut [u8], size: u64, seed: &[u8]) {
    const REQUIRED: u32 = 4;
    const VIRTUAL_DISK: u32 = REQUIRED | 2;
    let mut params = [0; 8];
    params[..4].copy_from_slice(&(MIB as u32).to_le_bytes());
    params[4] = 1; // LeaveBlocksAllocated, no parent
    let page = id(seed, b"page83");
    let items: [(Guid, u32, &[u8]); 5] = [
        (PARAMETERS, REQUIRED, &params),
        (SIZE, VIRTUAL_DISK, &size.to_le_bytes()),
        (PAGE_83, VIRTUAL_DISK, page.as_bytes()),
        (LOGICAL_ID, VIRTUAL_DISK, &LOGICAL.to_le_bytes()),
        (PHYSICAL_ID, VIRTUAL_DISK, &PHYSICAL.to_le_bytes()),
    ];
    let (table, mut data) = buf.split_at_mut(SLOT);
    table[..8].copy_from_slice(b"metadata");
    table[10..12].copy_from_slice(&(items.len() as u16).to_le_bytes());
    let mut offset = SLOT as u32;
    for (entry, (guid, flags, value)) in table[32..].as_chunks_mut::<32>().0.iter_mut().zip(items) {
        entry[..16].copy_from_slice(guid.as_bytes());
        entry[16..20].copy_from_slice(&offset.to_le_bytes());
        entry[20..24].copy_from_slice(&(value.len() as u32).to_le_bytes());
        entry[24..28].copy_from_slice(&flags.to_le_bytes());
        data[..value.len()].copy_from_slice(value);
        data = &mut data[value.len()..];
        offset += value.len() as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn castagnoli_vectors() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), 0xe3069283);
        assert_eq!(crc32c(&[0; 32]), 0x8a9136aa);
    }

    fn check_crc(bytes: &[u8]) {
        let mut copy = bytes.to_vec();
        copy[4..8].fill(0);
        assert_eq!(bytes[4..8], crc32c(&copy).to_le_bytes());
    }

    #[test]
    fn fixed_layout_and_identity() {
        let encode = |seed: &[u8]| {
            let mut out = Vec::new();
            write_fixed(&mut Cursor::new(vec![0xab; MIB as usize]), &mut out, seed).unwrap();
            out
        };
        let image = encode(b"one");
        assert!(image == encode(b"one"));
        let other = encode(b"two");
        assert_eq!(image.len(), 5 << 20);
        assert_eq!(&image[..8], b"vhdxfile");
        for (start, seq) in [(65536, 1u64), (131072, 2)] {
            let h = &image[start..start + 4096];
            assert_eq!(&h[..4], b"head");
            check_crc(h);
            assert_eq!(h[8..16], seq.to_le_bytes());
            assert_ne!(h[16..32], h[32..48]);
            assert_eq!(h[16..48], image[65536 + 16..65536 + 48]);
            assert_ne!(h[16..48], other[start + 16..start + 48]);
            assert_eq!(h[48..66], [0; 18]);
            assert_eq!(h[66..68], 1u16.to_le_bytes());
            assert_eq!(h[68..72], (1u32 << 20).to_le_bytes());
            assert_eq!(h[72..80], (1u64 << 20).to_le_bytes());
        }
        let table = &image[196608..262144];
        assert_eq!(&table[..4], b"regi");
        check_crc(table);
        assert!(table == &image[262144..327680]);
        let items = (2 << 20) + 65536;
        assert_eq!(image[items + 4..items + 8], 1u32.to_le_bytes());
        assert_ne!(image[items + 16..items + 32], other[items + 16..items + 32]);
        assert_eq!(image[items + 32..items + 36], 512u32.to_le_bytes());
        assert_eq!(image[items + 36..items + 40], 4096u32.to_le_bytes());
        assert!(image[4 << 20..].iter().all(|&b| b == 0xab));
    }

    #[test]
    fn bitmap_slot_between_chunks() {
        let mut bat = Vec::new();
        write_bat(&mut bat, &mut vec![0; MIB as usize], 4097, MIB).unwrap();
        let entries = bat.as_chunks::<8>().0;
        assert_eq!(u64::from_le_bytes(entries[4095]), 4099 * MIB + 6);
        assert_eq!(entries[4096], [0; 8]);
        assert_eq!(u64::from_le_bytes(entries[4097]), 4100 * MIB + 6);
        assert_eq!(entries[4098], [0; 8]);
    }

    #[test]
    fn reject_invalid_sizes_before_writing() {
        for len in [0, 512, (1 << 20) + 1] {
            let mut out = Vec::new();
            assert!(matches!(
                write_fixed(&mut Cursor::new(vec![0; len]), &mut out, b"x"),
                Err(Error::Size(_))
            ));
            assert!(out.is_empty());
        }
    }
}
