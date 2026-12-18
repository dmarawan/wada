//! A read-only reader for registry hive files ("regf"), only as far as BCD
//! stores need. A guest can write its ESP, so the file is untrusted: every
//! offset and length is bounded by the hive, the tree is walked with depth and
//! count limits, and a cell reached twice is a cycle, not a second key.
//!
//! Layout as documented by Maxim Suhanov's "Windows registry file format
//! specification" (github.com/msuhanov/regf), which matches Windows' own
//! files in the bcd-fixtures CI job.

use std::collections::HashSet;
use std::ops::Range;

use thiserror::Error;

/// The base block; cell offsets count from its end.
pub const BASE: usize = 4096;
const BIN_HEADER: usize = 32;
/// A BCD is four levels deep (root, Objects, object, Elements, element).
const MAX_DEPTH: usize = 16;
const MAX_KEYS: usize = 65_536;
const MAX_VALUES: usize = 262_144;
/// No BCD value comes near this; larger data is refused rather than read.
const MAX_DATA: usize = 1 << 20;
/// Data larger than this lives in "db" segments of at most this many bytes
/// (hive format 1.4 and later).
const BIG_DATA_SEGMENT: usize = 16_344;

const KEY_COMP_NAME: u16 = 0x0020;
const VALUE_COMP_NAME: u16 = 0x0001;
const NONE: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HiveError {
    #[error("not a registry hive: {0}")]
    Invalid(&'static str),
    #[error("the hive's base block checksum is wrong")]
    Checksum,
    #[error("the hive was not saved cleanly and needs its log files")]
    Dirty,
    #[error("hive cell at {offset:#x}: {reason}")]
    Cell { offset: u32, reason: &'static str },
    #[error("the hive is beyond Wada's limits: {0}")]
    Limit(&'static str),
}

fn cell_error(offset: u32, reason: &'static str) -> HiveError {
    HiveError::Cell { offset, reason }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The base block checksum: XOR of its first 127 dwords, with 0 and all ones
/// remapped as Windows does.
pub fn checksum(base: &[u8]) -> u32 {
    let (words, _) = base[..508].as_chunks::<4>();
    match words.iter().fold(0, |x, w| x ^ u32::from_le_bytes(*w)) {
        0 => 1,
        0xFFFF_FFFF => 0xFFFF_FFFE,
        x => x,
    }
}

/// A key as read from the hive. Names keep the hive's spelling; compare them
/// ignoring ASCII case, as the registry does.
#[derive(Debug, Clone)]
pub struct Key {
    pub name: String,
    pub subkeys: Vec<Key>,
    pub values: Vec<Value>,
}

impl Key {
    pub fn subkey(&self, name: &str) -> Option<&Key> {
        self.subkeys
            .iter()
            .find(|k| k.name.eq_ignore_ascii_case(name))
    }

    pub fn value(&self, name: &str) -> Option<&Value> {
        self.values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, Clone)]
pub struct Value {
    pub name: String,
    /// REG_SZ is 1, REG_BINARY 3, REG_DWORD 4, REG_MULTI_SZ 7.
    pub kind: u32,
    pub data: Vec<u8>,
    /// Where `data` lies in the file, in order, so it can be patched in place.
    pub at: Vec<Range<usize>>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    /// Bins as half-open ranges of cell offsets.
    bins: Vec<Range<u32>>,
    minor: u32,
    keys: HashSet<u32>,
    values: usize,
}

/// Reads the whole hive and returns its root key.
pub fn read(bytes: &[u8]) -> Result<Key, HiveError> {
    let (mut reader, root) = open(bytes)?;
    reader.key(root, 0)
}

/// Read a single value from a clean hive. Windows SOFTWARE and SYSTEM
/// exceed the limits of the full BCD tree walk. Never raise those limits.
pub fn value_at(bytes: &[u8], path: &[&str], value: &str) -> Result<Value, HiveError> {
    let (reader, mut at) = open(bytes)?;
    if path.len() > MAX_DEPTH {
        return Err(HiveError::Limit("path depth"));
    }
    let key = |offset| {
        let (nk, _) = reader.cell(offset)?;
        if nk.len() < 76 || &nk[..2] != b"nk" {
            return Err(cell_error(offset, "not a key"));
        }
        Ok(nk)
    };
    for part in path {
        let nk = key(at)?;
        let count = u32_at(nk, 20) as usize;
        let mut children = vec![];
        if count > 0 {
            reader.subkey_list(u32_at(nk, 28), &mut children, false)?;
        }
        if children.len() != count {
            return Err(cell_error(at, "wrong number of subkeys"));
        }
        let mut found = None;
        for child in children {
            let nk = key(child)?;
            let bytes = nk
                .get(76..76 + u16_at(nk, 72) as usize)
                .ok_or(cell_error(child, "bad name"))?;
            let name = decode_name(bytes, u16_at(nk, 2) & KEY_COMP_NAME != 0)
                .ok_or(cell_error(child, "bad name"))?;
            if name.eq_ignore_ascii_case(part) && found.replace(child).is_some() {
                return Err(cell_error(at, "ambiguous key"));
            }
        }
        at = found.ok_or(cell_error(at, "missing key"))?;
    }
    let nk = key(at)?;
    let count = u32_at(nk, 36) as usize;
    if count == 0 || count > MAX_VALUES {
        return Err(cell_error(at, "invalid value count"));
    }
    let (list, _) = reader.cell(u32_at(nk, 40))?;
    let entries = list
        .get(..count * 4)
        .ok_or(cell_error(at, "short value list"))?;
    let mut result = None;
    for entry in entries.as_chunks::<4>().0 {
        let item = reader.value(u32::from_le_bytes(*entry))?;
        if item.name.eq_ignore_ascii_case(value) && result.replace(item).is_some() {
            return Err(cell_error(at, "ambiguous value"));
        }
    }
    result.ok_or(cell_error(at, "missing value"))
}

fn open(bytes: &[u8]) -> Result<(Reader<'_>, u32), HiveError> {
    if bytes.len() < BASE {
        return Err(HiveError::Invalid("shorter than a base block"));
    }
    let base = &bytes[..BASE];
    if &base[..4] != b"regf" {
        return Err(HiveError::Invalid("no regf signature"));
    }
    if checksum(base) != u32_at(base, 508) {
        return Err(HiveError::Checksum);
    }
    if u32_at(base, 4) != u32_at(base, 8) {
        return Err(HiveError::Dirty);
    }
    let minor = u32_at(base, 24);
    if u32_at(base, 20) != 1 || !(3..=6).contains(&minor) {
        return Err(HiveError::Invalid("unsupported format version"));
    }
    if u32_at(base, 28) != 0 || u32_at(base, 32) != 1 {
        return Err(HiveError::Invalid("not a primary hive file"));
    }
    let size = u32_at(base, 40);
    if size == 0
        || !size.is_multiple_of(4096)
        || (size as usize) > bytes.len() - BASE
        || size > i32::MAX as u32
    {
        return Err(HiveError::Invalid("hive bins size"));
    }

    let mut bins = Vec::new();
    let mut at = 0u32;
    while at < size {
        let header = BASE + at as usize;
        let bin = &bytes[header..header + BIN_HEADER];
        let length = u32_at(bin, 8);
        if &bin[..4] != b"hbin"
            || u32_at(bin, 4) != at
            || length == 0
            || !length.is_multiple_of(4096)
            || length > size - at
        {
            return Err(cell_error(at, "bad hive bin"));
        }
        bins.push(at..at + length);
        at += length;
    }

    let reader = Reader {
        bytes,
        bins,
        minor,
        keys: HashSet::new(),
        values: 0,
    };
    Ok((reader, u32_at(base, 36)))
}

impl<'a> Reader<'a> {
    /// Cell content (without its size field) and the file offset it starts at.
    fn cell(&self, offset: u32) -> Result<(&'a [u8], usize), HiveError> {
        let bytes = self.bytes;
        if offset == NONE || !offset.is_multiple_of(8) {
            return Err(cell_error(offset, "misaligned or missing"));
        }
        let index = self.bins.partition_point(|b| b.end <= offset);
        let bin = self
            .bins
            .get(index)
            .filter(|b| b.start + BIN_HEADER as u32 <= offset)
            .ok_or(cell_error(offset, "outside the hive bins"))?;
        let start = BASE + offset as usize;
        if offset as u64 + 4 > bin.end as u64 {
            return Err(cell_error(offset, "outside its bin"));
        }
        let size = i32::from_le_bytes(bytes[start..start + 4].try_into().expect("4 bytes"));
        if size >= 0 {
            return Err(cell_error(offset, "not allocated"));
        }
        let length = size.unsigned_abs();
        if length < 8 || !length.is_multiple_of(8) || offset as u64 + length as u64 > bin.end as u64
        {
            return Err(cell_error(offset, "bad length"));
        }
        Ok((&bytes[start + 4..start + length as usize], start + 4))
    }

    fn key(&mut self, offset: u32, depth: usize) -> Result<Key, HiveError> {
        if depth > MAX_DEPTH {
            return Err(HiveError::Limit("keys nested too deeply"));
        }
        if !self.keys.insert(offset) {
            return Err(cell_error(offset, "key reached twice (a cycle)"));
        }
        if self.keys.len() > MAX_KEYS {
            return Err(HiveError::Limit("too many keys"));
        }
        let (nk, _) = self.cell(offset)?;
        if nk.len() < 76 || &nk[..2] != b"nk" {
            return Err(cell_error(offset, "not a key"));
        }
        let flags = u16_at(nk, 2);
        let name_length = u16_at(nk, 72) as usize;
        let name = nk
            .get(76..76 + name_length)
            .ok_or(cell_error(offset, "key name outside its cell"))?;
        let name = decode_name(name, flags & KEY_COMP_NAME != 0)
            .ok_or(cell_error(offset, "key name is not valid UTF-16"))?;

        let subkey_count = u32_at(nk, 20) as usize;
        let mut lists = Vec::new();
        if subkey_count > 0 {
            self.subkey_list(u32_at(nk, 28), &mut lists, false)?;
        }
        if lists.len() != subkey_count {
            return Err(cell_error(offset, "subkey count differs from its list"));
        }

        let value_count = u32_at(nk, 36) as usize;
        let mut values = Vec::new();
        if value_count > 0 {
            self.values += value_count;
            if self.values > MAX_VALUES {
                return Err(HiveError::Limit("too many values"));
            }
            let list_offset = u32_at(nk, 40);
            let (list, _) = self.cell(list_offset)?;
            if list.len() / 4 < value_count {
                return Err(cell_error(list_offset, "value list shorter than its count"));
            }
            let (offsets, _) = list.as_chunks::<4>();
            let offsets: Vec<u32> = offsets[..value_count]
                .iter()
                .map(|o| u32::from_le_bytes(*o))
                .collect();
            for value in offsets {
                values.push(self.value(value)?);
            }
        }

        let mut subkeys = Vec::with_capacity(lists.len());
        for child in lists {
            subkeys.push(self.key(child, depth + 1)?);
        }
        Ok(Key {
            name,
            subkeys,
            values,
        })
    }

    /// Appends the key offsets of an lf, lh, li or ri list. An ri list may
    /// only point to the other three kinds.
    fn subkey_list(&self, offset: u32, out: &mut Vec<u32>, nested: bool) -> Result<(), HiveError> {
        let (list, _) = self.cell(offset)?;
        if list.len() < 4 {
            return Err(cell_error(offset, "short subkey list"));
        }
        let count = u16_at(list, 2) as usize;
        let stride = match &list[..2] {
            b"lf" | b"lh" => 8,
            b"li" => 4,
            b"ri" if !nested => 4,
            _ => return Err(cell_error(offset, "not a subkey list")),
        };
        let entries = list
            .get(4..4 + count * stride)
            .ok_or(cell_error(offset, "subkey list longer than its cell"))?;
        for entry in entries.chunks(stride) {
            let child = u32_at(entry, 0);
            if &list[..2] == b"ri" {
                self.subkey_list(child, out, true)?;
            } else {
                out.push(child);
            }
            if out.len() > MAX_KEYS {
                return Err(HiveError::Limit("too many subkeys"));
            }
        }
        Ok(())
    }

    fn value(&self, offset: u32) -> Result<Value, HiveError> {
        let (vk, vk_at) = self.cell(offset)?;
        if vk.len() < 20 || &vk[..2] != b"vk" {
            return Err(cell_error(offset, "not a value"));
        }
        let name_length = u16_at(vk, 2) as usize;
        let size = u32_at(vk, 4);
        let data_offset = u32_at(vk, 8);
        let kind = u32_at(vk, 12);
        let name = vk
            .get(20..20 + name_length)
            .ok_or(cell_error(offset, "value name outside its cell"))?;
        let name = decode_name(name, u16_at(vk, 16) & VALUE_COMP_NAME != 0)
            .ok_or(cell_error(offset, "value name is not valid UTF-16"))?;

        let (data, at) = if size & 0x8000_0000 != 0 {
            // Up to four bytes are kept in the offset field itself.
            let length = (size & 0x7FFF_FFFF) as usize;
            if length > 4 {
                return Err(cell_error(offset, "inline data longer than four bytes"));
            }
            (
                vk[8..8 + length].to_vec(),
                std::iter::once(vk_at + 8..vk_at + 8 + length).collect(),
            )
        } else if size == 0 {
            (Vec::new(), Vec::new())
        } else {
            let length = size as usize;
            if length > MAX_DATA {
                return Err(HiveError::Limit("value data too large"));
            }
            if length > BIG_DATA_SEGMENT && self.minor >= 4 {
                self.big_data(data_offset, length)?
            } else {
                let (cell, cell_at) = self.cell(data_offset)?;
                let data = cell
                    .get(..length)
                    .ok_or(cell_error(data_offset, "value data longer than its cell"))?;
                (
                    data.to_vec(),
                    std::iter::once(cell_at..cell_at + length).collect(),
                )
            }
        };
        Ok(Value {
            name,
            kind,
            data,
            at,
        })
    }

    fn big_data(
        &self,
        offset: u32,
        length: usize,
    ) -> Result<(Vec<u8>, Vec<Range<usize>>), HiveError> {
        let (db, _) = self.cell(offset)?;
        if db.len() < 8 || &db[..2] != b"db" {
            return Err(cell_error(offset, "not a big data record"));
        }
        let segments = u16_at(db, 2) as usize;
        if segments != length.div_ceil(BIG_DATA_SEGMENT) {
            return Err(cell_error(offset, "big data segment count"));
        }
        let list_offset = u32_at(db, 4);
        let (list, _) = self.cell(list_offset)?;
        if list.len() / 4 < segments {
            return Err(cell_error(
                list_offset,
                "segment list shorter than its count",
            ));
        }
        let (list, _) = list.as_chunks::<4>();
        let mut data = Vec::with_capacity(length);
        let mut at = Vec::with_capacity(segments);
        for segment in &list[..segments] {
            let segment = u32::from_le_bytes(*segment);
            let take = (length - data.len()).min(BIG_DATA_SEGMENT);
            let (cell, cell_at) = self.cell(segment)?;
            let part = cell
                .get(..take)
                .ok_or(cell_error(segment, "segment shorter than its data"))?;
            data.extend_from_slice(part);
            at.push(cell_at..cell_at + take);
        }
        Ok((data, at))
    }
}

/// Compressed names are Latin-1; the others are UTF-16LE.
fn decode_name(bytes: &[u8], compressed: bool) -> Option<String> {
    if compressed {
        return Some(bytes.iter().map(|&b| char::from(b)).collect());
    }
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let (units, _) = bytes.as_chunks::<2>();
    char::decode_utf16(units.iter().map(|u| u16::from_le_bytes(*u)))
        .collect::<Result<String, _>>()
        .ok()
}
