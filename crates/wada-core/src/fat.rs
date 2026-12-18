//! A read-only FAT32 reader for private ESP volumes. A guest can write its ESP,
//! so every field is untrusted: lengths, cluster chains and directories are
//! bounded, and anything outside the FAT32 rules is rejected, not repaired.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};

use thiserror::Error;

use crate::gpt::read_at;

pub mod format;

/// FAT32 needs at least this many data clusters (Microsoft's FAT specification).
const MIN_CLUSTERS: u64 = 65_525;
/// Highest data cluster number plus one that FAT32 can address.
const MAX_CLUSTER: u64 = 0x0FFF_FFF5;
const END_OF_CHAIN: u32 = 0x0FFF_FFF8;
const ENTRY: usize = 32;
const MAX_DEPTH: usize = 16;
const MAX_ENTRIES: usize = 65_536;

#[derive(Debug, Error)]
pub enum FatError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("not a valid FAT32 volume: {0}")]
    Invalid(&'static str),
    #[error("not found in the FAT volume: {0}")]
    NotFound(String),
    #[error(
        "not a valid FAT32 volume: its boot sector says {fs} bytes, but the volume is {volume} bytes"
    )]
    Size { fs: u64, volume: u64 },
}

/// How a filesystem's size must match the bytes it is opened on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    /// Exactly: a private volume Wada copies or writes.
    Exact,
    /// No larger: a partition that is only read. Formatting tools may leave
    /// unused sectors at a partition's end, and Linux mounts such a volume.
    Within,
}

/// The boot sector's geometry, checked against the volume's real length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    pub bytes_per_sector: u64,
    pub sectors_per_cluster: u64,
    pub reserved_sectors: u64,
    pub fats: u64,
    pub fat_sectors: u64,
    pub total_sectors: u64,
    pub root_cluster: u32,
    /// The volume serial number, which Windows and Linux show as the FAT ID.
    pub volume_id: u32,
    /// Number of data clusters, numbered from 2.
    pub clusters: u64,
}

impl Geometry {
    pub fn cluster_bytes(&self) -> u64 {
        self.bytes_per_sector * self.sectors_per_cluster
    }

    fn data_offset(&self) -> u64 {
        (self.reserved_sectors + self.fats * self.fat_sectors) * self.bytes_per_sector
    }
}

fn u16_at(b: &[u8], at: usize) -> u64 {
    u64::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

/// The volume ID of a FAT12, FAT16 or FAT32 boot sector, if it has one.
pub fn volume_id(boot: &[u8]) -> Option<u32> {
    if boot.len() < 512 || boot[510..512] != [0x55, 0xaa] {
        return None;
    }
    // FAT32 has a zero 16-bit FAT size and moves the extended fields.
    let (signature, id) = if u16_at(boot, 22) == 0 {
        (66, 67)
    } else {
        (38, 39)
    };
    (boot[signature] == 0x29).then(|| u32_at(boot, id))
}

/// Checks a FAT32 boot sector against a volume of exactly `volume_bytes`.
pub fn parse_boot_sector(boot: &[u8], volume_bytes: u64) -> Result<Geometry, FatError> {
    parse_boot_sector_fit(boot, volume_bytes, Fit::Exact)
}

/// Checks a FAT32 boot sector against `volume_bytes`, as `fit` requires.
pub fn parse_boot_sector_fit(
    boot: &[u8],
    volume_bytes: u64,
    fit: Fit,
) -> Result<Geometry, FatError> {
    use FatError::Invalid;
    if boot.len() < 512 {
        return Err(Invalid("boot sector too short"));
    }
    if !(boot[0] == 0xeb && boot[2] == 0x90 || boot[0] == 0xe9) {
        return Err(Invalid("no boot jump: a partition table or other data"));
    }
    if boot[510..512] != [0x55, 0xaa] {
        return Err(Invalid("missing boot signature"));
    }
    let bytes_per_sector = u16_at(boot, 11);
    let sectors_per_cluster = u64::from(boot[13]);
    let reserved_sectors = u16_at(boot, 14);
    let fats = u64::from(boot[16]);
    let media = boot[21];
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
        || !sectors_per_cluster.is_power_of_two()
        || bytes_per_sector * sectors_per_cluster > 32 * 1024
    {
        return Err(Invalid("unsupported sector or cluster size"));
    }
    if reserved_sectors == 0 || !(1..=2).contains(&fats) || !(media == 0xf0 || media >= 0xf8) {
        return Err(Invalid("bad reserved sectors, FAT count or media byte"));
    }
    // FAT32 has no fixed root directory and no 16-bit FAT size.
    if u16_at(boot, 17) != 0 || u16_at(boot, 22) != 0 {
        return Err(Invalid("not FAT32"));
    }
    // mkfs.fat uses the 16-bit count when it fits. Such a volume is too small
    // for FAT32, and the cluster count check below says so.
    let total_sectors = match (u16_at(boot, 19), u64::from(u32_at(boot, 32))) {
        (0, total) => total,
        (small, 0) => small,
        _ => return Err(Invalid("two different sector counts")),
    };
    let fat_sectors = u64::from(u32_at(boot, 36));
    // Bit 7 means only one FAT is active; mirroring keeps every copy equal.
    if u16_at(boot, 40) & 0x80 != 0 || u16_at(boot, 42) != 0 {
        return Err(Invalid("unsupported FAT32 version or FAT mirroring mode"));
    }
    let root_cluster = u32_at(boot, 44);
    if boot[66] != 0x29 {
        return Err(Invalid("no volume ID"));
    }
    let fs = total_sectors.saturating_mul(bytes_per_sector);
    let fits = match fit {
        Fit::Exact => fs == volume_bytes,
        Fit::Within => fs <= volume_bytes,
    };
    if !fits {
        return Err(FatError::Size {
            fs,
            volume: volume_bytes,
        });
    }
    let data_start = reserved_sectors + fats * fat_sectors;
    if fat_sectors == 0 || data_start >= total_sectors {
        return Err(Invalid("FAT overlaps the data area or exceeds the volume"));
    }
    let clusters = (total_sectors - data_start) / sectors_per_cluster;
    if !(MIN_CLUSTERS..MAX_CLUSTER - 1).contains(&clusters) {
        return Err(Invalid("too few or too many clusters for FAT32"));
    }
    if fat_sectors * bytes_per_sector / 4 < clusters + 2 {
        return Err(Invalid("FAT too small for the data area"));
    }
    if u64::from(root_cluster) < 2 || u64::from(root_cluster) >= clusters + 2 {
        return Err(Invalid("root directory cluster out of range"));
    }
    Ok(Geometry {
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors,
        fats,
        fat_sectors,
        total_sectors,
        root_cluster,
        volume_id: u32_at(boot, 67),
        clusters,
    })
}

/// A directory entry with its long name when the long name is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub first_cluster: u32,
    pub size: u32,
}

/// A regular file found by [`Fat32::files`], with its path from the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Backslash-separated, starting with a backslash, as the names are stored.
    pub path: String,
    pub entry: Entry,
}

pub struct Fat32<R> {
    reader: R,
    geometry: Geometry,
    /// The first FAT, `clusters + 2` entries, high four bits cleared.
    fat: Vec<u32>,
}

impl<R: Read + Seek> Fat32<R> {
    /// Opens a volume of exactly `volume_bytes`. Every FAT copy must be equal.
    pub fn open(reader: R, volume_bytes: u64) -> Result<Self, FatError> {
        Self::open_fit(reader, volume_bytes, Fit::Exact)
    }

    /// Opens a volume of `volume_bytes`, as `fit` requires.
    pub fn open_fit(mut reader: R, volume_bytes: u64, fit: Fit) -> Result<Self, FatError> {
        let boot = read_at(&mut reader, 0, 512)?;
        let geometry = parse_boot_sector_fit(&boot, volume_bytes, fit)?;
        let fat_bytes = (geometry.clusters + 2) * 4;
        let fat_at = geometry.reserved_sectors * geometry.bytes_per_sector;
        let first = read_at(&mut reader, fat_at, fat_bytes as usize)?;
        for copy in 1..geometry.fats {
            let at = fat_at + copy * geometry.fat_sectors * geometry.bytes_per_sector;
            if read_at(&mut reader, at, fat_bytes as usize)? != first {
                return Err(FatError::Invalid("FAT copies differ"));
            }
        }
        let fat = first
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&b| u32::from_le_bytes(b) & 0x0FFF_FFFF)
            .collect();
        Ok(Self {
            reader,
            geometry,
            fat,
        })
    }

    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    /// Free space counted from the FAT itself, not from the untrusted FSInfo hint.
    pub fn free_bytes(&self) -> u64 {
        let free = self.fat[2..].iter().filter(|&&e| e == 0).count() as u64;
        free * self.geometry.cluster_bytes()
    }

    fn chain(&self, start: u32) -> Result<Vec<u32>, FatError> {
        let mut chain = Vec::new();
        let mut cluster = start;
        loop {
            if cluster < 2 || u64::from(cluster) >= self.geometry.clusters + 2 {
                return Err(FatError::Invalid("cluster chain leaves the data area"));
            }
            if chain.len() as u64 >= self.geometry.clusters {
                return Err(FatError::Invalid("cluster chain loops"));
            }
            chain.push(cluster);
            let next = self.fat[cluster as usize];
            if next >= END_OF_CHAIN {
                return Ok(chain);
            }
            cluster = next;
        }
    }

    fn read_chain(&mut self, start: u32) -> Result<Vec<u8>, FatError> {
        let size = self.geometry.cluster_bytes();
        let mut data = Vec::new();
        for cluster in self.chain(start)? {
            let at = self.geometry.data_offset() + u64::from(cluster - 2) * size;
            data.extend(read_at(&mut self.reader, at, size as usize)?);
        }
        Ok(data)
    }

    /// Reads a whole file. Its chain must have exactly the clusters its size needs.
    pub fn read_file(&mut self, entry: &Entry) -> Result<Vec<u8>, FatError> {
        if entry.is_dir {
            return Err(FatError::Invalid("not a file"));
        }
        let size = u64::from(entry.size);
        if size == 0 {
            return if entry.first_cluster == 0 {
                Ok(Vec::new())
            } else {
                Err(FatError::Invalid("empty file with clusters"))
            };
        }
        let needed = size.div_ceil(self.geometry.cluster_bytes());
        if self.chain(entry.first_cluster)?.len() as u64 != needed {
            return Err(FatError::Invalid("file size and cluster chain disagree"));
        }
        let mut data = self.read_chain(entry.first_cluster)?;
        data.truncate(size as usize);
        Ok(data)
    }

    /// Lists one directory. `.` and `..`, volume labels and deleted entries are skipped.
    pub fn list(&mut self, cluster: u32) -> Result<Vec<Entry>, FatError> {
        let data = self.read_chain(cluster)?;
        let mut entries = Vec::new();
        let mut names = HashSet::new();
        let mut long = LongName::default();
        for raw in data.as_chunks::<ENTRY>().0 {
            match raw[0] {
                0x00 => break,
                0xe5 => {
                    long = LongName::default();
                    continue;
                }
                _ => {}
            }
            let attributes = raw[11];
            if attributes & 0x3f == 0x0f {
                long.push(raw);
                continue;
            }
            let long_name = std::mem::take(&mut long).finish(raw);
            if attributes & 0x08 != 0 {
                continue;
            }
            let short = short_name(raw);
            if short == "." || short == ".." {
                continue;
            }
            let name = long_name.unwrap_or(short);
            if name.is_empty() || name.contains(['\\', '/', '\0']) {
                return Err(FatError::Invalid("bad file name"));
            }
            if !names.insert(name.to_uppercase()) {
                return Err(FatError::Invalid("duplicate name in a directory"));
            }
            let first_cluster = (u32_at(raw, 20) & 0xffff) << 16 | (u32_at(raw, 26) & 0xffff);
            let is_dir = attributes & 0x10 != 0;
            if is_dir && first_cluster == 0 {
                return Err(FatError::Invalid("directory without clusters"));
            }
            entries.push(Entry {
                name,
                is_dir,
                first_cluster,
                size: u32_at(raw, 28),
            });
            if entries.len() > MAX_ENTRIES {
                return Err(FatError::Invalid("too many directory entries"));
            }
        }
        Ok(entries)
    }

    /// Finds a backslash- or slash-separated path, ignoring case as FAT does.
    pub fn find(&mut self, path: &str) -> Result<Entry, FatError> {
        let mut dir = self.geometry.root_cluster;
        let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        let not_found = || FatError::NotFound(path.to_owned());
        for (i, part) in parts.iter().enumerate() {
            let entry = self
                .list(dir)?
                .into_iter()
                .find(|e| e.name.to_uppercase() == part.to_uppercase())
                .ok_or_else(not_found)?;
            if i + 1 == parts.len() {
                return Ok(entry);
            }
            if !entry.is_dir {
                return Err(not_found());
            }
            dir = entry.first_cluster;
        }
        Err(not_found())
    }

    /// Every regular file under the root. A directory reached twice is an error.
    pub fn files(&mut self) -> Result<Vec<FileEntry>, FatError> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([self.geometry.root_cluster]);
        let mut stack = vec![(String::new(), self.geometry.root_cluster, 0)];
        let mut total = 0;
        while let Some((prefix, cluster, depth)) = stack.pop() {
            for entry in self.list(cluster)? {
                total += 1;
                if total > MAX_ENTRIES {
                    return Err(FatError::Invalid("too many entries"));
                }
                let path = format!("{prefix}\\{}", entry.name);
                if entry.is_dir {
                    if depth + 1 >= MAX_DEPTH || !seen.insert(entry.first_cluster) {
                        return Err(FatError::Invalid("directory loop or too deep"));
                    }
                    stack.push((path, entry.first_cluster, depth + 1));
                } else {
                    out.push(FileEntry { path, entry });
                }
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// Clusters used by more than one file or directory. A guest can create
    /// these, so callers that reuse a volume should reject them.
    pub fn cross_linked(&mut self) -> Result<bool, FatError> {
        let mut owner: HashMap<u32, usize> = HashMap::new();
        let mut starts = vec![self.geometry.root_cluster];
        let mut stack = vec![self.geometry.root_cluster];
        while let Some(dir) = stack.pop() {
            for entry in self.list(dir)? {
                if entry.first_cluster != 0 {
                    starts.push(entry.first_cluster);
                    if entry.is_dir {
                        stack.push(entry.first_cluster);
                    }
                }
                if starts.len() > MAX_ENTRIES {
                    return Err(FatError::Invalid("too many entries"));
                }
            }
        }
        for (i, start) in starts.iter().enumerate() {
            for cluster in self.chain(*start)? {
                if owner.insert(cluster, i).is_some_and(|o| o != i) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

fn short_name(raw: &[u8; ENTRY]) -> String {
    let mut base = raw[..8].to_vec();
    if base[0] == 0x05 {
        base[0] = 0xe5;
    }
    // Byte 12 can ask for a lowercase base (bit 3) or extension (bit 4).
    let case = |bytes: &[u8], lower: bool| -> String {
        let text: String = bytes.iter().map(|&b| b as char).collect();
        let text = text.trim_end_matches(' ').to_owned();
        if lower { text.to_lowercase() } else { text }
    };
    let base = case(&base, raw[12] & 0x08 != 0);
    let ext = case(&raw[8..11], raw[12] & 0x10 != 0);
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

fn short_checksum(raw: &[u8; ENTRY]) -> u8 {
    raw[..11]
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

/// Long-name pieces in the order they appear: highest ordinal first.
#[derive(Default)]
struct LongName {
    parts: Vec<[u8; ENTRY]>,
}

impl LongName {
    fn push(&mut self, raw: &[u8; ENTRY]) {
        // The first piece stored carries the "last" flag. It starts a new name.
        if raw[0] & 0x40 != 0 {
            self.parts.clear();
        }
        self.parts.push(*raw);
    }

    /// The long name if its pieces are complete, ordered and match `short`.
    fn finish(self, short: &[u8; ENTRY]) -> Option<String> {
        let count = self.parts.len();
        if count == 0 || count > 20 {
            return None;
        }
        let checksum = short_checksum(short);
        let mut units = Vec::new();
        for (i, part) in self.parts.iter().rev().enumerate() {
            let ordinal = part[0] & 0x1f;
            let last = part[0] & 0x40 != 0;
            if usize::from(ordinal) != i + 1 || last != (i + 1 == count) || part[13] != checksum {
                return None;
            }
            for range in [1..11, 14..26, 28..32] {
                units.extend(
                    part[range]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&b| u16::from_le_bytes(b)),
                );
            }
        }
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        String::from_utf16(&units[..end]).ok()
    }
}

#[cfg(test)]
mod tests;
