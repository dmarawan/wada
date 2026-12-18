//! Writes a fresh FAT32 volume in memory: such as the private ESP Wada builds
//! for a Windows guest.
//!
//! The layout follows Microsoft's FAT specification (fatgen103): 32 reserved
//! sectors with FSInfo at sector 1 and a backup boot sector at 6, two FATs,
//! media byte 0xF8 and the root directory at cluster 2. Every directory and
//! file is written once, in one contiguous run of clusters, so the volume
//! needs no defragmenting and its free space is one run at the end.
//!
//! Output is reproducible: the same options and files give the same bytes.
//! Entries are sorted by name and every timestamp is 1980-01-01 00:00:00, the
//! FAT epoch, so no host clock or source timestamps leak into the volume.

use std::collections::{BTreeMap, HashSet};

use thiserror::Error;

use super::{ENTRY, MAX_CLUSTER, MAX_DEPTH, MAX_ENTRIES, MIN_CLUSTERS, short_checksum};

const RESERVED_SECTORS: u64 = 32;
const FATS: u64 = 2;
const FSINFO_SECTOR: u64 = 1;
const BACKUP_BOOT_SECTOR: u64 = 6;
const MEDIA: u8 = 0xf8;
const ROOT_CLUSTER: u32 = 2;
const END_OF_CHAIN: u32 = 0x0FFF_FFFF;
/// FAT's own limit on the 32-byte entries of one directory.
const DIRECTORY_SLOTS: usize = 65_536;
/// UTF-16 units in a long name.
const MAX_LONG_NAME: usize = 255;
const LONG_PIECE: usize = 13;

/// The volume label, in the boot sector and as the root's label entry.
pub const LABEL: &[u8; 11] = b"WADA-ESP   ";
/// 1980-01-01: day 1 of month 1 of year 0 since 1980.
const DATE: u16 = 1 << 5 | 1;
/// 00:00:00.
const TIME: u16 = 0;

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LONG_NAME: u8 = 0x0f;
/// Windows NT's flags in byte 12: the stored uppercase base or extension
/// is shown in lowercase.
const LOWER_BASE: u8 = 0x08;
const LOWER_EXT: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatOptions {
    /// Exact length of the volume in bytes.
    pub volume_bytes: u64,
    /// Logical sector size: 512 or 4096.
    pub sector_size: u64,
    pub volume_id: u32,
    /// The volume's first sector on its disk. Only BIOS boot code reads it.
    pub hidden_sectors: u32,
    /// Refuse to format unless at least this much space stays free.
    pub min_free_bytes: u64,
}

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("a FAT32 volume needs 512- or 4096-byte sectors and a whole number of them")]
    Geometry,
    #[error(
        "{bytes} bytes with {sector_size}-byte sectors give {clusters} clusters; \
         FAT32 needs at least 65525"
    )]
    TooSmall {
        bytes: u64,
        sector_size: u64,
        clusters: u64,
    },
    #[error("the volume is too large for FAT32")]
    TooLarge,
    #[error("{0:?} is not a valid FAT file name")]
    Name(String),
    #[error("{0} appears twice, or as both a file and a directory")]
    Duplicate(String),
    #[error("{0} is larger than a FAT32 file can be")]
    FileTooLarge(String),
    #[error("{0} is nested too deeply")]
    TooDeep(String),
    #[error("too many files and directories ({0})")]
    TooManyEntries(String),
    #[error("the files need {needed} bytes; the volume holds {available}")]
    DoesNotFit { needed: u64, available: u64 },
    #[error("only {free} bytes would stay free; at least {needed} must")]
    NotEnoughFree { free: u64, needed: u64 },
}

/// Bytes per cluster for a FAT32 volume of `bytes`, as in the table of
/// Microsoft's FAT specification and mkfs.fat, never below one sector.
fn cluster_bytes(bytes: u64, sector_size: u64) -> u64 {
    const MIB: u64 = 1 << 20;
    let by_size = match bytes {
        b if b <= 260 * MIB => 512,
        b if b <= 8 << 30 => 4 << 10,
        b if b <= 16 << 30 => 8 << 10,
        b if b <= 32 << 30 => 16 << 10,
        _ => 32 << 10,
    };
    by_size.max(sector_size)
}

#[derive(Debug, Clone, Copy)]
struct Layout {
    sector: u64,
    sectors_per_cluster: u64,
    total_sectors: u64,
    fat_sectors: u64,
    clusters: u64,
}

impl Layout {
    fn new(volume_bytes: u64, sector: u64) -> Result<Self, FormatError> {
        if !matches!(sector, 512 | 4096) || !volume_bytes.is_multiple_of(sector) {
            return Err(FormatError::Geometry);
        }
        let total_sectors = volume_bytes / sector;
        if total_sectors > u64::from(u32::MAX) {
            return Err(FormatError::TooLarge);
        }
        let sectors_per_cluster = cluster_bytes(volume_bytes, sector) / sector;
        let too_small = |clusters| FormatError::TooSmall {
            bytes: volume_bytes,
            sector_size: sector,
            clusters,
        };
        let usable = total_sectors
            .checked_sub(RESERVED_SECTORS)
            .ok_or(too_small(0))?;
        // The smallest FAT that covers every cluster it leaves room for: with
        // F sectors per FAT there are (usable - 2F) / spc clusters plus two
        // reserved entries, at sector / 4 entries per FAT sector.
        let per_sector = sector / 4;
        let fat_sectors =
            (usable + 2 * sectors_per_cluster).div_ceil(per_sector * sectors_per_cluster + FATS);
        let data = usable.checked_sub(FATS * fat_sectors).ok_or(too_small(0))?;
        let clusters = data / sectors_per_cluster;
        debug_assert!(fat_sectors * per_sector >= clusters + 2);
        if clusters < MIN_CLUSTERS {
            return Err(too_small(clusters));
        }
        if clusters >= MAX_CLUSTER - 1 {
            return Err(FormatError::TooLarge);
        }
        Ok(Self {
            sector,
            sectors_per_cluster,
            total_sectors,
            fat_sectors,
            clusters,
        })
    }

    fn cluster_bytes(&self) -> u64 {
        self.sector * self.sectors_per_cluster
    }

    fn cluster_offset(&self, cluster: u32) -> usize {
        let data = (RESERVED_SECTORS + FATS * self.fat_sectors) * self.sector;
        (data + u64::from(cluster - 2) * self.cluster_bytes()) as usize
    }

    fn clusters_for(&self, bytes: u64) -> u64 {
        bytes.div_ceil(self.cluster_bytes())
    }
}

enum Node<'a> {
    File(&'a [u8]),
    Dir(Dir<'a>),
}

#[derive(Default)]
struct Dir<'a> {
    /// Keyed by the uppercase name, because FAT ignores case.
    children: BTreeMap<String, Child<'a>>,
    /// Filled in by [`assign_clusters`].
    first_cluster: u32,
}

struct Child<'a> {
    name: String,
    node: Node<'a>,
    short: [u8; 11],
    case: u8,
    long: bool,
    first_cluster: u32,
}

impl Child<'_> {
    fn slots(&self) -> usize {
        1 + if self.long {
            self.name.encode_utf16().count().div_ceil(LONG_PIECE)
        } else {
            0
        }
    }
}

impl Dir<'_> {
    fn slots(&self, root: bool) -> usize {
        // The root holds the label; every other directory holds `.` and `..`.
        let own = if root { 1 } else { 2 };
        own + self.children.values().map(Child::slots).sum::<usize>()
    }
}

fn valid_long_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.ends_with(['.', ' '])
        && name.encode_utf16().count() <= MAX_LONG_NAME
        && !name
            .chars()
            .any(|c| c < ' ' || c == '\u{7f}' || "\"*/:<>?\\|".contains(c))
}

/// Characters a short name may hold besides letters and digits.
fn short_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "$%'-_@~`!(){}^#&".contains(c)
}

/// Case flags for one part of an 8.3 name, or `None` for mixed case,
/// which only a long name can keep.
fn part_case(part: &str, lower_flag: u8) -> Option<u8> {
    let upper = part.chars().any(|c| c.is_ascii_uppercase());
    let lower = part.chars().any(|c| c.is_ascii_lowercase());
    match (upper, lower) {
        (true, true) => None,
        (false, true) => Some(lower_flag),
        _ => Some(0),
    }
}

fn pad(text: &str, len: usize) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.resize(len, b' ');
    bytes
}

fn short_bytes(base: &str, ext: &str) -> [u8; 11] {
    let mut short = [0; 11];
    short[..8].copy_from_slice(&pad(base, 8));
    short[8..].copy_from_slice(&pad(ext, 3));
    short
}

/// The short name of a name that already is 8.3, apart from case, with its
/// case flags, or `None` when the name needs a generated short name.
fn plain_short_name(name: &str) -> Option<([u8; 11], Option<u8>)> {
    let (base, ext) = name.split_once('.').unwrap_or((name, ""));
    if base.is_empty()
        || base.len() > 8
        || ext.len() > 3
        || (name.contains('.') && ext.is_empty())
        || !base.chars().chain(ext.chars()).all(short_char)
    {
        return None;
    }
    let case = match (part_case(base, LOWER_BASE), part_case(ext, LOWER_EXT)) {
        (Some(b), Some(e)) => Some(b | e),
        _ => None,
    };
    Some((
        short_bytes(&base.to_ascii_uppercase(), &ext.to_ascii_uppercase()),
        case,
    ))
}

/// The basis of a generated short name, as fatgen103 describes it: spaces and
/// leading periods dropped, other characters a short name cannot hold become
/// `_`, the base is copied up to the first period and the extension from the
/// last one.
fn basis_name(name: &str) -> (String, String) {
    let cleaned: String = name
        .chars()
        .filter(|&c| c != ' ')
        .skip_while(|&c| c == '.')
        .map(|c| {
            let c = c.to_ascii_uppercase();
            if c == '.' || short_char(c) { c } else { '_' }
        })
        .collect();
    let base: String = cleaned.chars().take_while(|&c| c != '.').take(8).collect();
    let ext: String = match cleaned.rfind('.') {
        Some(at) => cleaned[at + 1..].chars().take(3).collect(),
        None => String::new(),
    };
    let base = if base.is_empty() { "_".into() } else { base };
    (base, ext)
}

/// Gives every child of `dir` a short name: names that already are 8.3 keep
/// theirs, the rest get a basis name with the lowest free `~N` tail.
fn assign_short_names(dir: &mut Dir<'_>, path: &str) -> Result<(), FormatError> {
    let mut used = HashSet::new();
    let mut generated = Vec::new();
    for (key, child) in &mut dir.children {
        match plain_short_name(&child.name) {
            Some((short, case)) => {
                child.short = short;
                child.case = case.unwrap_or(0);
                child.long = case.is_none();
                used.insert(short);
            }
            None => generated.push(key.clone()),
        }
    }
    for key in generated {
        let child = dir.children.get_mut(&key).expect("listed above");
        let (base, ext) = basis_name(&child.name);
        let short = (1..=999_999u32)
            .map(|n| {
                let tail = format!("~{n}");
                let keep = base.len().min(8 - tail.len());
                short_bytes(&format!("{}{tail}", &base[..keep]), &ext)
            })
            .find(|short| !used.contains(short))
            .ok_or_else(|| FormatError::TooManyEntries(path.to_owned()))?;
        used.insert(short);
        child.short = short;
        child.case = 0;
        child.long = true;
    }
    Ok(())
}

fn build_tree<'a>(files: &[(&str, &'a [u8])]) -> Result<Dir<'a>, FormatError> {
    let mut root = Dir::default();
    if files.len() > MAX_ENTRIES {
        return Err(FormatError::TooManyEntries(String::from("\\")));
    }
    let mut nodes = 0;
    for &(path, bytes) in files {
        let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        let Some((leaf, parents)) = parts.split_last() else {
            return Err(FormatError::Name(path.to_owned()));
        };
        // The reader refuses directories nested deeper than this.
        if parts.len() > MAX_DEPTH {
            return Err(FormatError::TooDeep(path.to_owned()));
        }
        if u32::try_from(bytes.len()).is_err() {
            return Err(FormatError::FileTooLarge(path.to_owned()));
        }
        if let Some(bad) = parts.iter().find(|p| !valid_long_name(p)) {
            return Err(FormatError::Name((*bad).to_owned()));
        }
        let duplicate = || FormatError::Duplicate(path.to_owned());
        let mut dir = &mut root;
        for part in parents {
            let child = dir.children.entry(part.to_uppercase()).or_insert_with(|| {
                nodes += 1;
                Child {
                    name: (*part).to_owned(),
                    node: Node::Dir(Dir::default()),
                    short: [0; 11],
                    case: 0,
                    long: false,
                    first_cluster: 0,
                }
            });
            // `\EFI\boot` and `\EFI\BOOT` are one directory: refuse to guess
            // which spelling to keep.
            match &mut child.node {
                Node::Dir(sub) if child.name == *part => dir = sub,
                _ => return Err(duplicate()),
            }
        }
        let key = leaf.to_uppercase();
        if dir.children.contains_key(&key) {
            return Err(duplicate());
        }
        nodes += 1;
        dir.children.insert(
            key,
            Child {
                name: (*leaf).to_owned(),
                node: Node::File(bytes),
                short: [0; 11],
                case: 0,
                long: false,
                first_cluster: 0,
            },
        );
    }
    if nodes > MAX_ENTRIES {
        return Err(FormatError::TooManyEntries(String::from("\\")));
    }
    Ok(root)
}

/// Names every directory's entries and hands out clusters in depth-first
/// order, starting at `next`, which ends as the first free cluster.
fn assign_clusters(
    dir: &mut Dir<'_>,
    path: &str,
    root: bool,
    next: &mut u64,
    layout: &Layout,
) -> Result<(), FormatError> {
    assign_short_names(dir, path)?;
    let slots = dir.slots(root);
    if slots > DIRECTORY_SLOTS {
        return Err(FormatError::TooManyEntries(path.to_owned()));
    }
    dir.first_cluster = u32::try_from(*next).map_err(|_| FormatError::TooLarge)?;
    *next += layout.clusters_for((slots * ENTRY) as u64);
    for child in dir.children.values_mut() {
        let child_path = format!("{path}\\{}", child.name);
        match &mut child.node {
            Node::File(bytes) => {
                if !bytes.is_empty() {
                    child.first_cluster =
                        u32::try_from(*next).map_err(|_| FormatError::TooLarge)?;
                    *next += layout.clusters_for(bytes.len() as u64);
                }
            }
            Node::Dir(sub) => {
                assign_clusters(sub, &child_path, false, next, layout)?;
                child.first_cluster = sub.first_cluster;
            }
        }
    }
    Ok(())
}

fn short_entry(name: &[u8; 11], attributes: u8, case: u8, cluster: u32, size: u32) -> [u8; ENTRY] {
    let mut e = [0; ENTRY];
    e[..11].copy_from_slice(name);
    e[11] = attributes;
    e[12] = case;
    for at in [14, 22] {
        e[at..at + 2].copy_from_slice(&TIME.to_le_bytes());
    }
    for at in [16, 18, 24] {
        e[at..at + 2].copy_from_slice(&DATE.to_le_bytes());
    }
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

/// The long-name entries for `name`, in the order they are stored: the
/// highest ordinal, flagged as the last piece, comes first.
fn long_entries(name: &str, short: &[u8; 11]) -> Vec<[u8; ENTRY]> {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let count = units.len().div_ceil(LONG_PIECE);
    // A name that fills its last piece exactly has no terminator.
    if !units.len().is_multiple_of(LONG_PIECE) {
        units.push(0);
    }
    units.resize(count * LONG_PIECE, 0xffff);
    let mut raw = [0; ENTRY];
    raw[..11].copy_from_slice(short);
    let checksum = short_checksum(&raw);
    let mut entries: Vec<[u8; ENTRY]> = units
        .as_chunks::<LONG_PIECE>()
        .0
        .iter()
        .enumerate()
        .map(|(i, piece)| {
            let mut e = [0; ENTRY];
            e[0] = (i + 1) as u8 | if i + 1 == count { 0x40 } else { 0 };
            e[11] = ATTR_LONG_NAME;
            e[13] = checksum;
            let at = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
            for (&at, unit) in at.iter().zip(piece) {
                e[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            }
            e
        })
        .collect();
    entries.reverse();
    entries
}

struct Writer<'v> {
    volume: &'v mut [u8],
    fat: Vec<u32>,
    layout: Layout,
}

impl Writer<'_> {
    /// Writes `bytes` at the start of a contiguous run and chains its clusters.
    fn put(&mut self, first: u32, bytes: &[u8]) {
        let at = self.layout.cluster_offset(first);
        self.volume[at..at + bytes.len()].copy_from_slice(bytes);
        let count = self.layout.clusters_for(bytes.len() as u64).max(1) as u32;
        for cluster in first..first + count - 1 {
            self.fat[cluster as usize] = cluster + 1;
        }
        self.fat[(first + count - 1) as usize] = END_OF_CHAIN;
    }

    fn dir(&mut self, dir: &Dir<'_>, parent: Option<u32>) {
        let mut entries = Vec::with_capacity(dir.slots(parent.is_none()));
        match parent {
            None => entries.push(short_entry(LABEL, ATTR_VOLUME_ID, 0, 0, 0)),
            Some(parent) => {
                entries.push(short_entry(
                    b".          ",
                    ATTR_DIRECTORY,
                    0,
                    dir.first_cluster,
                    0,
                ));
                // `..` names the root as cluster 0.
                let parent = if parent == ROOT_CLUSTER { 0 } else { parent };
                entries.push(short_entry(b"..         ", ATTR_DIRECTORY, 0, parent, 0));
            }
        }
        for child in dir.children.values() {
            if child.long {
                entries.extend(long_entries(&child.name, &child.short));
            }
            let (attributes, size) = match &child.node {
                Node::File(bytes) => (ATTR_ARCHIVE, bytes.len() as u32),
                Node::Dir(_) => (ATTR_DIRECTORY, 0),
            };
            entries.push(short_entry(
                &child.short,
                attributes,
                child.case,
                child.first_cluster,
                size,
            ));
        }
        self.put(dir.first_cluster, entries.as_flattened());
        for child in dir.children.values() {
            match &child.node {
                Node::File(bytes) if !bytes.is_empty() => self.put(child.first_cluster, bytes),
                Node::File(_) => {}
                Node::Dir(sub) => self.dir(sub, Some(dir.first_cluster)),
            }
        }
    }
}

fn boot_sector(options: &FormatOptions, layout: &Layout) -> Vec<u8> {
    let mut b = vec![0; layout.sector as usize];
    // A short jump over the BPB, as the specification requires. The boot
    // code it reaches is zeros: this volume is never started by a BIOS.
    b[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    b[3..11].copy_from_slice(b"MSWIN4.1");
    b[11..13].copy_from_slice(&(layout.sector as u16).to_le_bytes());
    b[13] = layout.sectors_per_cluster as u8;
    b[14..16].copy_from_slice(&(RESERVED_SECTORS as u16).to_le_bytes());
    b[16] = FATS as u8;
    b[21] = MEDIA;
    b[24..26].copy_from_slice(&63u16.to_le_bytes());
    b[26..28].copy_from_slice(&255u16.to_le_bytes());
    b[28..32].copy_from_slice(&options.hidden_sectors.to_le_bytes());
    b[32..36].copy_from_slice(&(layout.total_sectors as u32).to_le_bytes());
    b[36..40].copy_from_slice(&(layout.fat_sectors as u32).to_le_bytes());
    b[44..48].copy_from_slice(&ROOT_CLUSTER.to_le_bytes());
    b[48..50].copy_from_slice(&(FSINFO_SECTOR as u16).to_le_bytes());
    b[50..52].copy_from_slice(&(BACKUP_BOOT_SECTOR as u16).to_le_bytes());
    b[64] = 0x80;
    b[66] = 0x29;
    b[67..71].copy_from_slice(&options.volume_id.to_le_bytes());
    b[71..82].copy_from_slice(LABEL);
    b[82..90].copy_from_slice(b"FAT32   ");
    b[510..512].copy_from_slice(&[0x55, 0xaa]);
    b
}

fn fsinfo(layout: &Layout, free: u64, next_free: u64) -> Vec<u8> {
    let mut s = vec![0; layout.sector as usize];
    s[..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    s[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    s[488..492].copy_from_slice(&(free as u32).to_le_bytes());
    let next = if free == 0 {
        u32::MAX
    } else {
        next_free as u32
    };
    s[492..496].copy_from_slice(&next.to_le_bytes());
    s[508..512].copy_from_slice(&0xaa55_0000u32.to_le_bytes());
    s
}

/// Formats a FAT32 volume of exactly `options.volume_bytes` holding `files`,
/// given as backslash- or slash-separated paths from the root. Directories
/// are made as the paths need them.
pub fn format(options: &FormatOptions, files: &[(&str, &[u8])]) -> Result<Vec<u8>, FormatError> {
    let layout = Layout::new(options.volume_bytes, options.sector_size)?;
    let mut root = build_tree(files)?;
    let mut next = u64::from(ROOT_CLUSTER);
    assign_clusters(&mut root, "", true, &mut next, &layout)?;

    let used = next - u64::from(ROOT_CLUSTER);
    if used > layout.clusters {
        return Err(FormatError::DoesNotFit {
            needed: used * layout.cluster_bytes(),
            available: layout.clusters * layout.cluster_bytes(),
        });
    }
    let free = (layout.clusters - used) * layout.cluster_bytes();
    if free < options.min_free_bytes {
        return Err(FormatError::NotEnoughFree {
            free,
            needed: options.min_free_bytes,
        });
    }

    let mut volume = vec![0; options.volume_bytes as usize];
    let mut fat = vec![0; layout.clusters as usize + 2];
    fat[0] = 0x0FFF_FF00 | u32::from(MEDIA);
    // Both "clean" bits set: the volume was not left mounted or damaged.
    fat[1] = END_OF_CHAIN;
    let mut writer = Writer {
        volume: &mut volume,
        fat,
        layout,
    };
    writer.dir(&root, None);
    let fat = std::mem::take(&mut writer.fat);

    let sector = layout.sector as usize;
    let boot = boot_sector(options, &layout);
    let info = fsinfo(&layout, layout.clusters - used, next);
    for (at, bytes) in [
        (0, &boot),
        (FSINFO_SECTOR, &info),
        (BACKUP_BOOT_SECTOR, &boot),
        (BACKUP_BOOT_SECTOR + 1, &info),
    ] {
        let at = at as usize * sector;
        volume[at..at + sector].copy_from_slice(bytes);
    }
    let fat_bytes: Vec<u8> = fat.iter().flat_map(|e| e.to_le_bytes()).collect();
    for copy in 0..FATS {
        let at = ((RESERVED_SECTORS + copy * layout.fat_sectors) * layout.sector) as usize;
        volume[at..at + fat_bytes.len()].copy_from_slice(&fat_bytes);
    }
    Ok(volume)
}

#[cfg(test)]
mod tests;
