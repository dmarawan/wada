//! A VMware Workstation disk that gives a Linux guest only its own
//! partitions of a physical disk shared with Windows' data drives.
//!
//! The descriptor maps every guest sector to exactly one of:
//! - a copy of the disk's own GPT metadata (protective MBR, headers and
//!   entry arrays, everything outside the usable LBA range), read-only;
//! - an exposed partition, identity-mapped onto `\\.\PhysicalDriveN` at the
//!   same offset, read-write;
//! - nothing (`RW n ZERO`): no file, no device, for every other partition and
//!   every gap. Reads return zeros; writes reach nothing.
//!
//! VMware compares its copy of the partition table with the disk and refuses
//! to start if they differ, so the guest sees the whole table, Windows'
//! partitions included, as the same Linux does when booted natively. Their
//! contents stay out of reach. See docs/design/windows-host-vmware.md.
//!
//! The descriptor is written fresh before every start and checked by
//! [`verify`], which parses it on its own terms rather than comparing it with
//! the generator's output.

use std::collections::HashSet;
use std::fmt::Write as _;

use thiserror::Error;

use super::planner::PlanError;
use super::planner::encode::Metadata;
use crate::gpt::strict;
use crate::gpt::strict::Geometry;
use crate::gpt::{GptPartition, GptTable};
use crate::guid::{Guid, types};

#[cfg(test)]
const MIB: u64 = 1 << 20;
const SECTOR: u64 = 512;
const SLOTS: u32 = 128;
/// At most 4 MiB of GPT metadata at each end of the disk.
pub const MAX_METADATA_SECTORS: u64 = 8192;

/// Partition types a Linux guest may be given. Windows' own types never are.
/// Partition types a Linux guest may be given.
pub const LINUX_TYPES: [Guid; 8] = [
    types::EFI_SYSTEM,
    types::LINUX_FILESYSTEM,
    types::LINUX_ROOT_X86_64,
    types::LINUX_HOME,
    types::LINUX_SWAP,
    types::LINUX_LUKS,
    types::LINUX_XBOOTLDR,
    types::LINUX_ROOT_ARM64,
];

#[derive(Debug, Error)]
pub enum VmdkError {
    #[error("only disks with 512-byte logical sectors are supported")]
    SectorSize,
    #[error("approval must name each exposed partition once, all of them in the table")]
    Approval,
    #[error("partition {0} has a type a Linux guest is never given")]
    Type(u32),
    #[error("an exposed partition lies outside the usable sectors or overlaps another")]
    Bounds,
    #[error("the GPT metadata read from the disk does not describe its partition table")]
    Metadata,
    #[error("unsupported file name for a private extent")]
    Name,
    #[error("descriptor rejected: {0}")]
    Descriptor(String),
    #[error(transparent)]
    Plan(#[from] PlanError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extent {
    Head,
    Hole,
    Partition { slot: u32 },
    Tail,
}

/// Both fields count 512-byte sectors, VMware's unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub start: u64,
    pub sectors: u64,
    pub extent: Extent,
}

pub struct VmdkPlan {
    rows: Vec<Row>,
    head: Vec<u8>,
    tail: Vec<u8>,
    sectors: u64,
    exposed: Vec<(u64, u64)>,
}

/// Where the descriptor points. Physical drive numbers change between boots:
/// resolve the disk by identity before every start, never reuse a number.
pub struct Names<'a> {
    pub drive: u32,
    pub head: &'a str,
    pub tail: &'a str,
}

impl Names<'_> {
    fn device(&self) -> String {
        format!(r"\\.\PhysicalDrive{}", self.drive)
    }

    fn check(&self) -> Result<(), VmdkError> {
        let plain = |n: &str| {
            !n.is_empty()
                && n.len() <= 64
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && !n.starts_with('.')
        };
        if !plain(self.head) || !plain(self.tail) || self.head == self.tail {
            return Err(VmdkError::Name);
        }
        Ok(())
    }
}

/// How many sectors of GPT metadata the disk has before its first usable
/// sector and after its last, from LBA 1 (the primary header) and the
/// disk's size in sectors. Read exactly these into the head and tail.
pub fn metadata_sectors(lba1: &[u8], sectors: u64) -> Result<(u64, u64), VmdkError> {
    if lba1.len() < 56 || &lba1[..8] != b"EFI PART" {
        return Err(VmdkError::Metadata);
    }
    let field = |at: usize| u64::from_le_bytes(lba1[at..at + 8].try_into().unwrap());
    let (first, last) = (field(40), field(48));
    let tail = sectors
        .checked_sub(last)
        .and_then(|n| n.checked_sub(1))
        .ok_or(VmdkError::Metadata)?;
    let fits = |n: u64| (2..=MAX_METADATA_SECTORS).contains(&n);
    if !fits(first) || !fits(tail) || first > last {
        return Err(VmdkError::Metadata);
    }
    Ok((first, tail))
}

/// Plan the guest's view of `table`, exposing exactly the partitions in
/// `approved` (unique GUIDs). `head` and `tail` are the disk's own sectors
/// before its first usable LBA and after its last, as [`metadata_sectors`]
/// sizes them; they must parse, strictly, to `table`. The caller has read
/// `table` with the strict GPT reader from the same device and checked, on
/// the host, that Windows uses none of the approved partitions.
pub fn plan(
    table: &GptTable,
    geometry: Geometry,
    approved: &[Guid],
    head: Vec<u8>,
    tail: Vec<u8>,
) -> Result<VmdkPlan, VmdkError> {
    if geometry.logical != SECTOR || table.sector_size != SECTOR {
        return Err(VmdkError::SectorSize);
    }
    geometry.validate().map_err(PlanError::from)?;
    let sectors = geometry.bytes / SECTOR;
    if !geometry.bytes.is_multiple_of(SECTOR) || head.len() < 1024 {
        return Err(VmdkError::Metadata);
    }
    let (first_usable, tail_sectors) = metadata_sectors(&head[512..1024], sectors)?;
    if head.len() as u64 != first_usable * SECTOR || tail.len() as u64 != tail_sectors * SECTOR {
        return Err(VmdkError::Metadata);
    }
    // The copies VMware will compare with the disk must be exactly the
    // table that was checked: read them strictly, as if they were the disk.
    let mut copy = Metadata {
        primary: &head,
        backup: &tail,
        bytes: geometry.bytes,
        pos: 0,
    };
    if strict::read(&mut copy, geometry).map_err(|_| VmdkError::Metadata)? != *table {
        return Err(VmdkError::Metadata);
    }
    let usable_end = sectors - tail_sectors;

    let wanted: HashSet<Guid> = approved.iter().copied().collect();
    if wanted.len() != approved.len() || wanted.is_empty() {
        return Err(VmdkError::Approval);
    }
    let unique: HashSet<Guid> = table.partitions.iter().map(|p| p.unique_guid).collect();
    let found = table
        .partitions
        .iter()
        .filter(|p| wanted.contains(&p.unique_guid))
        .count();
    if found != wanted.len() || unique.len() != table.partitions.len() {
        return Err(VmdkError::Approval);
    }
    let mut parts: Vec<&GptPartition> = table.partitions.iter().collect();
    parts.sort_unstable_by_key(|p| p.first_lba);
    let mut rows = vec![Row {
        start: 0,
        sectors: first_usable,
        extent: Extent::Head,
    }];
    let mut cursor = first_usable;
    let mut exposed = Vec::new();
    let push = |rows: &mut Vec<Row>, start: u64, stop: u64, extent| {
        rows.push(Row {
            start,
            sectors: stop - start,
            extent,
        })
    };
    for p in parts {
        let stop = p.last_lba.checked_add(1).ok_or(VmdkError::Bounds)?;
        if p.first_lba < cursor || stop > usable_end || p.first_lba >= stop {
            return Err(VmdkError::Bounds);
        }
        if p.first_lba > cursor {
            push(&mut rows, cursor, p.first_lba, Extent::Hole);
        }
        let extent = if wanted.contains(&p.unique_guid) {
            if !LINUX_TYPES.contains(&p.type_guid) {
                return Err(VmdkError::Type(p.number));
            }
            if !(1..=SLOTS).contains(&p.number) {
                return Err(VmdkError::Bounds);
            }
            exposed.push((p.first_lba, stop));
            Extent::Partition { slot: p.number }
        } else {
            // One extent per partition, as VMware writes it.
            Extent::Hole
        };
        push(&mut rows, p.first_lba, stop, extent);
        cursor = stop;
    }
    if usable_end > cursor {
        push(&mut rows, cursor, usable_end, Extent::Hole);
    }
    push(&mut rows, usable_end, sectors, Extent::Tail);
    Ok(VmdkPlan {
        rows,
        head,
        tail,
        sectors,
        exposed,
    })
}

impl VmdkPlan {
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The disk's size in 512-byte sectors.
    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// The disk's sectors before its first usable LBA, served read-only.
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// The disk's sectors after its last usable LBA, served read-only.
    pub fn tail(&self) -> &[u8] {
        &self.tail
    }

    pub fn descriptor(&self, names: &Names) -> Result<String, VmdkError> {
        names.check()?;
        let device = names.device();
        let mut text = String::from(
            "# Disk DescriptorFile\nversion=1\nencoding=\"UTF-8\"\nCID=fffffffe\n\
             parentCID=ffffffff\ncreateType=\"partitionedDevice\"\n\n# Extent description\n",
        );
        for r in &self.rows {
            let line = match r.extent {
                Extent::Head => format!("RDONLY {} FLAT \"{}\" 0", r.sectors, names.head),
                Extent::Hole => format!("RW {} ZERO", r.sectors),
                Extent::Partition { .. } => {
                    format!("RW {} FLAT \"{device}\" {}", r.sectors, r.start)
                }
                Extent::Tail => format!("RDONLY {} FLAT \"{}\" 0", r.sectors, names.tail),
            };
            text.push_str(&line);
            text.push('\n');
        }
        let cylinders = (self.sectors / (16 * 63)).min(16383);
        let _ = write!(
            text,
            "\n# The Disk Data Base\n#DDB\n\nddb.adapterType = \"ide\"\n\
             ddb.geometry.cylinders = \"{cylinders}\"\nddb.geometry.heads = \"16\"\n\
             ddb.geometry.sectors = \"63\"\nddb.virtualHWVersion = \"4\"\n"
        );
        Ok(text)
    }
}

/// Check a descriptor before VMware may open it. Independent of
/// [`VmdkPlan::descriptor`]: it parses every line and rebuilds the mapping.
/// Every guest sector must be covered once, in order. The physical drive
/// appears only read-write, identity-mapped, over exactly one exposed
/// partition each, and every exposed partition appears once. Everything
/// else is a read-only copy of the GPT metadata or has no backing at all.
pub fn verify(text: &str, plan: &VmdkPlan, names: &Names) -> Result<(), VmdkError> {
    let bad = |why: &str| VmdkError::Descriptor(why.to_owned());
    names.check()?;
    let device = names.device();
    let mut section = 0;
    let mut cursor = 0u64;
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    for line in text.lines() {
        match line {
            "" => continue,
            "# Disk DescriptorFile" if section == 0 => {
                section = 1;
                continue;
            }
            "# Extent description" if section == 1 => {
                section = 2;
                continue;
            }
            "# The Disk Data Base" if section == 2 => {
                section = 3;
                continue;
            }
            _ => {}
        }
        match section {
            1 => {
                const HEADER: [&str; 5] = [
                    "version=1",
                    "encoding=\"UTF-8\"",
                    "CID=fffffffe",
                    "parentCID=ffffffff",
                    "createType=\"partitionedDevice\"",
                ];
                if !HEADER.contains(&line) {
                    return Err(bad("unexpected header line"));
                }
            }
            2 => {
                let fields: Vec<&str> = line.split(' ').collect();
                let sectors: u64 = fields
                    .get(1)
                    .and_then(|s| s.parse().ok())
                    .filter(|&s| s > 0)
                    .ok_or_else(|| bad("extent size"))?;
                let start = cursor;
                cursor = cursor
                    .checked_add(sectors)
                    .filter(|&c| c <= plan.sectors)
                    .ok_or_else(|| bad("extents exceed the disk"))?;
                match fields.as_slice() {
                    // No file and no device: VMware's own extent for a
                    // partition the VM is not given.
                    ["RW", _, "ZERO"] => {}
                    ["RDONLY", _, "FLAT", file, "0"] => {
                        let file = file
                            .strip_prefix('"')
                            .and_then(|f| f.strip_suffix('"'))
                            .ok_or_else(|| bad("file quoting"))?;
                        let expect = if start == 0 {
                            (names.head, plan.head.len() as u64)
                        } else {
                            (names.tail, plan.tail.len() as u64)
                        };
                        if file != expect.0
                            || sectors * SECTOR != expect.1
                            || (start != 0 && cursor != plan.sectors)
                        {
                            return Err(bad("private file at the wrong place"));
                        }
                        files.push(file.to_owned());
                    }
                    ["RW", _, "FLAT", path, offset] => {
                        let path = path
                            .strip_prefix('"')
                            .and_then(|p| p.strip_suffix('"'))
                            .ok_or_else(|| bad("device quoting"))?;
                        let offset: u64 = offset.parse().map_err(|_| bad("offset"))?;
                        if path != device
                            || offset != start
                            || !plan.exposed.contains(&(start, cursor))
                            || !seen.insert(start)
                        {
                            return Err(bad("the physical drive outside an exposed partition"));
                        }
                    }
                    _ => return Err(bad("unsupported extent")),
                }
            }
            3 => {
                if line == "#DDB" {
                    continue;
                }
                let (key, value) = line.split_once(" = ").ok_or_else(|| bad("DDB line"))?;
                let quoted = value.len() >= 2 && value.starts_with('"') && value.ends_with('"');
                if !quoted || value[1..value.len() - 1].contains('"') {
                    return Err(bad("DDB value"));
                }
                // Nothing in the DDB may name a file or device.
                if !matches!(
                    key,
                    "ddb.adapterType"
                        | "ddb.geometry.cylinders"
                        | "ddb.geometry.heads"
                        | "ddb.geometry.sectors"
                        | "ddb.virtualHWVersion"
                ) {
                    return Err(bad("unexpected DDB key"));
                }
            }
            _ => return Err(bad("text outside the descriptor's sections")),
        }
    }
    if section != 3
        || cursor != plan.sectors
        || seen.len() != plan.exposed.len()
        || files != [names.head, names.tail]
    {
        return Err(bad("incomplete mapping"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
