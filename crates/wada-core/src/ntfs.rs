//! A small read-only NTFS reader: just enough to tell whether Windows was shut
//! down cleanly, so a hibernated Windows is never booted in a VM.
//!
//! Booting a hibernated Windows (full hibernation or a Fast Startup shutdown)
//! anywhere other than where it hibernated loses or corrupts data: Windows
//! resumes a kernel whose idea of the disk no longer matches the disk.
//!
//! Everything read from the disk is untrusted. Every size and count is bounded,
//! so a corrupted volume gives an error, never a huge allocation, a hang or a
//! panic.

use std::io::{self, Read, Seek, SeekFrom};

use serde::Serialize;
use thiserror::Error;

/// MFT record numbers of NTFS's own metadata files.
const MFT_RECORD: u64 = 0;
const VOLUME_RECORD: u64 = 3;
const ROOT_RECORD: u64 = 5;

/// Attribute types.
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_VOLUME_INFORMATION: u32 = 0x70;
const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_END: u32 = 0xFFFF_FFFF;

const RECORD_IN_USE: u16 = 0x0001;
const RECORD_IS_DIRECTORY: u16 = 0x0002;
const VOLUME_DIRTY: u16 = 0x0001;

/// Update sequence arrays protect every 512 bytes of a record, whatever the
/// disk's sector size.
const FIXUP_STRIDE: usize = 512;

/// Raw disks on Windows only accept reads that start and end on a sector
/// boundary, so every read is widened to this (the largest common sector size).
const READ_ALIGN: u64 = 4096;

/// Bounds on what is read from disk. Real volumes stay far below them.
const MAX_CLUSTER_SIZE: u64 = 2 * 1024 * 1024;
const MAX_RECORD_SIZE: usize = 64 * 1024;
const MAX_RUNS: usize = 65_536;
const MAX_EXTENTS: usize = 1024;
const MAX_ATTRIBUTE_LIST: u64 = 1024 * 1024;
const MAX_INDEX_ALLOCATION: u64 = 64 * 1024 * 1024;
const MAX_INDEX_ENTRIES: usize = 1_000_000;
const MAX_READ: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum NtfsError {
    #[error("could not read the volume: {0}")]
    Io(#[from] io::Error),
    #[error("the NTFS volume looks damaged: {0}")]
    Corrupt(&'static str),
    #[error("{0} is not supported yet")]
    Unsupported(&'static str),
}

type Result<T> = std::result::Result<T, NtfsError>;

/// What a Windows volume says about how Windows last stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum WindowsState {
    /// No hibernation image, and the volume was unmounted cleanly.
    Clean {
        /// The volume holds Windows itself (a `Windows` folder or a
        /// `hiberfil.sys` in its root), so its state speaks for Windows.
        system_volume: bool,
    },
    /// `hiberfil.sys` holds a hibernation image: Windows hibernated, or shut
    /// down with Fast Startup.
    Hibernated { signature: String },
    /// No hibernation image, but the volume was not unmounted cleanly.
    Dirty { system_volume: bool },
    /// Wada could not tell, for the reason given.
    Unknown { reason: String },
}

/// The facts read from an NTFS volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeInfo {
    /// `$Volume` has its dirty flag set: not cleanly unmounted.
    pub dirty: bool,
    pub hiberfil: Hiberfil,
    /// The root holds a `Windows` folder.
    pub has_windows_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hiberfil {
    /// No `hiberfil.sys` in the root: hibernation is turned off.
    Missing,
    /// It exists but its header is zeroed: Windows is not hibernated.
    Cleared,
    /// Its header holds one of the hibernation signatures.
    Active([u8; 4]),
    /// Its header is not zero and not a signature Wada knows.
    Unrecognized([u8; 4]),
    /// It is shorter than its header.
    Empty,
}

/// Reads the NTFS volume at `offset` (`size` bytes long) and turns what it
/// finds into a [`WindowsState`]. Never fails: problems become `Unknown`.
pub fn windows_state<R: Read + Seek>(reader: &mut R, offset: u64, size: u64) -> WindowsState {
    let info = match inspect(reader, offset, size) {
        Ok(info) => info,
        Err(err) => {
            return WindowsState::Unknown {
                reason: err.to_string(),
            };
        }
    };
    let system_volume = info.has_windows_dir || info.hiberfil != Hiberfil::Missing;
    match info.hiberfil {
        Hiberfil::Active(sig) => WindowsState::Hibernated {
            signature: String::from_utf8_lossy(&sig).into_owned(),
        },
        Hiberfil::Unrecognized(sig) if sig.eq_ignore_ascii_case(b"wake") => WindowsState::Unknown {
            reason: "hiberfil.sys says \"wake\": Windows resumed from hibernation \
                         earlier and is most likely not hibernated now"
                .to_owned(),
        },
        Hiberfil::Unrecognized(sig) => WindowsState::Unknown {
            reason: format!(
                "hiberfil.sys starts with an unknown header ({:02x} {:02x} {:02x} {:02x})",
                sig[0], sig[1], sig[2], sig[3]
            ),
        },
        // ntfs-3g also refuses an empty hiberfil.sys: Windows may still be
        // hibernated, with the image on another volume.
        Hiberfil::Empty => WindowsState::Unknown {
            reason: "hiberfil.sys is empty".to_owned(),
        },
        Hiberfil::Missing | Hiberfil::Cleared if info.dirty => {
            WindowsState::Dirty { system_volume }
        }
        Hiberfil::Missing | Hiberfil::Cleared => WindowsState::Clean { system_volume },
    }
}

/// Reads the dirty flag, `hiberfil.sys` and the `Windows` folder of the NTFS
/// volume at `offset`. Only reads.
pub fn inspect<R: Read + Seek>(reader: &mut R, offset: u64, size: u64) -> Result<VolumeInfo> {
    let mut vol = Volume::open(reader, offset, size)?;

    let volume = vol.record(VOLUME_RECORD)?;
    let info = volume
        .attributes()?
        .into_iter()
        .find(|a| a.ty == ATTR_VOLUME_INFORMATION)
        .ok_or(NtfsError::Corrupt("$Volume has no volume information"))?;
    let AttrBody::Resident(value) = info.body else {
        return Err(NtfsError::Corrupt("$Volume information is not resident"));
    };
    let dirty = u16_at(value, 10)? & VOLUME_DIRTY != 0;

    let root = vol.record(ROOT_RECORD)?;
    if root.flags & RECORD_IS_DIRECTORY == 0 {
        return Err(NtfsError::Corrupt("the root is not a directory"));
    }
    let entries = vol.root_entries(&root)?;

    let hiberfil = match vol.find_in_root(&entries, "hiberfil.sys", false)? {
        None => Hiberfil::Missing,
        Some(file) => vol.hiberfil_header(&file)?,
    };
    let has_windows_dir = vol.find_in_root(&entries, "windows", true)?.is_some();

    Ok(VolumeInfo {
        dirty,
        hiberfil,
        has_windows_dir,
    })
}

/// Read only fixed native preparation evidence. No mount, registry
/// replay, reparse points or guest-controlled host filesystem paths.
pub fn preparation_file<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    parts: &[&str],
) -> Result<Vec<u8>> {
    if parts.is_empty()
        || parts.len() > 8
        || parts.iter().any(|name| {
            name.is_empty()
                || matches!(*name, "." | "..")
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        })
    {
        return Err(NtfsError::Unsupported("invalid evidence path"));
    }
    let mut vol = Volume::open(reader, offset, size)?;
    let mut record = vol.record(ROOT_RECORD)?;
    for (i, name) in parts.iter().enumerate() {
        let entries = vol.root_entries(&record)?;
        record = vol
            .find_child(record.number, &entries, name, i + 1 != parts.len())?
            .ok_or(NtfsError::Corrupt("missing preparation file or directory"))?;
        if record.attributes()?.iter().any(|a| a.ty == 0xc0) {
            return Err(NtfsError::Unsupported("reparse point in preparation path"));
        }
    }
    let data = vol
        .data(&record, ATTR_DATA, "")?
        .ok_or(NtfsError::Corrupt("missing evidence data"))?;
    if data.len() == 0 || data.len() > 512 << 20 {
        return Err(NtfsError::Unsupported("preparation file size"));
    }
    let mut bytes = Vec::with_capacity(data.len() as usize);
    while bytes.len() < data.len() as usize {
        let n = (data.len() as usize - bytes.len()).min(MAX_READ);
        bytes.extend(vol.read_data(&data, bytes.len() as u64, n)?);
    }
    Ok(bytes)
}

/// Hibernation signatures. Lower case ones come from older Windows versions;
/// `RSTR` marks an image that is being resumed. `wake` is not here: Windows
/// writes it after it has resumed, so the image is stale, not pending (ntfs-3g
/// does not refuse it either). It is reported as unknown instead of clean.
fn is_hibernation_signature(sig: &[u8; 4]) -> bool {
    [b"hibr", b"rstr"]
        .iter()
        .any(|known| sig.eq_ignore_ascii_case(*known))
}

struct Volume<'r, R> {
    reader: &'r mut R,
    base: u64,
    size: u64,
    cluster_size: u64,
    record_size: usize,
    mft: Stream,
}

/// One MFT record, with its fixups applied.
struct Record {
    number: u64,
    data: Vec<u8>,
    flags: u16,
    sequence: u16,
    base_record: u64,
}

struct Attribute<'a> {
    ty: u32,
    name: String,
    body: AttrBody<'a>,
}

enum AttrBody<'a> {
    Resident(&'a [u8]),
    NonResident(NonResident<'a>),
}

struct NonResident<'a> {
    lowest_vcn: u64,
    runs: &'a [u8],
    /// Compressed or encrypted: the clusters do not hold the plain data.
    transformed: bool,
    data_size: u64,
    initialized_size: u64,
}

/// A contiguous piece of a non-resident attribute. `lcn` is `None` for a
/// sparse run, which reads as zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    vcn: u64,
    lcn: Option<u64>,
    clusters: u64,
}

/// A non-resident attribute's content, possibly gathered from several extents.
#[derive(Debug, Clone, Default)]
struct Stream {
    runs: Vec<Run>,
    data_size: u64,
    initialized_size: u64,
}

enum Data {
    Resident(Vec<u8>),
    NonResident(Stream),
}

impl Data {
    fn len(&self) -> u64 {
        match self {
            Data::Resident(bytes) => bytes.len() as u64,
            Data::NonResident(stream) => stream.data_size,
        }
    }
}

/// A root directory entry: the name it is listed under and the MFT reference.
struct Entry {
    name: String,
    reference: u64,
}

impl<'r, R: Read + Seek> Volume<'r, R> {
    fn open(reader: &'r mut R, base: u64, size: u64) -> Result<Self> {
        let mut vol = Volume {
            reader,
            base,
            size,
            cluster_size: 0,
            record_size: 0,
            mft: Stream::default(),
        };
        let boot = vol.read(0, 512)?;
        let geometry = Geometry::parse(&boot)?;
        vol.cluster_size = geometry.cluster_size;
        vol.record_size = geometry.record_size;

        // Record 0 describes the MFT itself. It sits at the MFT's first
        // cluster, which is all that can be read before its runs are known.
        let mft_start = geometry
            .mft_lcn
            .checked_mul(vol.cluster_size)
            .ok_or(NtfsError::Corrupt("the MFT location is out of range"))?;
        let mut raw = vol.read(mft_start, vol.record_size)?;
        let record0 = Record::parse(MFT_RECORD, &mut raw)?;

        // First map the MFT with the extents in record 0 alone, which always
        // include its start, so that an attribute list pointing at other
        // records can then be followed.
        let mut extents = Vec::new();
        for attr in record0.attributes()? {
            if attr.ty == ATTR_DATA
                && attr.name.is_empty()
                && let AttrBody::NonResident(nr) = attr.body
            {
                extents.push(Extent::from(&nr)?);
            }
        }
        vol.mft = Stream::join(extents)?;
        if let Some(Data::NonResident(stream)) = vol.data(&record0, ATTR_DATA, "")? {
            vol.mft = stream;
        } else {
            return Err(NtfsError::Corrupt("the MFT has no data"));
        }
        Ok(vol)
    }

    /// Reads `len` bytes at `offset` from the start of the volume.
    fn read(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(len as u64)
            .filter(|&end| end <= self.size)
            .ok_or(NtfsError::Corrupt(
                "a structure points past the end of the volume",
            ))?;
        let (start, end) = self
            .base
            .checked_add(offset)
            .zip(self.base.checked_add(end))
            .ok_or(NtfsError::Corrupt(
                "the volume lies past the end of the disk",
            ))?;
        let aligned_start = start - start % READ_ALIGN;
        let aligned_end = end.div_ceil(READ_ALIGN) * READ_ALIGN;
        let mut buf = vec![0u8; (aligned_end - aligned_start) as usize];

        self.reader.seek(SeekFrom::Start(aligned_start))?;
        // The aligned end may pass the end of an image file; only the bytes
        // that were asked for must be there.
        let mut filled = 0;
        while filled < buf.len() {
            match self.reader.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err.into()),
            }
        }
        let from = (start - aligned_start) as usize;
        let to = (end - aligned_start) as usize;
        if filled < to {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        buf.truncate(to);
        buf.drain(..from);
        Ok(buf)
    }

    fn record(&mut self, number: u64) -> Result<Record> {
        let record_size = self.record_size as u64;
        let offset = number
            .checked_mul(record_size)
            .filter(|&o| o.saturating_add(record_size) <= self.mft.data_size)
            .ok_or(NtfsError::Corrupt("an MFT record number is out of range"))?;
        let mft = std::mem::take(&mut self.mft);
        let raw = self.read_stream(&mft, offset, self.record_size);
        self.mft = mft;
        Record::parse(number, &mut raw?)
    }

    /// Reads `len` bytes at `offset` of a non-resident stream. Sparse runs and
    /// bytes past the initialized size read as zeros, as in Windows.
    fn read_stream(&mut self, stream: &Stream, offset: u64, len: usize) -> Result<Vec<u8>> {
        if len > MAX_READ {
            return Err(NtfsError::Corrupt("a read is too large"));
        }
        let end = offset
            .checked_add(len as u64)
            .filter(|&end| end <= stream.data_size)
            .ok_or(NtfsError::Corrupt("a read goes past the end of a file"))?;
        let mut out = vec![0u8; len];
        let mut pos = offset;
        while pos < end.min(stream.initialized_size) {
            let vcn = pos / self.cluster_size;
            let run = stream
                .runs
                .iter()
                .find(|r| vcn >= r.vcn && vcn - r.vcn < r.clusters)
                .copied()
                .ok_or(NtfsError::Corrupt("a file's data is not mapped"))?;
            let run_end = (run.vcn + run.clusters).saturating_mul(self.cluster_size);
            let chunk_end = end.min(run_end).min(stream.initialized_size);
            let chunk = (chunk_end - pos) as usize;
            if let Some(lcn) = run.lcn {
                let in_run = pos - run.vcn * self.cluster_size;
                let at = lcn
                    .checked_mul(self.cluster_size)
                    .and_then(|o| o.checked_add(in_run))
                    .ok_or(NtfsError::Corrupt("a cluster number is out of range"))?;
                let bytes = self.read(at, chunk)?;
                let from = (pos - offset) as usize;
                out[from..from + chunk].copy_from_slice(&bytes);
            }
            pos = chunk_end;
        }
        Ok(out)
    }

    fn read_data(&mut self, data: &Data, offset: u64, len: usize) -> Result<Vec<u8>> {
        match data {
            Data::Resident(bytes) => {
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                bytes
                    .get(start..start.saturating_add(len))
                    .map(<[u8]>::to_vec)
                    .ok_or(NtfsError::Corrupt("a read goes past the end of a file"))
            }
            Data::NonResident(stream) => self.read_stream(stream, offset, len),
        }
    }

    /// Finds the attribute `ty` named `name` of a file, following its
    /// attribute list when the attribute is spread over several records.
    fn data(&mut self, record: &Record, ty: u32, name: &str) -> Result<Option<Data>> {
        let mut extents = Vec::new();
        let mut list = None;
        for attr in record.attributes()? {
            if attr.ty == ATTR_ATTRIBUTE_LIST {
                list = Some(match &attr.body {
                    AttrBody::Resident(bytes) => Data::Resident(bytes.to_vec()),
                    AttrBody::NonResident(nr) => {
                        if nr.transformed {
                            return Err(NtfsError::Unsupported("a compressed attribute list"));
                        }
                        let stream = Stream::join(vec![Extent::from(nr)?])?;
                        Data::NonResident(stream)
                    }
                });
            }
            if attr.ty != ty || !attr.name.eq_ignore_ascii_case(name) {
                continue;
            }
            match attr.body {
                AttrBody::Resident(bytes) => return Ok(Some(Data::Resident(bytes.to_vec()))),
                AttrBody::NonResident(nr) => extents.push(Extent::from(&nr)?),
            }
        }

        if let Some(list) = list {
            let len = list.len();
            if len > MAX_ATTRIBUTE_LIST {
                return Err(NtfsError::Corrupt("an attribute list is too large"));
            }
            let bytes = self.read_data(&list, 0, len as usize)?;
            for other in attribute_list_records(&bytes, ty, name)? {
                if other == record.number {
                    continue;
                }
                let ext = self.record(other)?;
                if ext.base_record != record.number {
                    return Err(NtfsError::Corrupt(
                        "an attribute list points at another file",
                    ));
                }
                for attr in ext.attributes()? {
                    if attr.ty == ty
                        && attr.name.eq_ignore_ascii_case(name)
                        && let AttrBody::NonResident(nr) = attr.body
                    {
                        extents.push(Extent::from(&nr)?);
                    }
                }
                if extents.len() > MAX_EXTENTS {
                    return Err(NtfsError::Corrupt("a file has too many extents"));
                }
            }
        }

        if extents.is_empty() {
            return Ok(None);
        }
        Stream::join(extents).map(|s| Some(Data::NonResident(s)))
    }

    /// Every entry of the root directory's index, from its index root and its
    /// index blocks. Blocks are read in order rather than as a tree: stale
    /// entries are fine, because each match is checked against its MFT record.
    fn root_entries(&mut self, root: &Record) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        let index_root = match self.data(root, ATTR_INDEX_ROOT, "$I30")? {
            Some(Data::Resident(bytes)) => bytes,
            _ => return Err(NtfsError::Corrupt("the root has no index")),
        };
        let block_size = u32_at(&index_root, 8)? as usize;
        index_entries(&index_root, 16, &mut entries)?;

        let Some(alloc) = self.data(root, ATTR_INDEX_ALLOCATION, "$I30")? else {
            return Ok(entries);
        };
        if !block_size.is_power_of_two() || !(FIXUP_STRIDE..=MAX_RECORD_SIZE).contains(&block_size)
        {
            return Err(NtfsError::Corrupt("the index block size is not valid"));
        }
        let total = alloc.len();
        if total > MAX_INDEX_ALLOCATION {
            return Err(NtfsError::Corrupt("the root index is too large"));
        }
        let mut offset = 0;
        while offset + block_size as u64 <= total {
            let mut block = self.read_data(&alloc, offset, block_size)?;
            offset += block_size as u64;
            // Blocks that were never used hold no index.
            if &block[..4] != b"INDX" {
                continue;
            }
            apply_fixups(&mut block, b"INDX")?;
            index_entries(&block, 0x18, &mut entries)?;
        }
        Ok(entries)
    }

    fn find_in_root(
        &mut self,
        entries: &[Entry],
        name: &str,
        directory: bool,
    ) -> Result<Option<Record>> {
        self.find_child(ROOT_RECORD, entries, name, directory)
    }

    fn find_child(
        &mut self,
        parent: u64,
        entries: &[Entry],
        name: &str,
        directory: bool,
    ) -> Result<Option<Record>> {
        let mut tried = std::collections::HashSet::new();
        let mut found = None;
        for entry in entries.iter().filter(|e| e.name.eq_ignore_ascii_case(name)) {
            let number = entry.reference & 0x0000_FFFF_FFFF_FFFF;
            let sequence = (entry.reference >> 48) as u16;
            if !tried.insert(entry.reference) {
                continue;
            }
            let record = self.record(number)?;
            let is_dir = record.flags & RECORD_IS_DIRECTORY != 0;
            if record.flags & RECORD_IN_USE == 0
                || (sequence != 0 && record.sequence != sequence)
                || record.base_record != 0
                || is_dir != directory
            {
                continue;
            }
            if record.has_name_in(parent, name)? {
                if found.is_some() {
                    return Err(NtfsError::Corrupt("ambiguous file name"));
                }
                found = Some(record);
            }
        }
        Ok(found)
    }

    fn hiberfil_header(&mut self, file: &Record) -> Result<Hiberfil> {
        let Some(data) = self.data(file, ATTR_DATA, "")? else {
            return Ok(Hiberfil::Empty);
        };
        if let Data::NonResident(stream) = &data
            && stream.runs.is_empty()
            && stream.data_size > 0
        {
            return Err(NtfsError::Corrupt("hiberfil.sys has no data runs"));
        }
        if data.len() < 4 {
            return Ok(Hiberfil::Empty);
        }
        let bytes = self.read_data(&data, 0, 4)?;
        let sig: [u8; 4] = bytes[..4]
            .try_into()
            .map_err(|_| NtfsError::Corrupt("hiberfil.sys header"))?;
        Ok(if sig == [0; 4] {
            Hiberfil::Cleared
        } else if is_hibernation_signature(&sig) {
            Hiberfil::Active(sig)
        } else {
            Hiberfil::Unrecognized(sig)
        })
    }
}

/// The volume geometry from the NTFS boot sector.
struct Geometry {
    cluster_size: u64,
    record_size: usize,
    mft_lcn: u64,
}

impl Geometry {
    fn parse(boot: &[u8]) -> Result<Geometry> {
        if boot.get(3..11) != Some(b"NTFS    ") {
            return Err(NtfsError::Corrupt("no NTFS boot sector"));
        }
        let sector = u64::from(u16_at(boot, 0x0B)?);
        if !sector.is_power_of_two() || !(256..=4096).contains(&sector) {
            return Err(NtfsError::Corrupt("the sector size is not valid"));
        }
        // Values above 0x80 encode cluster sizes too large for one byte:
        // 2^(256 - value) sectors.
        let raw = boot[0x0D];
        let sectors_per_cluster = match raw {
            0 => return Err(NtfsError::Corrupt("the cluster size is zero")),
            1..=0x80 => u64::from(raw),
            _ => 1u64
                .checked_shl(256 - u32::from(raw))
                .ok_or(NtfsError::Corrupt("the cluster size is not valid"))?,
        };
        let cluster_size = sector
            .checked_mul(sectors_per_cluster)
            .filter(|&c| c.is_power_of_two() && c <= MAX_CLUSTER_SIZE)
            .ok_or(NtfsError::Corrupt("the cluster size is not valid"))?;

        // Positive: clusters per record. Negative: the record is 2^-n bytes.
        let per_record = boot[0x40] as i8;
        let record_size = if per_record > 0 {
            (per_record as u64).saturating_mul(cluster_size)
        } else {
            1u64.checked_shl(u32::from(per_record.unsigned_abs()))
                .unwrap_or(u64::MAX)
        };
        if !record_size.is_power_of_two()
            || !(FIXUP_STRIDE as u64..=MAX_RECORD_SIZE as u64).contains(&record_size)
        {
            return Err(NtfsError::Corrupt("the MFT record size is not valid"));
        }

        Ok(Geometry {
            cluster_size,
            record_size: record_size as usize,
            mft_lcn: u64_at(boot, 0x30)?,
        })
    }
}

impl Record {
    fn parse(number: u64, raw: &mut [u8]) -> Result<Record> {
        apply_fixups(raw, b"FILE")?;
        let used = (u32_at(raw, 24)? as usize).min(raw.len());
        Ok(Record {
            number,
            flags: u16_at(raw, 22)?,
            sequence: u16_at(raw, 16)?,
            base_record: u64_at(raw, 32)? & 0x0000_FFFF_FFFF_FFFF,
            data: raw[..used].to_vec(),
        })
    }

    fn attributes(&self) -> Result<Vec<Attribute<'_>>> {
        let buf = &self.data;
        let mut attrs = Vec::new();
        let mut pos = u16_at(buf, 20)? as usize;
        // Every attribute is at least 16 bytes, so this bounds the loop even
        // if the end marker is missing.
        for _ in 0..buf.len() / 16 + 1 {
            let ty = u32_at(buf, pos)?;
            if ty == ATTR_END {
                return Ok(attrs);
            }
            let len = u32_at(buf, pos + 4)? as usize;
            if len < 24 || !len.is_multiple_of(8) || pos + len > buf.len() {
                return Err(NtfsError::Corrupt("an attribute has a bad length"));
            }
            let attr = &buf[pos..pos + len];
            let name_len = usize::from(attr[9]);
            let name_off = usize::from(u16_at(attr, 10)?);
            let name = utf16(slice(attr, name_off, name_len * 2)?);
            let body = if attr[8] == 0 {
                let value_len = u32_at(attr, 16)? as usize;
                let value_off = usize::from(u16_at(attr, 20)?);
                AttrBody::Resident(slice(attr, value_off, value_len)?)
            } else {
                let runs_off = usize::from(u16_at(attr, 32)?);
                if attr.len() < 64 || runs_off > attr.len() {
                    return Err(NtfsError::Corrupt("an attribute has a bad length"));
                }
                AttrBody::NonResident(NonResident {
                    lowest_vcn: u64_at(attr, 16)?,
                    runs: &attr[runs_off..],
                    // 0x00FF: compressed, 0x4000: encrypted.
                    transformed: u16_at(attr, 12)? & 0x40FF != 0,
                    data_size: u64_at(attr, 48)?,
                    initialized_size: u64_at(attr, 56)?,
                })
            };
            attrs.push(Attribute { ty, name, body });
            pos += len;
        }
        Err(NtfsError::Corrupt("an MFT record has no end marker"))
    }

    /// The record has a `$FILE_NAME` called `name` in the expected directory.
    fn has_name_in(&self, directory: u64, name: &str) -> Result<bool> {
        for attr in self.attributes()? {
            if attr.ty != ATTR_FILE_NAME {
                continue;
            }
            let AttrBody::Resident(value) = attr.body else {
                return Err(NtfsError::Corrupt("a file name is not resident"));
            };
            let (parent, file_name) = file_name(value)?;
            if parent & 0x0000_FFFF_FFFF_FFFF == directory && file_name.eq_ignore_ascii_case(name) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// One non-resident extent, with its runs decoded.
struct Extent {
    lowest_vcn: u64,
    runs: Vec<Run>,
    data_size: u64,
    initialized_size: u64,
}

impl Extent {
    fn from(nr: &NonResident<'_>) -> Result<Extent> {
        if nr.transformed {
            return Err(NtfsError::Unsupported(
                "reading compressed or encrypted files",
            ));
        }
        Ok(Extent {
            lowest_vcn: nr.lowest_vcn,
            runs: decode_runs(nr.runs, nr.lowest_vcn)?,
            data_size: nr.data_size,
            initialized_size: nr.initialized_size,
        })
    }
}

impl Stream {
    /// Puts a file's extents together. Only the first extent carries the
    /// sizes; the others continue its runs.
    fn join(mut extents: Vec<Extent>) -> Result<Stream> {
        extents.sort_by_key(|e| e.lowest_vcn);
        extents.dedup_by_key(|e| e.lowest_vcn);
        let first = extents
            .first()
            .filter(|e| e.lowest_vcn == 0)
            .ok_or(NtfsError::Corrupt("a file's first extent is missing"))?;
        let mut stream = Stream {
            runs: Vec::new(),
            data_size: first.data_size,
            initialized_size: first.initialized_size.min(first.data_size),
        };
        for extent in extents {
            stream.runs.extend(extent.runs);
            if stream.runs.len() > MAX_RUNS {
                return Err(NtfsError::Corrupt("a file has too many data runs"));
            }
        }
        Ok(stream)
    }
}

/// Decodes NTFS mapping pairs. Each run gives a length and an LCN relative to
/// the previous run's; a run with no LCN is sparse.
fn decode_runs(bytes: &[u8], first_vcn: u64) -> Result<Vec<Run>> {
    let mut runs = Vec::new();
    let mut pos = 0;
    let mut vcn = first_vcn;
    let mut lcn: i64 = 0;
    loop {
        let header = *bytes
            .get(pos)
            .ok_or(NtfsError::Corrupt("a data run list is truncated"))?;
        if header == 0 {
            return Ok(runs);
        }
        let len_size = usize::from(header & 0x0F);
        let off_size = usize::from(header >> 4);
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(NtfsError::Corrupt("a data run has a bad header"));
        }
        pos += 1;
        let clusters = le_int(slice(bytes, pos, len_size)?, false);
        pos += len_size;
        if clusters <= 0 {
            return Err(NtfsError::Corrupt("a data run has a bad length"));
        }
        let run_lcn = if off_size == 0 {
            None
        } else {
            let delta = le_int(slice(bytes, pos, off_size)?, true);
            pos += off_size;
            lcn = lcn
                .checked_add(delta)
                .filter(|&l| l >= 0)
                .ok_or(NtfsError::Corrupt("a data run points before the volume"))?;
            Some(lcn as u64)
        };
        runs.push(Run {
            vcn,
            lcn: run_lcn,
            clusters: clusters as u64,
        });
        if runs.len() > MAX_RUNS {
            return Err(NtfsError::Corrupt("a file has too many data runs"));
        }
        vcn = vcn
            .checked_add(clusters as u64)
            .ok_or(NtfsError::Corrupt("a data run is too long"))?;
    }
}

/// A little-endian integer of 1 to 8 bytes; `signed` extends the sign bit.
fn le_int(bytes: &[u8], signed: bool) -> i64 {
    let mut buf = [0u8; 8];
    buf[..bytes.len()].copy_from_slice(bytes);
    if signed && bytes.last().is_some_and(|&b| b & 0x80 != 0) {
        buf[bytes.len()..].fill(0xFF);
    }
    i64::from_le_bytes(buf)
}

/// Checks and undoes the update sequence array: NTFS replaces the last two
/// bytes of every 512-byte stride with a counter, so a record that was only
/// half written is caught instead of read as garbage.
fn apply_fixups(buf: &mut [u8], magic: &[u8; 4]) -> Result<()> {
    if buf.get(..4) != Some(magic) {
        return Err(NtfsError::Corrupt("a record has the wrong signature"));
    }
    let usa_offset = usize::from(u16_at(buf, 4)?);
    let usa_count = usize::from(u16_at(buf, 6)?);
    let strides = buf.len() / FIXUP_STRIDE;
    if usa_count != strides + 1 {
        return Err(NtfsError::Corrupt(
            "a record's update sequence has the wrong size",
        ));
    }
    let usa = slice(buf, usa_offset, usa_count * 2)?.to_vec();
    for i in 0..strides {
        let end = (i + 1) * FIXUP_STRIDE - 2;
        if buf[end..end + 2] != usa[..2] {
            return Err(NtfsError::Corrupt("a record was not completely written"));
        }
        buf[end..end + 2].copy_from_slice(&usa[2 + i * 2..4 + i * 2]);
    }
    Ok(())
}

/// Reads index entries from the index node header at `node` in `buf`.
fn index_entries(buf: &[u8], node: usize, out: &mut Vec<Entry>) -> Result<()> {
    let first = node + u32_at(buf, node)? as usize;
    let end = node.saturating_add(u32_at(buf, node + 4)? as usize);
    if end > buf.len() || first > end {
        return Err(NtfsError::Corrupt("an index node has a bad size"));
    }
    let mut pos = first;
    while pos + 16 <= end {
        let len = usize::from(u16_at(buf, pos + 8)?);
        let key_len = usize::from(u16_at(buf, pos + 10)?);
        let flags = u16_at(buf, pos + 12)?;
        if flags & 0x0002 != 0 {
            // The last entry of a node carries no file name.
            return Ok(());
        }
        if len < 16 || pos + len > end || 16 + key_len > len {
            return Err(NtfsError::Corrupt("an index entry has a bad length"));
        }
        let (_, name) = file_name(&buf[pos + 16..pos + 16 + key_len])?;
        out.push(Entry {
            name,
            reference: u64_at(buf, pos)?,
        });
        if out.len() > MAX_INDEX_ENTRIES {
            return Err(NtfsError::Corrupt("the root index has too many entries"));
        }
        pos += len;
    }
    Err(NtfsError::Corrupt("an index node has no last entry"))
}

/// The parent reference and name of a `$FILE_NAME` value.
fn file_name(value: &[u8]) -> Result<(u64, String)> {
    let parent = u64_at(value, 0)?;
    let len = usize::from(
        *value
            .get(64)
            .ok_or(NtfsError::Corrupt("a file name is truncated"))?,
    );
    let name = utf16(slice(value, 66, len * 2)?);
    Ok((parent, name))
}

/// The records an attribute list says hold parts of attribute `ty` `name`.
fn attribute_list_records(list: &[u8], ty: u32, name: &str) -> Result<Vec<u64>> {
    let mut records = Vec::new();
    let mut pos = 0;
    while pos + 26 <= list.len() {
        let entry_ty = u32_at(list, pos)?;
        let len = usize::from(u16_at(list, pos + 4)?);
        if len < 26 || pos + len > list.len() {
            return Err(NtfsError::Corrupt(
                "an attribute list entry has a bad length",
            ));
        }
        let entry = &list[pos..pos + len];
        let entry_name = utf16(slice(
            entry,
            usize::from(entry[7]),
            usize::from(entry[6]) * 2,
        )?);
        if entry_ty == ty && entry_name.eq_ignore_ascii_case(name) {
            let record = u64_at(entry, 16)? & 0x0000_FFFF_FFFF_FFFF;
            if !records.contains(&record) {
                records.push(record);
            }
            if records.len() > MAX_EXTENTS {
                return Err(NtfsError::Corrupt("a file has too many extents"));
            }
        }
        pos += len;
    }
    Ok(records)
}

fn utf16(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    String::from_utf16_lossy(&units)
}

fn slice(buf: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    buf.get(at..at.saturating_add(len))
        .ok_or(NtfsError::Corrupt("a field points outside its record"))
}

fn u16_at(buf: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(array(buf, at)?))
}

fn u32_at(buf: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(array(buf, at)?))
}

fn u64_at(buf: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(array(buf, at)?))
}

fn array<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N]> {
    slice(buf, at, N)?
        .try_into()
        .map_err(|_| NtfsError::Corrupt("a field points outside its record"))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::testutil::{
        NTFS_CLUSTER, NTFS_HIBERFIL_LCN, NTFS_INDEX_LCN, NTFS_MFT_LCN, NTFS_RECORD, NtfsImage,
    };

    fn info(image: &[u8]) -> Result<VolumeInfo> {
        inspect(&mut Cursor::new(image), 0, image.len() as u64)
    }

    fn state(image: &[u8]) -> WindowsState {
        windows_state(&mut Cursor::new(image), 0, image.len() as u64)
    }

    #[test]
    fn a_zeroed_hiberfil_means_shut_down() {
        let image = NtfsImage::new().hiberfil(&[0; 16]).build();
        let info = info(&image).unwrap();
        assert_eq!(info.hiberfil, Hiberfil::Cleared);
        assert!(!info.dirty);
        assert_eq!(
            state(&image),
            WindowsState::Clean {
                system_volume: true
            }
        );
    }

    #[test]
    fn every_hibernation_signature_is_caught() {
        for sig in [b"HIBR", b"hibr", b"RSTR", b"HiBr"] {
            let image = NtfsImage::new().hiberfil(sig).build();
            assert_eq!(
                state(&image),
                WindowsState::Hibernated {
                    signature: String::from_utf8_lossy(sig).into_owned()
                },
                "{sig:?}"
            );
        }
    }

    #[test]
    fn wake_warns_instead_of_blocking() {
        for sig in [b"wake", b"WAKE"] {
            let image = NtfsImage::new().hiberfil(sig).build();
            assert!(
                matches!(state(&image), WindowsState::Unknown { ref reason } if reason.contains("resumed")),
                "{sig:?}"
            );
        }
    }

    #[test]
    fn hibernation_wins_over_the_dirty_flag() {
        let image = NtfsImage::new().hiberfil(b"HIBR").dirty().build();
        assert!(matches!(state(&image), WindowsState::Hibernated { .. }));
    }

    #[test]
    fn finds_hiberfil_in_any_case() {
        let image = NtfsImage::new()
            .hiberfil(b"HIBR")
            .hiberfil_name("HIBERFIL.SYS")
            .build();
        assert_eq!(info(&image).unwrap().hiberfil, Hiberfil::Active(*b"HIBR"));
    }

    #[test]
    fn finds_hiberfil_in_an_index_block() {
        let image = NtfsImage::new()
            .hiberfil(b"HIBR")
            .windows_dir()
            .index_in_block()
            .build();
        let info = info(&image).unwrap();
        assert_eq!(info.hiberfil, Hiberfil::Active(*b"HIBR"));
        assert!(info.has_windows_dir);
    }

    #[test]
    fn reads_a_resident_hiberfil() {
        let image = NtfsImage::new()
            .hiberfil(b"wake\0\0\0\0")
            .resident_hiberfil()
            .build();
        assert_eq!(
            info(&image).unwrap().hiberfil,
            Hiberfil::Unrecognized(*b"wake")
        );
    }

    #[test]
    fn no_hiberfil_and_a_windows_folder_is_a_clean_system_volume() {
        let image = NtfsImage::new().windows_dir().build();
        assert_eq!(
            state(&image),
            WindowsState::Clean {
                system_volume: true
            }
        );
    }

    #[test]
    fn a_data_volume_says_nothing_about_windows() {
        let image = NtfsImage::new().build();
        let info = info(&image).unwrap();
        assert_eq!(info.hiberfil, Hiberfil::Missing);
        assert!(!info.has_windows_dir);
        assert_eq!(
            state(&image),
            WindowsState::Clean {
                system_volume: false
            }
        );
    }

    #[test]
    fn reports_the_dirty_flag() {
        let image = NtfsImage::new().windows_dir().dirty().build();
        assert_eq!(
            state(&image),
            WindowsState::Dirty {
                system_volume: true
            }
        );
    }

    #[test]
    fn an_unknown_header_is_not_called_clean() {
        let image = NtfsImage::new().hiberfil(b"ABCD").build();
        assert!(matches!(state(&image), WindowsState::Unknown { .. }));
    }

    #[test]
    fn a_short_hiberfil_is_not_called_clean() {
        let image = NtfsImage::new().hiberfil(b"HI").resident_hiberfil().build();
        assert_eq!(info(&image).unwrap().hiberfil, Hiberfil::Empty);
        assert!(matches!(state(&image), WindowsState::Unknown { .. }));
    }

    #[test]
    fn ignores_an_entry_whose_record_was_deleted() {
        let mut image = NtfsImage::new().hiberfil(b"HIBR").build();
        let flags = NTFS_MFT_LCN * NTFS_CLUSTER + 6 * NTFS_RECORD + 22;
        image[flags] = 0; // no longer in use
        assert_eq!(info(&image).unwrap().hiberfil, Hiberfil::Missing);
    }

    #[test]
    fn ignores_an_entry_whose_record_was_reused() {
        let mut image = NtfsImage::new().hiberfil(b"HIBR").build();
        let sequence = NTFS_MFT_LCN * NTFS_CLUSTER + 6 * NTFS_RECORD + 16;
        image[sequence] = 2;
        assert_eq!(info(&image).unwrap().hiberfil, Hiberfil::Missing);
    }

    #[test]
    fn reads_a_volume_inside_a_disk() {
        let volume = NtfsImage::new().hiberfil(b"HIBR").build();
        let offset = 3 * 512;
        let mut disk = vec![0xEEu8; offset];
        disk.extend_from_slice(&volume);
        disk.extend_from_slice(&[0xEE; 100]);
        let found = inspect(&mut Cursor::new(&disk), offset as u64, volume.len() as u64);
        assert_eq!(found.unwrap().hiberfil, Hiberfil::Active(*b"HIBR"));
    }

    #[test]
    fn a_torn_record_is_an_error() {
        let mut image = NtfsImage::new().hiberfil(b"HIBR").build();
        // The last two bytes of the record's first 512-byte stride.
        let stride_end = NTFS_MFT_LCN * NTFS_CLUSTER + 6 * NTFS_RECORD + 510;
        image[stride_end] ^= 0xFF;
        let err = info(&image).unwrap_err();
        assert!(err.to_string().contains("not completely written"), "{err}");
    }

    #[test]
    fn garbage_and_truncated_volumes_are_errors() {
        assert!(info(&[0u8; 4096]).is_err());
        assert!(info(&[]).is_err());
        let image = NtfsImage::new().hiberfil(b"HIBR").build();
        assert!(info(&image[..NTFS_MFT_LCN * NTFS_CLUSTER + 2048]).is_err());
        assert!(matches!(
            state(&image[..8192]),
            WindowsState::Unknown { .. }
        ));
    }

    #[test]
    fn decodes_data_runs() {
        // 4 clusters at 0x1234, 2 sparse, 3 at 0x1234 - 0x34 = 0x1200.
        let runs = decode_runs(&[0x21, 4, 0x34, 0x12, 0x01, 2, 0x11, 3, 0xCC, 0], 0).unwrap();
        assert_eq!(
            runs,
            [
                Run {
                    vcn: 0,
                    lcn: Some(0x1234),
                    clusters: 4
                },
                Run {
                    vcn: 4,
                    lcn: None,
                    clusters: 2
                },
                Run {
                    vcn: 6,
                    lcn: Some(0x1200),
                    clusters: 3
                },
            ]
        );
    }

    #[test]
    fn rejects_bad_data_runs() {
        assert!(decode_runs(&[0x21, 4, 0x34], 0).is_err(), "truncated");
        assert!(
            decode_runs(&[0x21, 4, 0x34, 0x12], 0).is_err(),
            "no end marker"
        );
        assert!(
            decode_runs(&[0x09, 1, 0], 0).is_err(),
            "length field too wide"
        );
        assert!(decode_runs(&[0x10, 0], 0).is_err(), "no length");
        assert!(decode_runs(&[0x11, 0, 5, 0], 0).is_err(), "zero length");
        assert!(
            decode_runs(&[0x11, 1, 0xFF, 0], 0).is_err(),
            "before the volume"
        );
    }

    #[test]
    fn reads_the_negative_record_size_encoding() {
        let mut boot = NtfsImage::new().build()[..512].to_vec();
        assert_eq!(Geometry::parse(&boot).unwrap().record_size, 1024);
        boot[0x40] = 1; // one cluster per record
        assert_eq!(Geometry::parse(&boot).unwrap().record_size, 4096);
        boot[0x40] = (-31i8) as u8;
        assert!(Geometry::parse(&boot).is_err());
        boot[0x40] = 0xF6;
        boot[0x0D] = 0xF4; // 2^12 sectors per cluster: 2 MiB
        assert_eq!(
            Geometry::parse(&boot).unwrap().cluster_size,
            2 * 1024 * 1024
        );
        boot[0x0D] = 0x81;
        assert!(Geometry::parse(&boot).is_err());
    }

    /// Damages every byte that `inspect` reads, one at a time, and checks that
    /// it never panics or hangs: it answers or returns an error.
    #[test]
    fn survives_corruption_anywhere() {
        let mut image = NtfsImage::new()
            .hiberfil(b"HIBR")
            .windows_dir()
            .index_in_block()
            .build();
        // The boot sector, then every record and block the volume uses.
        let mut ranges = Vec::new();
        ranges.push(0..512);
        let mft = NTFS_MFT_LCN * NTFS_CLUSTER;
        for record in [0, 3, 5, 6, 7] {
            let at = mft + record * NTFS_RECORD;
            ranges.push(at..at + NTFS_RECORD);
        }
        let index = NTFS_INDEX_LCN * NTFS_CLUSTER;
        ranges.push(index..index + 1024);
        let hiberfil = NTFS_HIBERFIL_LCN * NTFS_CLUSTER;
        ranges.push(hiberfil..hiberfil + 8);

        for at in ranges.into_iter().flatten() {
            let original = image[at];
            for value in [original ^ 0xFF, original ^ 0x01, 0x00, 0x80, 0xFF] {
                image[at] = value;
                let _ = info(&image);
            }
            image[at] = original;
        }
        assert_eq!(info(&image).unwrap().hiberfil, Hiberfil::Active(*b"HIBR"));
    }
}
