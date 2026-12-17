//! Builds the private ESP (T7): a fresh FAT32 volume that holds a copy of the
//! Windows boot files and nothing else, so the VM never writes the real ESP.
//!
//! The real ESP is read through a window that cannot reach outside its
//! partition, and only through Wada's own FAT reader: nothing is mounted and
//! nothing is written to the source. The copy is taken twice, before and
//! after the new volume is written, and refused if the two differ.

use std::collections::HashSet;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use sha2::{Digest, Sha256};
use thiserror::Error;

use super::{
    EspRejection, MIN_FREE_BYTES, Manifest, ManifestFile, WINDOWS_LOADER, key, validate_esp,
};
use crate::bcd::{BcdError, repoint_partition};
use crate::fat::format::{FormatError, FormatOptions, format};
use crate::fat::{Fat32, FatError};
use crate::firewall::ValidatedLayout;
use crate::firewall::planner::PrivateEsp;

/// The only tree copied from the real ESP.
const BOOT_DIR: [&str; 3] = ["EFI", "Microsoft", "Boot"];
const BCD: &str = r"\EFI\Microsoft\Boot\BCD";
/// Bounds the walk of a hostile or damaged source.
const MAX_FILES: usize = 4096;
/// Marks the hash's input format, so a later change cannot collide with it.
const GENERATION_TAG: &[u8] = b"wada private ESP source v1\0";

#[derive(Debug, Error)]
pub enum BuildError {
    #[error("the layout has no ESP")]
    NoEsp,
    #[error("the real ESP is not a FAT32 volume Wada can read: {0}")]
    RealEsp(FatError),
    #[error("the real ESP has no {0}")]
    Missing(String),
    #[error("the private ESP's volume ID must be nonzero and differ from the real ESP's")]
    VolumeId,
    #[error(
        "the real ESP changed while its boot files were copied; \
         try again when nothing is updating it"
    )]
    SourceChanged,
    #[error("cannot build the private ESP: {0}")]
    Format(#[from] FormatError),
    #[error("cannot repoint the copied BCD to the private ESP: {0}")]
    Bcd(#[from] BcdError),
    #[error("the private ESP failed its own check: {0}")]
    Rejected(#[from] EspRejection),
}

/// Reads `len` bytes of `source` from `start` as a volume of its own. Reads
/// stop at the end of the window, so no read leaves the partition.
struct Window<'a, S> {
    source: &'a mut S,
    start: u64,
    len: u64,
    pos: u64,
}

impl<'a, S> Window<'a, S> {
    fn new(source: &'a mut S, start: u64, len: u64) -> io::Result<Self> {
        start
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "partition overflows"))?;
        Ok(Self {
            source,
            start,
            len,
            pos: 0,
        })
    }
}

impl<S: Read + Seek> Read for Window<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let n = (buf.len() as u64).min(left) as usize;
        if n == 0 {
            return Ok(0);
        }
        // Seek every time: the source is shared and its position not ours.
        self.source.seek(SeekFrom::Start(self.start + self.pos))?;
        let read = self.source.read(&mut buf[..n])?;
        self.pos += read as u64;
        Ok(read)
    }
}

impl<S> Seek for Window<'_, S> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::End(delta) => self.len.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
        };
        self.pos = pos.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "seek before the partition")
        })?;
        Ok(self.pos)
    }
}

/// The Windows boot files on the real ESP at one moment.
struct Snapshot {
    volume_id: u32,
    /// Paths as the real ESP spells them, with their bytes, sorted by path.
    files: Vec<(String, Vec<u8>)>,
    generation: [u8; 32],
}

fn generation(volume_id: u32, files: &[(String, Vec<u8>)]) -> [u8; 32] {
    let mut hashes: Vec<(&str, [u8; 32])> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), Sha256::digest(bytes).into()))
        .collect();
    hashes.sort();
    let mut h = Sha256::new();
    h.update(GENERATION_TAG);
    h.update(volume_id.to_le_bytes());
    for (path, digest) in hashes {
        // Length-prefixed, so no two lists hash the same input.
        h.update((path.len() as u64).to_le_bytes());
        h.update(path.as_bytes());
        h.update(digest);
    }
    h.finalize().into()
}

/// The BCD hive's transaction logs. They belong to the real ESP's hive: a
/// log replayed over the repointed copy could undo the repoint, so they are
/// left behind and Windows starts fresh ones. Nothing is lost: the hive
/// reader refuses a dirty hive, so a hive that is copied has no changes
/// waiting in its logs.
fn is_bcd_log(path: &str) -> bool {
    let bcd = key(BCD);
    ["LOG", "LOG1", "LOG2"]
        .iter()
        .any(|ext| key(path) == format!("{bcd}.{ext}"))
}

/// Reads the whole Windows boot tree of the real ESP, and nothing outside it.
fn snapshot<S: Read + Seek>(source: &mut S, start: u64, len: u64) -> Result<Snapshot, BuildError> {
    let window = Window::new(source, start, len).map_err(|e| BuildError::RealEsp(e.into()))?;
    let mut fat = Fat32::open(window, len).map_err(BuildError::RealEsp)?;
    let volume_id = fat.geometry().volume_id;

    // Find the tree one level at a time, keeping each name as it is stored.
    let mut dir = fat.geometry().root_cluster;
    let mut prefix = String::new();
    for part in BOOT_DIR {
        let entry = fat
            .list(dir)
            .map_err(BuildError::RealEsp)?
            .into_iter()
            .find(|e| e.is_dir && e.name.to_uppercase() == part.to_uppercase())
            .ok_or_else(|| BuildError::Missing(format!(r"{prefix}\{part}")))?;
        prefix = format!(r"{prefix}\{}", entry.name);
        dir = entry.first_cluster;
    }

    let mut files = Vec::new();
    let mut seen = HashSet::from([dir]);
    let mut stack = vec![(prefix, dir)];
    while let Some((path, cluster)) = stack.pop() {
        for entry in fat.list(cluster).map_err(BuildError::RealEsp)? {
            let path = format!(r"{path}\{}", entry.name);
            if entry.is_dir {
                if !seen.insert(entry.first_cluster) {
                    return Err(BuildError::RealEsp(FatError::Invalid("directory loop")));
                }
                stack.push((path, entry.first_cluster));
            } else if !is_bcd_log(&path) {
                if files.len() == MAX_FILES {
                    return Err(BuildError::RealEsp(FatError::Invalid(
                        "too many Windows boot files",
                    )));
                }
                let bytes = fat.read_file(&entry).map_err(BuildError::RealEsp)?;
                files.push((path, bytes));
            }
        }
    }
    files.sort();
    for required in [WINDOWS_LOADER, BCD] {
        if !files.iter().any(|(path, _)| key(path) == key(required)) {
            return Err(BuildError::Missing(required.to_owned()));
        }
    }
    let generation = generation(volume_id, &files);
    Ok(Snapshot {
        volume_id,
        files,
        generation,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Builds the private ESP for `layout`: a raw FAT32 volume of exactly the real
/// ESP's length and the disk's sector size, holding a copy of
/// `\EFI\Microsoft\Boot` and nothing else, with FAT volume ID `volume_id` and
/// partition GUID `esp.guid`. `source` reads the real disk and is only read.
///
/// The result has passed [`validate_esp`]. Callers write it to a private file;
/// the real ESP is never changed.
pub fn build_esp<S: Read + Seek>(
    layout: &ValidatedLayout,
    source: &mut S,
    esp: PrivateEsp,
    volume_id: u32,
) -> Result<(Vec<u8>, Manifest), BuildError> {
    let table = layout.table();
    let sector = table.sector_size;
    let real = table
        .partitions
        .iter()
        .find(|p| p.unique_guid == layout.installation().esp)
        .ok_or(BuildError::NoEsp)?;
    let (start, len) = (real.offset(sector), real.size(sector));
    if volume_id == 0 {
        return Err(BuildError::VolumeId);
    }

    let before = snapshot(source, start, len)?;
    if volume_id == before.volume_id {
        return Err(BuildError::VolumeId);
    }
    // The copied BCD still names the real ESP. Point it at the private ESP,
    // in this copy only; validate_esp below checks every reference.
    let mut copied = before.files.clone();
    for (path, bytes) in &mut copied {
        if key(path) == key(BCD) {
            repoint_partition(bytes, real.unique_guid, esp.guid)?;
        }
    }
    let files: Vec<(&str, &[u8])> = copied
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let volume = format(
        &FormatOptions {
            volume_bytes: len,
            sector_size: sector,
            volume_id,
            // Only BIOS boot code reads it; a disk this large has none.
            hidden_sectors: u32::try_from(real.first_lba).unwrap_or(0),
            min_free_bytes: MIN_FREE_BYTES,
        },
        &files,
    )?;

    let after = snapshot(source, start, len)?;
    if after.generation != before.generation {
        return Err(BuildError::SourceChanged);
    }

    let manifest = Manifest {
        length: len,
        sector_size: sector,
        partition_guid: esp.guid,
        volume_id,
        loader: WINDOWS_LOADER.to_owned(),
        files: files
            .iter()
            .map(|(path, bytes)| ManifestFile {
                path: (*path).to_owned(),
                sha256: Sha256::digest(bytes).into(),
            })
            .collect(),
        source_generation: hex(&before.generation),
    };
    validate_esp(&mut Cursor::new(&volume), &manifest, layout, esp, source)?;
    Ok((volume, manifest))
}

#[cfg(test)]
mod tests;
