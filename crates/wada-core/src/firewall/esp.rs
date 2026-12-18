//! Checks the private ESP Wada built against its manifest before a VM may
//! boot from it. The volume replaces the real ESP at exactly the same offset and
//! length, so the check is about size, geometry, identity and contents.
//! For Windows, the BCD's device references must also resolve inside the
//! projected disk (see [`crate::bcd`]).

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

use sha2::{Digest, Sha256};
use thiserror::Error;

use super::ValidatedLayout;
use super::planner::PrivateEsp;
use crate::bcd::{self, BcdRejection, Expected};
use crate::fat::{Fat32, FatError, volume_id};
use crate::gpt::read_at;

mod build;
pub use build::{BuildError, build_esp};

/// Where the Windows boot manager lives on an ESP. The VM's boot entry names it.
pub const WINDOWS_LOADER: &str = r"\EFI\Microsoft\Boot\bootmgfw.efi";

/// The BCD store the Windows boot manager reads from its own ESP.
pub const WINDOWS_BCD: &str = r"\EFI\Microsoft\Boot\BCD";

/// Free space the guest keeps for boot file updates. Windows servicing
/// replaces boot files of a few MiB each; this leaves room for several.
pub const MIN_FREE_BYTES: u64 = 16 << 20;

/// What the ESP builder says it built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Bytes in the volume: exactly the real ESP's length.
    pub length: u64,
    /// Logical sector size of the disk the volume sits in.
    pub sector_size: u64,
    /// The private ESP's new unique partition GUID.
    pub partition_guid: crate::guid::Guid,
    /// The new FAT volume ID.
    pub volume_id: u32,
    /// The loader the VM's firmware starts, such as [`WINDOWS_LOADER`].
    pub loader: String,
    /// Every regular file in the volume, with its SHA-256.
    pub files: Vec<ManifestFile>,
    /// Which state of the source the files were copied from, as the builder recorded it.
    pub source_generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFile {
    /// Backslash-separated from the volume's root, such as [`WINDOWS_LOADER`].
    pub path: String,
    pub sha256: [u8; 32],
}

#[derive(Debug, Error)]
pub enum EspRejection {
    #[error("the private ESP must be exactly the real ESP's length ({expected} bytes)")]
    Length { expected: u64 },
    #[error("the private ESP's sector size differs from the disk's")]
    SectorSize,
    #[error("the private ESP's identity is wrong or not new: {0}")]
    Identity(&'static str),
    #[error(transparent)]
    Fat(#[from] FatError),
    #[error("the private ESP has {free} bytes free; it needs {needed}")]
    Space { free: u64, needed: u64 },
    #[error("the manifest is incomplete: {0}")]
    Manifest(&'static str),
    #[error("the volume's files differ from the manifest: {0}")]
    Files(String),
    #[error("{0} differs from its manifest hash")]
    Hash(String),
    #[error("the private ESP has no BCD store at {WINDOWS_BCD}")]
    NoBcd,
    #[error(transparent)]
    Bcd(#[from] BcdRejection),
}

fn key(path: &str) -> String {
    let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
    format!("\\{}", parts.join("\\")).to_uppercase()
}

/// Checks the private ESP `volume` against `manifest`, the validated source
/// layout and the identity the planner will give the ESP. `source` reads the
/// real disk, to compare the real ESP's volume ID.
pub fn validate_esp<V: Read + Seek, S: Read + Seek>(
    volume: &mut V,
    manifest: &Manifest,
    layout: &ValidatedLayout,
    esp: PrivateEsp,
    source: &mut S,
) -> Result<(), EspRejection> {
    let table = layout.table();
    let sector = table.sector_size;
    let real = table
        .partitions
        .iter()
        .find(|p| p.unique_guid == layout.installation().esp)
        .ok_or(EspRejection::Identity("the layout has no ESP"))?;
    if esp.slot != real.number {
        return Err(EspRejection::Identity("the private ESP is in another slot"));
    }
    let expected = real.size(sector);
    if manifest.length != expected
        || volume.seek(SeekFrom::End(0)).map_err(FatError::from)? != expected
    {
        return Err(EspRejection::Length { expected });
    }
    if manifest.sector_size != sector {
        return Err(EspRejection::SectorSize);
    }

    let guid = manifest.partition_guid;
    if guid != esp.guid
        || guid.is_zero()
        || guid == table.disk_guid
        || table.partitions.iter().any(|p| p.unique_guid == guid)
    {
        return Err(EspRejection::Identity(
            "partition GUID is zero, reused or not the planned one",
        ));
    }

    let mut fat = Fat32::open(&mut *volume, expected)?;
    let g = *fat.geometry();
    if g.bytes_per_sector != sector {
        return Err(EspRejection::SectorSize);
    }
    let boot = read_at(source, real.offset(sector), 512).map_err(FatError::from)?;
    let real_id = volume_id(&boot);
    if g.volume_id != manifest.volume_id || g.volume_id == 0 || Some(g.volume_id) == real_id {
        return Err(EspRejection::Identity(
            "FAT volume ID is zero, the real ESP's or not the manifest's",
        ));
    }

    if manifest.source_generation.trim().is_empty() {
        return Err(EspRejection::Manifest("no source generation"));
    }
    let mut listed = HashMap::new();
    for file in &manifest.files {
        if listed.insert(key(&file.path), file).is_some() {
            return Err(EspRejection::Manifest("a file is listed twice"));
        }
    }
    if !listed.contains_key(&key(&manifest.loader)) {
        return Err(EspRejection::Manifest("the loader is not among the files"));
    }

    // Exactly the listed files: no host loaders or leftovers.
    let found = fat.files()?;
    let present: HashSet<String> = found.iter().map(|f| key(&f.path)).collect();
    if let Some(extra) = found.iter().find(|f| !listed.contains_key(&key(&f.path))) {
        return Err(EspRejection::Files(format!("{} is not listed", extra.path)));
    }
    if let Some(missing) = manifest
        .files
        .iter()
        .find(|f| !present.contains(&key(&f.path)))
    {
        return Err(EspRejection::Files(format!("{} is missing", missing.path)));
    }
    if fat.cross_linked()? {
        return Err(EspRejection::Files("files share clusters".into()));
    }
    for file in &found {
        let data = fat.read_file(&file.entry)?;
        let digest: [u8; 32] = Sha256::digest(&data).into();
        if digest != listed[&key(&file.path)].sha256 {
            return Err(EspRejection::Hash(file.path.clone()));
        }
    }

    if key(&manifest.loader) == key(WINDOWS_LOADER) {
        let store = match fat.find(WINDOWS_BCD) {
            Ok(entry) if !entry.is_dir => fat.read_file(&entry)?,
            Ok(_) | Err(FatError::NotFound(_)) => return Err(EspRejection::NoBcd),
            Err(e) => return Err(e.into()),
        };
        let installation = layout.installation();
        bcd::check(
            &store,
            &Expected {
                disk: table.disk_guid,
                esp: guid,
                system: installation.system,
                // MSR and recovery partitions the VM also sees.
                visible: installation.dedicated.clone(),
            },
        )?;
    }

    let free = fat.free_bytes();
    if free < MIN_FREE_BYTES {
        return Err(EspRejection::Space {
            free,
            needed: MIN_FREE_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
