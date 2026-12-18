#![cfg(unix)]

use std::fs::{self, File};
use std::io::Cursor;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::*;
use crate::bcd::fixture::{store, windows};
use crate::firewall::tests::admitted;
use crate::guid::Guid;
use crate::testutil::fat_volume;

const MIB: u64 = 1 << 20;
const PRIVATE_ID: u32 = 0x5eed_0001;
const REAL_ID: u32 = 0xaaaa_0001;

fn private_guid() -> Guid {
    Guid::from_fields(0x12345678, 0x9abc, 0xdef0, [1; 8])
}

/// A BCD that names this disk, the private ESP and the Windows partition.
fn good_bcd() -> Vec<u8> {
    let layout = admitted(512);
    let installation = layout.installation();
    store(&windows(
        layout.table().disk_guid,
        private_guid(),
        installation.system,
    ))
}

fn files(loader: &[u8]) -> Vec<(String, Vec<u8>)> {
    files_with_bcd(loader, good_bcd())
}

fn files_with_bcd(loader: &[u8], bcd: Vec<u8>) -> Vec<(String, Vec<u8>)> {
    vec![
        (WINDOWS_LOADER.into(), loader.to_vec()),
        (WINDOWS_BCD.into(), bcd),
    ]
}

struct Case {
    layout: ValidatedLayout,
    volume: PathBuf,
    manifest: Manifest,
    /// The real disk as far as the check reads it: the real ESP's boot sector.
    source: Vec<u8>,
    esp: PrivateEsp,
}

impl Case {
    fn check(&self) -> Result<(), EspRejection> {
        let mut volume = File::open(&self.volume).unwrap();
        validate_esp(
            &mut volume,
            &self.manifest,
            &self.layout,
            self.esp,
            &mut Cursor::new(&self.source),
        )
    }
}

/// A volume made by mkfs and mtools, a layout whose ESP has its length, and
/// the manifest the builder would write for it.
fn case(dir: &Path, sector: u64, mib: u64, content: &[(String, Vec<u8>)]) -> Option<Case> {
    let tool_files: Vec<(String, &[u8])> = content
        .iter()
        .map(|(p, b)| (p.replace('\\', "/"), b.as_slice()))
        .collect();
    let tool_files: Vec<(&str, &[u8])> = tool_files.iter().map(|(p, b)| (p.as_str(), *b)).collect();
    let volume = fat_volume(dir, mib, sector, PRIVATE_ID, &tool_files)?;

    let mut layout = admitted(sector);
    let esp = &mut layout.installation.source.partitions[0];
    esp.last_lba = esp.first_lba + mib * MIB / sector - 1;
    let offset = esp.offset(sector) as usize;

    let real = fat_volume(dir, mib, sector, REAL_ID, &[])?;
    let mut source = vec![0; offset];
    source.extend(&fs::read(real).unwrap()[..512]);

    let manifest = Manifest {
        length: mib * MIB,
        sector_size: sector,
        partition_guid: private_guid(),
        volume_id: PRIVATE_ID,
        loader: WINDOWS_LOADER.into(),
        files: content
            .iter()
            .map(|(path, bytes)| ManifestFile {
                path: path.clone(),
                sha256: Sha256::digest(bytes).into(),
            })
            .collect(),
        source_generation: "fixture 1".into(),
    };
    Some(Case {
        layout,
        volume,
        manifest,
        source,
        esp: PrivateEsp {
            slot: 1,
            guid: private_guid(),
        },
    })
}

#[test]
fn accepts_a_volume_that_matches_its_manifest_at_512_and_4096() {
    let dir = tempfile::tempdir().unwrap();
    for (sector, mib) in [(512, 100), (4096, 300)] {
        let Some(case) = case(dir.path(), sector, mib, &files(b"MZ loader")) else {
            return;
        };
        case.check().unwrap();
    }
}

#[test]
fn rejects_wrong_size_geometry_or_identity() {
    let dir = tempfile::tempdir().unwrap();
    let Some(good) = case(dir.path(), 512, 100, &files(b"MZ loader")) else {
        return;
    };
    let with = |change: &dyn Fn(&mut Case)| -> EspRejection {
        let dir = tempfile::tempdir().unwrap();
        let mut c = case(dir.path(), 512, 100, &files(b"MZ loader")).unwrap();
        change(&mut c);
        c.check().unwrap_err()
    };
    good.check().unwrap();

    assert!(matches!(
        with(&|c| c.manifest.length -= 512),
        EspRejection::Length { .. }
    ));
    assert!(matches!(
        with(&|c| c.layout.installation.source.partitions[0].last_lba += 1),
        EspRejection::Length { .. }
    ));
    assert!(matches!(
        with(&|c| c.manifest.sector_size = 4096),
        EspRejection::SectorSize
    ));
    assert!(matches!(
        with(&|c| c.esp.slot = 2),
        EspRejection::Identity(_)
    ));

    let disk = good.layout.table().disk_guid;
    let windows = good.layout.installation().system;
    for guid in [Guid::ZERO, disk, windows] {
        let e = with(&|c| {
            c.manifest.partition_guid = guid;
            c.esp.guid = guid;
        });
        assert!(matches!(e, EspRejection::Identity(_)), "{guid}");
    }
    let e = with(&|c| c.esp.guid = Guid::from_fields(9, 9, 9, [9; 8]));
    assert!(matches!(e, EspRejection::Identity(_)));

    assert!(matches!(
        with(&|c| c.manifest.volume_id ^= 1),
        EspRejection::Identity(_)
    ));
    // The real ESP already uses this volume ID.
    let e = with(&|c| {
        let at = c.source.len() - 512 + 67;
        c.source[at..at + 4].copy_from_slice(&PRIVATE_ID.to_le_bytes());
    });
    assert!(matches!(e, EspRejection::Identity(_)));
}

#[test]
fn rejects_files_that_differ_from_the_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let Some(_) = case(dir.path(), 512, 100, &files(b"MZ loader")) else {
        return;
    };
    let with = |content: Vec<(String, Vec<u8>)>, change: &dyn Fn(&mut Manifest)| {
        let dir = tempfile::tempdir().unwrap();
        let mut c = case(dir.path(), 512, 100, &content).unwrap();
        change(&mut c.manifest);
        c.check()
    };

    // An extra file the manifest does not list, such as a host loader.
    let mut extra = files(b"MZ loader");
    extra.push((r"\EFI\BOOT\BOOTX64.EFI".into(), b"host shim".to_vec()));
    let e = with(extra, &|m| {
        m.files.pop();
    })
    .unwrap_err();
    assert!(
        matches!(e, EspRejection::Files(ref s) if s.contains("BOOTX64")),
        "{e}"
    );

    let e = with(files(b"MZ loader"), &|m| {
        m.files.push(ManifestFile {
            path: r"\EFI\Microsoft\Boot\missing.efi".into(),
            sha256: [0; 32],
        })
    })
    .unwrap_err();
    assert!(
        matches!(e, EspRejection::Files(ref s) if s.contains("missing")),
        "{e}"
    );

    let e = with(files(b"MZ loader"), &|m| m.files[0].sha256[0] ^= 1).unwrap_err();
    assert!(
        matches!(e, EspRejection::Hash(ref s) if s.contains("bootmgfw")),
        "{e}"
    );

    let e = with(files(b"MZ loader"), &|m| {
        m.loader = r"\EFI\other.efi".into()
    })
    .unwrap_err();
    assert!(matches!(e, EspRejection::Manifest(_)));

    let e = with(files(b"MZ loader"), &|m| {
        let mut again = m.files[0].clone();
        again.path = again.path.to_lowercase();
        m.files.push(again);
    })
    .unwrap_err();
    assert!(matches!(e, EspRejection::Manifest(_)));

    let e = with(files(b"MZ loader"), &|m| m.source_generation = " ".into()).unwrap_err();
    assert!(matches!(e, EspRejection::Manifest(_)));

    // Paths compare as FAT does: any case, either slash.
    with(files(b"MZ loader"), &|m| {
        m.loader = "efi/microsoft/boot/BOOTMGFW.EFI".into();
        m.files[1].path = "/efi/MICROSOFT/boot/bcd".into();
    })
    .unwrap();
}

#[test]
fn rejects_a_volume_without_room_for_updates() {
    let dir = tempfile::tempdir().unwrap();
    let big = vec![0x5a; 90 * MIB as usize];
    let Some(case) = case(dir.path(), 512, 100, &files(&big)) else {
        return;
    };
    let e = case.check().unwrap_err();
    assert!(
        matches!(
            e,
            EspRejection::Space {
                needed: MIN_FREE_BYTES,
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn checks_the_bcd_of_a_windows_esp() {
    let dir = tempfile::tempdir().unwrap();
    let Some(_) = case(dir.path(), 512, 100, &files(b"MZ loader")) else {
        return;
    };
    let check = |content: Vec<(String, Vec<u8>)>| {
        let dir = tempfile::tempdir().unwrap();
        case(dir.path(), 512, 100, &content).unwrap().check()
    };

    // A BCD still naming the real ESP, as copied from it.
    let layout = admitted(512);
    let real_esp = layout.installation().esp;
    let copied = store(&windows(
        layout.table().disk_guid,
        real_esp,
        layout.installation().system,
    ));
    let e = check(files_with_bcd(b"MZ loader", copied.clone())).unwrap_err();
    assert!(
        matches!(
            e,
            EspRejection::Bcd(crate::bcd::BcdRejection::Wrong {
                expected: crate::bcd::Role::PrivateEsp,
                ..
            })
        ),
        "{e}"
    );
    // Repointed the way the builder does, it passes.
    let mut repointed = copied;
    assert_eq!(
        crate::bcd::repoint_partition(&mut repointed, real_esp, private_guid()).unwrap(),
        1
    );
    check(files_with_bcd(b"MZ loader", repointed)).unwrap();

    let e = check(files_with_bcd(
        b"MZ loader",
        b"regf, but not a hive".to_vec(),
    ))
    .unwrap_err();
    assert!(matches!(e, EspRejection::Bcd(_)), "{e}");

    let e = check(vec![(WINDOWS_LOADER.into(), b"MZ loader".to_vec())]).unwrap_err();
    assert!(matches!(e, EspRejection::NoBcd), "{e}");
}
