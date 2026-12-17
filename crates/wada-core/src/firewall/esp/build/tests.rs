#![cfg(unix)]

use std::fs;
use std::io::Cursor;
use std::path::Path;

use super::*;
use crate::bcd::fixture::{store, windows};
use crate::fat::FatError;
use crate::fat::format::FormatError;
use crate::firewall::tests::admitted;
use crate::guid::Guid;
use crate::testutil::{fat_volume, fat_volume_with};

const MIB: u64 = 1 << 20;
const REAL_ID: u32 = 0xaaaa_0001;
const PRIVATE_ID: u32 = 0x5eed_0001;
const MUI: &str = r"\EFI\Microsoft\Boot\en-US\bootmgfw.efi.mui";
const HOST: [&str; 3] = [
    r"\EFI\BOOT\BOOTX64.EFI",
    r"\EFI\arch\grubx64.efi",
    r"\host.txt",
];

fn esp() -> PrivateEsp {
    PrivateEsp {
        slot: 1,
        guid: Guid::from_fields(0x7e57_0001, 0xabcd, 0xef01, [7; 8]),
    }
}

fn windows_files() -> Vec<(String, Vec<u8>)> {
    vec![
        (WINDOWS_LOADER.into(), b"MZ boot manager".repeat(20_000)),
        (BCD.into(), real_bcd()),
        (MUI.into(), b"MUI resources".to_vec()),
        // A stale transaction log of the real hive: never copied.
        (format!("{BCD}.LOG1"), b"stale log".repeat(100)),
    ]
}

/// The BCD that bcdboot would leave on the real ESP: its boot manager names
/// the real ESP, its loader the Windows partition.
fn real_bcd() -> Vec<u8> {
    let layout = admitted(512);
    let i = layout.installation();
    store(&windows(layout.table().disk_guid, i.esp, i.system))
}

/// The same BCD with its boot manager moved to the private ESP.
fn private_bcd() -> Vec<u8> {
    let layout = admitted(512);
    let i = layout.installation();
    store(&windows(layout.table().disk_guid, esp().guid, i.system))
}

fn host_files() -> Vec<(String, Vec<u8>)> {
    HOST.iter()
        .map(|p| ((*p).to_owned(), format!("host file {p}").into_bytes()))
        .collect()
}

/// A layout whose ESP is the FAT image `real`, and a disk that holds `real`
/// at the ESP's offset.
fn disk(real: &Path, sector: u64) -> (ValidatedLayout, Vec<u8>) {
    let bytes = fs::read(real).unwrap();
    let mut layout = admitted(sector);
    let esp = &mut layout.installation.source.partitions[0];
    esp.last_lba = esp.first_lba + bytes.len() as u64 / sector - 1;
    let mut source = vec![0; esp.offset(sector) as usize];
    source.extend(bytes);
    (layout, source)
}

/// A real ESP made by mkfs.vfat and mtools, on a disk. `None` without the tools.
fn real_esp(
    dir: &Path,
    sector: u64,
    mib: u64,
    files: &[(String, Vec<u8>)],
) -> Option<(ValidatedLayout, Vec<u8>)> {
    let files: Vec<(String, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.replace('\\', "/"), b.as_slice()))
        .collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (p.as_str(), *b)).collect();
    let real = fat_volume(dir, mib, sector, REAL_ID, &files)?;
    Some(disk(&real, sector))
}

fn build(layout: &ValidatedLayout, source: &[u8]) -> Result<(Vec<u8>, Manifest), BuildError> {
    build_esp(layout, &mut Cursor::new(source), esp(), PRIVATE_ID)
}

#[test]
fn copies_only_the_windows_boot_tree_at_512_and_4096() {
    for (sector, mib) in [(512, 100), (4096, 300)] {
        let dir = tempfile::tempdir().unwrap();
        let mut all = windows_files();
        all.extend(host_files());
        let Some((layout, source)) = real_esp(dir.path(), sector, mib, &all) else {
            return;
        };
        let original = source.clone();
        let (volume, manifest) = build(&layout, &source).unwrap();
        assert_eq!(source, original, "the source must only be read");

        assert_eq!(volume.len() as u64, mib * MIB);
        assert_eq!(manifest.length, mib * MIB);
        assert_eq!(manifest.sector_size, sector);
        assert_eq!(manifest.volume_id, PRIVATE_ID);
        assert_eq!(manifest.partition_guid, esp().guid);
        assert_eq!(manifest.loader, WINDOWS_LOADER);
        assert_eq!(manifest.source_generation.len(), 64);
        assert!(
            manifest
                .source_generation
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        );
        let mut want: Vec<(String, [u8; 32])> = windows_files()
            .into_iter()
            .filter(|(p, _)| !p.contains(".LOG"))
            .map(|(p, b)| {
                let b = if p == BCD { private_bcd() } else { b };
                (p, Sha256::digest(b).into())
            })
            .collect();
        want.sort();
        let listed: Vec<(String, [u8; 32])> = manifest
            .files
            .iter()
            .map(|f| (f.path.clone(), f.sha256))
            .collect();
        assert_eq!(listed, want);

        validate_esp(
            &mut Cursor::new(&volume),
            &manifest,
            &layout,
            esp(),
            &mut Cursor::new(&source),
        )
        .unwrap();
        let mut fat = Fat32::open(Cursor::new(&volume), volume.len() as u64).unwrap();
        assert_eq!(fat.geometry().bytes_per_sector, sector);
        let bcd = fat.find(BCD).unwrap();
        assert_eq!(fat.read_file(&bcd).unwrap(), private_bcd());
        assert!(fat.find(&format!("{BCD}.LOG1")).is_err());
        for host in HOST.iter().chain([&r"\EFI\BOOT", &r"\EFI\arch"]) {
            assert!(
                matches!(fat.find(host), Err(FatError::NotFound(_))),
                "{host} was copied"
            );
        }
        for (path, bytes) in windows_files() {
            if path == BCD || path.contains(".LOG") {
                continue;
            }
            let entry = fat.find(&path).unwrap();
            assert_eq!(fat.read_file(&entry).unwrap(), bytes);
        }
        // Names keep their spelling, long names included.
        let paths: Vec<String> = fat.files().unwrap().into_iter().map(|f| f.path).collect();
        assert!(paths.contains(&MUI.to_owned()), "{paths:?}");
    }
}

#[test]
fn source_generation_follows_the_boot_files_and_volume_id_only() {
    let dir = tempfile::tempdir().unwrap();
    let Some((layout, source)) = real_esp(dir.path(), 512, 100, &windows_files()) else {
        return;
    };
    let (_, first) = build(&layout, &source).unwrap();
    let (_, again) = build(&layout, &source).unwrap();
    assert_eq!(first.source_generation, again.source_generation);

    // A host file outside the Windows tree does not change it.
    let mut with_host = windows_files();
    with_host.extend(host_files());
    let dir = tempfile::tempdir().unwrap();
    let (layout, source) = real_esp(dir.path(), 512, 100, &with_host).unwrap();
    let (_, host) = build(&layout, &source).unwrap();
    assert_eq!(first.source_generation, host.source_generation);

    // A changed BCD does.
    let mut changed = windows_files();
    changed[1].1.push(0);
    let dir = tempfile::tempdir().unwrap();
    let (layout, source) = real_esp(dir.path(), 512, 100, &changed).unwrap();
    let (_, other) = build(&layout, &source).unwrap();
    assert_ne!(first.source_generation, other.source_generation);
}

#[test]
fn refuses_a_real_esp_without_the_loader_or_bcd() {
    for missing in [WINDOWS_LOADER, BCD] {
        let dir = tempfile::tempdir().unwrap();
        let files: Vec<(String, Vec<u8>)> = windows_files()
            .into_iter()
            .filter(|(p, _)| p != missing)
            .collect();
        let Some((layout, source)) = real_esp(dir.path(), 512, 100, &files) else {
            return;
        };
        let e = build(&layout, &source).unwrap_err();
        assert!(matches!(&e, BuildError::Missing(p) if p == missing), "{e}");
    }
    // No Windows tree at all.
    let dir = tempfile::tempdir().unwrap();
    let (layout, source) = real_esp(dir.path(), 512, 100, &host_files()).unwrap();
    let e = build(&layout, &source).unwrap_err();
    assert!(
        matches!(&e, BuildError::Missing(p) if p == r"\EFI\Microsoft"),
        "{e}"
    );
}

#[test]
fn refuses_a_real_esp_that_is_not_fat32() {
    let dir = tempfile::tempdir().unwrap();
    let Some((layout, mut source)) = real_esp(dir.path(), 512, 100, &windows_files()) else {
        return;
    };
    // Wipe the boot sector: the partition no longer holds a FAT volume.
    let at = source.len() - (100 * MIB) as usize;
    source[at..at + 512].fill(0);
    let e = build(&layout, &source).unwrap_err();
    assert!(matches!(e, BuildError::RealEsp(_)), "{e}");

    let files = [(WINDOWS_LOADER.replace('\\', "/"), b"MZ".as_slice())];
    let files: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (p.as_str(), *b)).collect();
    let fat16 = fat_volume_with(dir.path(), 64 * MIB, 512, 0x16, &["-F", "16"], &files).unwrap();
    let (layout, source) = disk(&fat16, 512);
    let e = build(&layout, &source).unwrap_err();
    assert!(
        matches!(e, BuildError::RealEsp(FatError::Invalid("not FAT32"))),
        "{e}"
    );
}

/// The real disk, changing one byte of the BCD once the first copy is done:
/// as if Windows servicing wrote the ESP while the host built its copy.
struct Changing {
    disk: Cursor<Vec<u8>>,
    boot_sector: u64,
    change_at: u64,
    boot_reads: usize,
}

impl Read for Changing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.disk.position() == self.boot_sector {
            self.boot_reads += 1;
            // The second pass starts by reading the boot sector again.
            if self.boot_reads == 2 {
                let at = self.change_at as usize;
                self.disk.get_mut()[at] ^= 0xff;
            }
        }
        self.disk.read(buf)
    }
}

impl Seek for Changing {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.disk.seek(to)
    }
}

#[test]
fn refuses_a_source_that_changes_while_it_is_copied() {
    let dir = tempfile::tempdir().unwrap();
    let Some((layout, source)) = real_esp(dir.path(), 512, 100, &windows_files()) else {
        return;
    };
    let start = (source.len() as u64) - 100 * MIB;
    let mut fat = Fat32::open(Cursor::new(&source[start as usize..]), 100 * MIB).unwrap();
    let bcd = fat.find(BCD).unwrap();
    let g = *fat.geometry();
    let data = (g.reserved_sectors + g.fats * g.fat_sectors) * g.bytes_per_sector;
    let change_at = start + data + u64::from(bcd.first_cluster - 2) * g.cluster_bytes();

    let mut changing = Changing {
        disk: Cursor::new(source),
        boot_sector: start,
        change_at,
        boot_reads: 0,
    };
    let e = build_esp(&layout, &mut changing, esp(), PRIVATE_ID).unwrap_err();
    assert!(matches!(e, BuildError::SourceChanged), "{e}");
    assert_eq!(changing.boot_reads, 2);
}

#[test]
fn refuses_a_zero_or_reused_volume_id() {
    let dir = tempfile::tempdir().unwrap();
    let Some((layout, source)) = real_esp(dir.path(), 512, 100, &windows_files()) else {
        return;
    };
    for id in [0, REAL_ID] {
        let e = build_esp(&layout, &mut Cursor::new(&source), esp(), id).unwrap_err();
        assert!(matches!(e, BuildError::VolumeId), "{id:x}: {e}");
    }
    // The planned partition GUID must be new too; validate_esp checks it.
    let reused = PrivateEsp {
        guid: layout.installation().system,
        ..esp()
    };
    let e = build_esp(&layout, &mut Cursor::new(&source), reused, PRIVATE_ID).unwrap_err();
    assert!(
        matches!(e, BuildError::Rejected(EspRejection::Identity(_))),
        "{e}"
    );
}

#[test]
fn refuses_an_esp_too_small_for_fat32_on_4kn() {
    let dir = tempfile::tempdir().unwrap();
    // mkfs.fat makes a 100 MiB FAT32 volume with 4 KiB sectors, but it has
    // too few clusters for FAT32 and Wada reads it as no FAT32 at all.
    let Some((layout, source)) = real_esp(dir.path(), 4096, 100, &windows_files()) else {
        return;
    };
    let e = build(&layout, &source).unwrap_err();
    assert!(matches!(e, BuildError::RealEsp(_)), "{e}");

    // With 2 reserved sectors instead of 32 a real ESP just reaches 65525
    // clusters; the private one, laid out as the specification asks, would not.
    let files: Vec<(String, Vec<u8>)> = windows_files()
        .into_iter()
        .map(|(p, b)| (p.replace('\\', "/"), b))
        .collect();
    let files: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let real = fat_volume_with(
        dir.path(),
        65_680 * 4096,
        4096,
        0x4096,
        &["-R", "2", "-a"],
        &files,
    )
    .unwrap();
    let (layout, source) = disk(&real, 4096);
    let mut fat = Fat32::open(
        Cursor::new(&source[source.len() - 65_680 * 4096..]),
        65_680 * 4096,
    )
    .unwrap();
    assert!(fat.geometry().clusters >= 65_525);
    fat.find(BCD).unwrap();
    let e = build(&layout, &source).unwrap_err();
    assert!(
        matches!(
            e,
            BuildError::Format(FormatError::TooSmall {
                sector_size: 4096,
                ..
            })
        ),
        "{e}"
    );
}

#[test]
fn refuses_when_too_little_space_would_stay_free() {
    let dir = tempfile::tempdir().unwrap();
    let mut files = windows_files();
    files[0].1 = vec![0x4d; 90 * MIB as usize];
    let Some((layout, source)) = real_esp(dir.path(), 512, 100, &files) else {
        return;
    };
    let e = build(&layout, &source).unwrap_err();
    assert!(
        matches!(
            e,
            BuildError::Format(FormatError::NotEnoughFree {
                needed: MIN_FREE_BYTES,
                ..
            })
        ),
        "{e}"
    );
}

#[test]
fn the_window_never_reads_outside_its_partition() {
    let mut disk = Cursor::new((0..=255u8).cycle().take(4096).collect::<Vec<u8>>());
    let mut window = Window::new(&mut disk, 1024, 512).unwrap();
    let mut all = Vec::new();
    window.read_to_end(&mut all).unwrap();
    assert_eq!(all.len(), 512);
    assert_eq!(all[0], 0);
    window.seek(SeekFrom::End(-1)).unwrap();
    let mut one = [0; 4];
    assert_eq!(window.read(&mut one).unwrap(), 1);
    assert_eq!(one[0], 255);
    window.seek(SeekFrom::Start(10_000)).unwrap();
    assert_eq!(window.read(&mut one).unwrap(), 0);
    assert!(window.seek(SeekFrom::Current(-20_000)).is_err());
    assert!(Window::new(&mut disk, u64::MAX, 2).is_err());
}

#[test]
fn refuses_a_bcd_that_does_not_name_the_real_esp() {
    // A BCD whose boot manager names some other partition: nothing to
    // repoint, so the private copy would still point away from its ESP.
    let layout = admitted(512);
    let i = layout.installation();
    let elsewhere = Guid::from_fields(0x0e15_e000, 1, 2, [3; 8]);
    let mut files = windows_files();
    files[1].1 = store(&windows(layout.table().disk_guid, elsewhere, i.system));
    let dir = tempfile::tempdir().unwrap();
    let Some((layout, source)) = real_esp(dir.path(), 512, 100, &files) else {
        return;
    };
    let e = build(&layout, &source).unwrap_err();
    assert!(
        matches!(e, BuildError::Rejected(EspRejection::Bcd(_))),
        "{e}"
    );
}

#[test]
fn refuses_a_bcd_that_is_not_a_hive() {
    let mut files = windows_files();
    files[1].1 = b"regf hive".repeat(3000);
    let dir = tempfile::tempdir().unwrap();
    let Some((layout, source)) = real_esp(dir.path(), 512, 100, &files) else {
        return;
    };
    let e = build(&layout, &source).unwrap_err();
    assert!(matches!(e, BuildError::Bcd(_)), "{e}");
}
