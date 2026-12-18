#![cfg(unix)]

use std::fs::{self, File};
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use super::*;
use crate::testutil::fat_volume;

const LOADER: &str = "EFI/Microsoft/Boot/bootmgfw.efi";
const LONG: &str = "EFI/Microsoft/Boot/A Long Name With Spaces.txt";

fn loader_bytes() -> Vec<u8> {
    (0..3_000_000u32).map(|i| (i * 7 + i / 977) as u8).collect()
}

fn open(bytes: &[u8]) -> Result<Fat32<Cursor<&[u8]>>, FatError> {
    Fat32::open(Cursor::new(bytes), bytes.len() as u64)
}

/// Used and total clusters as fsck.fat reports them.
fn fsck_clusters(image: &Path) -> (u64, u64) {
    let out = Command::new("fsck.vfat")
        .arg("-n")
        .arg(image)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    // "<image>: 5 files, 5865/201616 clusters"
    let counts = text.split_whitespace().rev().nth(1).unwrap();
    let (used, total) = counts.split_once('/').unwrap();
    (used.parse().unwrap(), total.parse().unwrap())
}

#[test]
fn reads_volumes_made_by_mkfs_and_mtools_at_512_and_4096() {
    let dir = tempfile::tempdir().unwrap();
    let loader = loader_bytes();
    for (sector, mib) in [(512, 100), (4096, 300)] {
        let files: [(&str, &[u8]); 2] = [(LOADER, &loader), (LONG, b"hi\n")];
        let Some(image) = fat_volume(dir.path(), mib, sector, 0x1234_abcd, &files) else {
            return;
        };
        let bytes = fs::read(&image).unwrap();
        let mut fat = open(&bytes).unwrap();
        let g = *fat.geometry();
        assert_eq!((g.bytes_per_sector, g.volume_id), (sector, 0x1234_abcd));
        assert_eq!(volume_id(&bytes[..512]), Some(0x1234_abcd));

        let paths: Vec<String> = fat.files().unwrap().into_iter().map(|f| f.path).collect();
        assert_eq!(
            paths,
            [
                r"\EFI\Microsoft\Boot\A Long Name With Spaces.txt",
                r"\EFI\Microsoft\Boot\bootmgfw.efi"
            ]
        );
        let entry = fat.find(r"\efi\MICROSOFT\boot\BOOTMGFW.EFI").unwrap();
        assert_eq!(fat.read_file(&entry).unwrap(), loader);
        let entry = fat.find(LONG).unwrap();
        assert_eq!(fat.read_file(&entry).unwrap(), b"hi\n");
        assert!(matches!(
            fat.find("EFI/missing"),
            Err(FatError::NotFound(_))
        ));
        assert!(!fat.cross_linked().unwrap());

        let (used, total) = fsck_clusters(&image);
        assert_eq!(total, g.clusters);
        assert_eq!(fat.free_bytes(), (total - used) * g.cluster_bytes());
    }
}

#[test]
fn rejects_a_4k_volume_too_small_for_fat32() {
    let dir = tempfile::tempdir().unwrap();
    let Some(image) = fat_volume(dir.path(), 100, 4096, 1, &[]) else {
        return;
    };
    let bytes = fs::read(image).unwrap();
    assert!(matches!(
        open(&bytes),
        Err(FatError::Invalid("too few or too many clusters for FAT32"))
    ));
}

/// Writes a FAT entry into every FAT copy.
fn set_fat(bytes: &mut [u8], cluster: u32, value: u32) {
    let g = parse_boot_sector(bytes, bytes.len() as u64).unwrap();
    for copy in 0..g.fats {
        let at = ((g.reserved_sectors + copy * g.fat_sectors) * g.bytes_per_sector) as usize
            + cluster as usize * 4;
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
}

/// The byte offset of the short directory entry with this 11-byte name.
fn short_entry(bytes: &[u8], name: &[u8; 11]) -> usize {
    let at = bytes
        .as_chunks::<32>()
        .0
        .iter()
        .position(|e| &e[..11] == name)
        .unwrap();
    at * 32
}

#[test]
fn rejects_damaged_or_hostile_volumes() {
    let dir = tempfile::tempdir().unwrap();
    let loader = loader_bytes();
    let files: [(&str, &[u8]); 2] = [(LOADER, &loader), (LONG, b"hi\n")];
    let Some(image) = fat_volume(dir.path(), 100, 512, 7, &files) else {
        return;
    };
    let good = fs::read(image).unwrap();
    let first = {
        let mut fat = open(&good).unwrap();
        fat.find(LOADER).unwrap().first_cluster
    };
    let invalid = |bytes: &[u8]| -> FatError {
        let mut fat = match open(bytes) {
            Ok(fat) => fat,
            Err(e) => return e,
        };
        let entry = fat.find(LOADER).unwrap();
        fat.read_file(&entry).unwrap_err()
    };

    let mut bytes = good.clone();
    bytes[510] = 0;
    assert!(matches!(invalid(&bytes), FatError::Invalid(_)));
    assert!(Fat32::open(Cursor::new(&good), good.len() as u64 - 512).is_err());
    // A partition may end past its filesystem, but only a read may allow it.
    let mut longer = good.clone();
    longer.extend_from_slice(&[0; 4096]);
    let len = longer.len() as u64;
    assert!(matches!(
        Fat32::open(Cursor::new(&longer), len),
        Err(FatError::Size { .. })
    ));
    let mut fat = Fat32::open_fit(Cursor::new(&longer), len, Fit::Within).unwrap();
    assert!(fat.find(LOADER).is_ok());
    assert!(matches!(
        Fat32::open_fit(Cursor::new(&good), good.len() as u64 - 512, Fit::Within),
        Err(FatError::Size { .. })
    ));

    // An MBR or GPT disk image is not a raw volume.
    let mut bytes = good.clone();
    bytes[..3].fill(0);
    assert!(open(&bytes).is_err());

    let mut bytes = good.clone();
    let g = parse_boot_sector(&bytes, bytes.len() as u64).unwrap();
    let second = ((g.reserved_sectors + g.fat_sectors) * 512) as usize + 4 * first as usize;
    bytes[second] ^= 1;
    assert!(matches!(
        open(&bytes),
        Err(FatError::Invalid("FAT copies differ"))
    ));

    let mut bytes = good.clone();
    set_fat(&mut bytes, first + 3, first);
    assert!(matches!(
        invalid(&bytes),
        FatError::Invalid("cluster chain loops")
    ));

    let mut bytes = good.clone();
    set_fat(&mut bytes, first, 0x0FFF_FFFF);
    assert!(matches!(
        invalid(&bytes),
        FatError::Invalid("file size and cluster chain disagree")
    ));

    let mut bytes = good.clone();
    set_fat(&mut bytes, first, 0x0FFF_FFF0);
    assert!(matches!(
        invalid(&bytes),
        FatError::Invalid("cluster chain leaves the data area")
    ));

    // Point the small file at the loader's clusters.
    let mut bytes = good.clone();
    let at = short_entry(&bytes, b"ALONGN~1TXT");
    bytes[at + 20..at + 22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
    bytes[at + 26..at + 28].copy_from_slice(&(first as u16).to_le_bytes());
    assert!(open(&bytes).unwrap().cross_linked().unwrap());

    // A directory that contains itself.
    let mut bytes = good.clone();
    let boot_dir = open(&good).unwrap().find("EFI/Microsoft/Boot").unwrap();
    let at = short_entry(&bytes, b"ALONGN~1TXT");
    bytes[at + 11] = 0x10;
    bytes[at + 20..at + 22].copy_from_slice(&((boot_dir.first_cluster >> 16) as u16).to_le_bytes());
    bytes[at + 26..at + 28].copy_from_slice(&(boot_dir.first_cluster as u16).to_le_bytes());
    assert!(matches!(
        open(&bytes).unwrap().files(),
        Err(FatError::Invalid("directory loop or too deep"))
    ));
}

#[test]
fn a_broken_long_name_falls_back_to_the_short_name() {
    let dir = tempfile::tempdir().unwrap();
    let files: [(&str, &[u8]); 1] = [(LONG, b"hi\n")];
    let Some(image) = fat_volume(dir.path(), 100, 512, 9, &files) else {
        return;
    };
    let mut bytes = fs::read(image).unwrap();
    let at = short_entry(&bytes, b"ALONGN~1TXT");
    // The long-name piece just before the short entry: break its checksum.
    bytes[at - 32 + 13] ^= 0xff;
    let mut fat = open(&bytes).unwrap();
    let names: Vec<String> = fat.files().unwrap().into_iter().map(|f| f.path).collect();
    assert_eq!(names, [r"\EFI\Microsoft\Boot\ALONGN~1.TXT"]);
}

#[test]
fn reads_the_volume_id_of_fat16_too() {
    let dir = tempfile::tempdir().unwrap();
    if !crate::testutil::have_tools("FAT16 volume ID", &["mkfs.vfat"]) {
        return;
    }
    let image = dir.path().join("fat16.img");
    File::create_new(&image).unwrap().set_len(64 << 20).unwrap();
    let out = Command::new("mkfs.vfat")
        .args(["-F", "16", "-i", "0BADF00D"])
        .arg(&image)
        .output()
        .unwrap();
    assert!(out.status.success());
    let bytes = fs::read(image).unwrap();
    assert_eq!(volume_id(&bytes[..512]), Some(0x0bad_f00d));
    assert!(matches!(open(&bytes), Err(FatError::Invalid("not FAT32"))));
}
