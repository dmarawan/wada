use std::io::Cursor;

use sha2::{Digest, Sha256};

use super::*;
use crate::fat::Fat32;
use crate::gpt::strict;

const ESP: Guid = Guid::from_fields(
    0x3b34_d9ce,
    0x6dbf,
    0x446a,
    [0xa6, 0x9f, 0x90, 0xa9, 0x79, 0x5e, 0xfc, 0xa1],
);

fn target(path: &str) -> BootTarget {
    BootTarget {
        esp: ESP,
        path: path.into(),
    }
}

#[test]
fn the_vendored_limine_is_the_recorded_one() {
    let hash: String = Sha256::digest(LIMINE)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hash, LIMINE_SHA256);
    let readme = include_str!("../../../../assets/limine/README.md");
    assert!(readme.contains(LIMINE_SHA256) && readme.contains(LIMINE_VERSION));
}

#[test]
fn the_config_chainloads_the_native_loader_at_once() {
    let conf = limine_conf(&target("/EFI/limine/BOOTX64.EFI")).unwrap();
    let lines: Vec<&str> = conf
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        lines,
        [
            "timeout: 0",
            "quiet: yes",
            "/Boot the shared disk",
            "protocol: efi",
            "path: guid(3b34d9ce-6dbf-446a-a69f-90a9795efca1):/EFI/limine/BOOTX64.EFI",
        ]
    );
}

#[test]
fn refuses_paths_limine_would_read_differently() {
    for bad in [
        "EFI/limine/BOOTX64.EFI",
        "/EFI/limine/BOOTX64.EF",
        "/EFI//BOOTX64.EFI",
        "/EFI/../BOOTX64.EFI",
        "/EFI/limine/BOOTX64.EFI$",
        "/EFI/${X}/a.efi",
        "/EFI/a#b.efi",
        "/EFI/l\u{e9}/a.efi",
        "/EFI/a\nb.efi",
        "/.efi",
    ] {
        assert!(limine_conf(&target(bad)).is_err(), "{bad:?}");
    }
    for good in [
        "/EFI/limine/BOOTX64.EFI",
        "/EFI/Linux/omarchy linux.efi",
        "/a.EFI",
    ] {
        assert!(limine_conf(&target(good)).is_ok(), "{good:?}");
    }
}

#[test]
fn the_disk_is_a_gpt_with_one_esp_holding_limine_and_its_config() {
    let t = target("/EFI/limine/BOOTX64.EFI");
    let disk = image(&t).unwrap();
    assert_eq!(disk.len() as u64, DISK_BYTES);
    assert_eq!(disk, image(&t).unwrap(), "same target, same bytes");

    let geometry = Geometry {
        bytes: DISK_BYTES,
        logical: SECTOR,
        physical: SECTOR,
        alignment_offset: 0,
    };
    let table = strict::read(&mut Cursor::new(&disk), geometry).unwrap();
    assert_eq!(table.partitions.len(), 1);
    let p = &table.partitions[0];
    assert_eq!(p.type_guid, types::EFI_SYSTEM);
    assert_ne!(p.unique_guid, ESP);

    let start = (p.first_lba * SECTOR) as usize;
    let end = ((p.last_lba + 1) * SECTOR) as usize;
    let mut fat = Fat32::open(Cursor::new(&disk[start..end]), (end - start) as u64).unwrap();
    let files: Vec<String> = fat.files().unwrap().into_iter().map(|f| f.path).collect();
    assert_eq!(files.len(), 2, "{files:?}");
    let loader = fat.find("EFI/BOOT/BOOTX64.EFI").unwrap();
    assert_eq!(fat.read_file(&loader).unwrap(), LIMINE);
    let conf = fat.find("EFI/BOOT/limine.conf").unwrap();
    assert_eq!(
        fat.read_file(&conf).unwrap(),
        limine_conf(&t).unwrap().into_bytes()
    );
}

#[test]
fn the_descriptor_serves_the_image_read_only() {
    let text = descriptor();
    let extents: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("RW") || l.starts_with("RDONLY") || l.starts_with("NOACCESS"))
        .collect();
    assert_eq!(
        extents,
        [format!(
            "RDONLY {} FLAT \"boot.img\" 0",
            DISK_BYTES / SECTOR
        )]
    );
    assert!(text.contains("createType=\"monolithicFlat\""));
}

/// The person's shared disk, as far as booting goes: a GPT whose ESP has
/// the partition GUID the firmware entry names, a Limine at the entry's
/// path and no fallback loader. Its config shows a menu on the serial port
/// with an entry the boot disk's own config does not have.
#[cfg(target_os = "linux")]
fn shared_disk() -> Vec<u8> {
    let bytes = 64 * MIB;
    let first = MIB / SECTOR;
    let last = bytes / SECTOR - 1 - first;
    let table = GptTable {
        sector_size: SECTOR,
        disk_guid: Guid::from_fields(9, 9, 9, [9; 8]),
        partitions: vec![GptPartition {
            number: 1,
            type_guid: types::EFI_SYSTEM,
            unique_guid: ESP,
            first_lba: first,
            last_lba: last,
            attributes: 0,
            name: "OMARCHY_EFI".into(),
        }],
    };
    let geometry = Geometry {
        bytes,
        logical: SECTOR,
        physical: SECTOR,
        alignment_offset: 0,
    };
    let (primary, backup) = encode::metadata(&table, geometry).unwrap();
    let conf = "serial: yes\ntimeout: no\n\n/WADA-CHAINLOAD-OK\n    protocol: efi\n    path: boot():/none.efi\n";
    let volume = format(
        &FormatOptions {
            volume_bytes: (last - first + 1) * SECTOR,
            sector_size: SECTOR,
            volume_id: 1,
            hidden_sectors: first as u32,
            min_free_bytes: 0,
        },
        &[
            ("EFI/limine/BOOTX64.EFI", LIMINE),
            ("EFI/limine/limine.conf", conf.as_bytes()),
        ],
    )
    .unwrap();
    [primary, volume, backup].concat()
}

/// Boots OVMF with the shared disk on SATA port 0 and the boot disk on port
/// 1, as the VMware VM has them, and no boot entries: the firmware must
/// find nothing on the shared disk, start the boot disk, and its Limine must
/// start the shared disk's loader by partition GUID.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires QEMU and OVMF"]
fn ovmf_boots_the_shared_disks_loader_through_the_boot_disk() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let tmp = tempfile::tempdir().unwrap();
    let firmware = crate::host::qemu::firmware::discover().unwrap();
    let vars = tmp.path().join("vars.fd");
    std::fs::copy(&firmware.template, &vars).unwrap();
    let shared = tmp.path().join("shared.img");
    std::fs::write(&shared, shared_disk()).unwrap();
    let boot = tmp.path().join("boot.img");
    std::fs::write(&boot, image(&target("/EFI/limine/BOOTX64.EFI")).unwrap()).unwrap();
    let serial = tmp.path().join("serial.txt");

    let mut qemu = Command::new("qemu-system-x86_64")
        .args([
            "-machine", "q35", "-m", "256", "-display", "none", "-net", "none",
        ])
        .arg("-drive")
        .arg(format!(
            "if=pflash,format=raw,readonly=on,file={}",
            firmware.code
        ))
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,file={}", vars.display()))
        .args(["-device", "ahci,id=ahci"])
        .arg("-drive")
        .arg(format!(
            "file={},format=raw,if=none,id=shared",
            shared.display()
        ))
        .args(["-device", "ide-hd,drive=shared,bus=ahci.0"])
        // snapshot=on stands in for VMware's independent-nonpersistent.
        .arg("-drive")
        .arg(format!(
            "file={},format=raw,if=none,id=boot,snapshot=on",
            boot.display()
        ))
        .args(["-device", "ide-hd,drive=boot,bus=ahci.1"])
        .arg("-serial")
        .arg(format!("file:{}", serial.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let escape = |s: &str| {
        // Limine draws the menu with cursor moves between characters.
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    };
    let started = Instant::now();
    let mut seen = false;
    while started.elapsed() < Duration::from_secs(90) && !seen {
        std::thread::sleep(Duration::from_secs(1));
        let text =
            String::from_utf8_lossy(&std::fs::read(&serial).unwrap_or_default()).into_owned();
        seen = escape(&text).contains("WADA-CHAINLOAD-OK");
        if qemu.try_wait().unwrap().is_some() {
            break;
        }
    }
    let _ = qemu.kill();
    let _ = qemu.wait();
    assert!(
        seen,
        "the shared disk's Limine never showed its menu; serial: {}",
        escape(&String::from_utf8_lossy(
            &std::fs::read(&serial).unwrap_or_default()
        ))
    );
}

#[test]
fn vhdx_payload_is_the_same_boot_disk() {
    let t = target("/EFI/limine/BOOTX64.EFI");
    let mut vhdx = Vec::new();
    write_vhdx(&t, &mut vhdx, b"boot test").unwrap();
    assert_eq!(&vhdx[..8], b"vhdxfile");
    // Follow the BAT region descriptor and every payload entry. A fixed
    // disk this small fits in the first chunk, before the first bitmap.
    let bat = 192 * 1024 + 16 + 16;
    let offset = u64::from_le_bytes(vhdx[bat..bat + 8].try_into().unwrap()) as usize;
    for (i, block) in image(&t)
        .unwrap()
        .as_chunks::<{ MIB as usize }>()
        .0
        .iter()
        .enumerate()
    {
        let entry = offset + i * 8;
        let pointer = u64::from_le_bytes(vhdx[entry..entry + 8].try_into().unwrap());
        assert_eq!(pointer % MIB, 6);
        let at = (pointer - 6) as usize;
        assert!(&vhdx[at..at + block.len()] == block, "wrong boot block {i}");
    }
}

#[cfg(windows)]
#[test]
#[ignore = "requires an administrator on a disposable Windows runner"]
fn windows_reads_fixed_vhdx() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs::File, process::Command};
    let dir = tempfile::tempdir_in(env::var_os("RUNNER_TEMP").ok_or("missing RUNNER_TEMP")?)?;
    let path = dir.path().join("fixture.vhdx");
    // Windows normally hides ESPs. Use a Basic Data partition to exercise
    // automatic drive-letter assignment without changing a disk's attributes.
    let payload: Vec<u8> = (0..4097).map(|i| i as u8).collect();
    let raw = gpt_image(types::MICROSOFT_BASIC_DATA, &[("WADA.BIN", &payload)])?;
    vhdx::write_fixed(
        &mut Cursor::new(raw),
        &mut File::create_new(&path)?,
        b"windows fixture",
    )?;
    let status = Command::new("pwsh")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("mount-vhdx.ps1"),
        ])
        .env("WADA_TEST_VHDX", &path)
        .env(
            "WADA_TEST_HEX",
            payload
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>(),
        )
        .status()?;
    assert!(status.success(), "Windows VHDX read failed: {status}");
    dir.close()?;
    Ok(())
}
