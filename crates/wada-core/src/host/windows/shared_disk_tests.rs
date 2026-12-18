//! Wada's disk admission on real Windows APIs, against the throwaway VHDX that
//! scripts/test-windows-disk-access.ps1 builds and describes in environment
//! variables. Never run against a real disk.

use std::io::{Read, Seek, SeekFrom, Write};

use super::*;
use crate::firewall::vmdk;

fn guid(text: &str) -> Guid {
    text.parse()
        .unwrap_or_else(|_| panic!("{text} is not a GUID"))
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

#[test]
#[ignore = "needs administrator rights and the VHDX from scripts/test-windows-disk-access.ps1"]
fn admits_the_throwaway_shared_disk() {
    let id = DiskIdentity {
        disk_guid: guid(&var("WADA_TEST_DISK_GUID")),
        bytes: var("WADA_TEST_DISK_BYTES").parse().unwrap(),
        serial: None,
    };
    let (esp, linux, data) = (
        guid(&var("WADA_TEST_ESP_GUID")),
        guid(&var("WADA_TEST_LINUX_GUID")),
        guid(&var("WADA_TEST_DATA_GUID")),
    );
    let number: u32 = var("WADA_TEST_DISK_NUMBER").parse().unwrap();

    // find_disk skips disks it cannot read; read this one directly first so a
    // failure says why.
    let direct = read_disk(number)
        .unwrap_or_else(|err| panic!("disk {number} cannot be read: {err}"))
        .unwrap_or_else(|| panic!("disk {number} is not attached"));
    assert_eq!(direct.table.disk_guid, id.disk_guid, "disk GUID");
    assert_eq!(direct.geometry.bytes, id.bytes, "disk size");
    let found = find_disk(&id).unwrap();
    assert_eq!(found.number, number);
    let wrong = DiskIdentity {
        bytes: id.bytes + 4096,
        ..id.clone()
    };
    assert_eq!(
        find_disk(&wrong).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    // A data partition with a drive letter is refused.
    let refused = admit_disk(&id, &[data])
        .err()
        .expect("data partition admitted");
    assert!(refused.to_string().contains("mounted"), "{refused}");

    let admission = admit_disk(&id, &[esp, linux]).unwrap();
    let esp_slot = admission
        .disk
        .table
        .partitions
        .iter()
        .find(|p| p.unique_guid == esp)
        .unwrap();
    assert_eq!(
        admission.locks.len(),
        1,
        "only the ESP has a volume to lock"
    );
    eprintln!("locked {}", admission.locks[0].volume);

    // The descriptor VMware would get, for this boot's drive number.
    let (head, tail) = read_metadata(&admission.disk).unwrap();
    assert_eq!(
        (head.len(), tail.len()),
        (34 * 512, 33 * 512),
        "diskpart's GPT"
    );
    let plan = vmdk::plan(
        &admission.disk.table,
        admission.disk.geometry,
        &[esp, linux],
        head,
        tail,
    )
    .unwrap();
    let names = vmdk::Names {
        drive: admission.disk.number,
        head: "wada-head.img",
        tail: "wada-tail.img",
    };
    let text = plan.descriptor(&names).unwrap();
    vmdk::verify(&text, &plan, &names).unwrap();
    eprintln!("{text}");

    // Under the lock the ESP is writable through the drive, as VMware needs.
    let mut drive = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(format!(r"\\.\PhysicalDrive{number}"))
        .unwrap();
    let at = (esp_slot.first_lba + 64) * 512;
    let pattern: Vec<u8> = (0..4096u32).map(|i| (i * 13 % 251) as u8).collect();
    drive.seek(SeekFrom::Start(at)).unwrap();
    drive.write_all(&pattern).unwrap();
    let mut back = vec![0; 4096];
    drive.seek(SeekFrom::Start(at)).unwrap();
    drive.read_exact(&mut back).unwrap();
    assert_eq!(back, pattern);
    drop(drive);
    drop(admission);
    eprintln!("admitted the ESP and Linux partitions, refused the data partition");
}
