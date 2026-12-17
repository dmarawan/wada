use std::io::Cursor;

use super::*;
use crate::scan::{Layer, PartitionRef, RootStack, scan_disk};
use crate::testutil::{DiskImage, NtfsImage, Part, stamp};

const MIB: usize = 1 << 20;

fn id(n: u32) -> Guid {
    Guid::from_fields(n, 0, 0, [0; 8])
}

fn image(sector: u64) -> Vec<u8> {
    let m = MIB as u64 / sector;
    DiskImage::new(8 * MIB, sector)
        .partition(Part::new(types::EFI_SYSTEM, m, 2 * m - 1, "ESP").with_fs(Filesystem::Fat))
        .partition(Part::new(
            types::MICROSOFT_RESERVED,
            2 * m,
            3 * m - 1,
            "MSR",
        ))
        .partition(
            Part::new(types::MICROSOFT_BASIC_DATA, 3 * m, 4 * m - 1, "Windows")
                .with_content(NtfsImage::new().windows_dir().build()),
        )
        .partition(
            Part::new(types::LINUX_FILESYSTEM, 4 * m, 5 * m - 1, "host").with_fs(Filesystem::Ext),
        )
        .build()
}

fn inputs(bytes: &[u8], logical: u64) -> (KernelDisk, Scan, Installation) {
    let mut disk = scan_disk(&mut Cursor::new(bytes), "image".into(), &[logical]);
    disk.size = Some(bytes.len() as u64);
    let kernel = KernelDisk {
        path: disk.path.clone(),
        device: Device {
            major: 259,
            minor: 0,
        },
        geometry: Geometry {
            bytes: bytes.len() as u64,
            logical,
            physical: 4096,
            alignment_offset: 0,
        },
        partitions: disk
            .partitions
            .iter()
            .rev()
            .map(|p| KernelPartition {
                number: p.number,
                device: Device {
                    major: 259,
                    minor: p.number,
                },
                offset_bytes: p.offset,
                size_bytes: p.size,
            })
            .collect(),
    };
    let scan = Scan {
        source: Source::Images,
        disks: vec![disk],
    };
    let installation = Installation {
        source: strict::read(&mut Cursor::new(bytes), kernel.geometry).unwrap(),
        system: id(3),
        esp: id(1),
        dedicated: vec![id(2)],
    };
    (kernel, scan, installation)
}

#[test]
fn accepts_clean_installation_with_reordered_kernel_snapshot() {
    for (l, p) in [(512, 512), (512, 4096), (4096, 4096)] {
        let bytes = image(l);
        let (mut k, scan, selection) = inputs(&bytes, l);
        k.geometry.physical = p;
        let layout = validate(&mut Cursor::new(bytes), &k, &scan, &selection).unwrap();
        assert_eq!(layout.table().partitions.len(), 4);
        assert_eq!(layout.installation().system, id(3));
        assert_eq!(layout.kernel().geometry.logical, l);
    }
}

#[test]
fn rejects_wrong_extents_even_for_hidden_partitions() {
    let bytes = image(512);
    let (k, _, _) = inputs(&bytes, 512);
    let table = strict::read(&mut Cursor::new(bytes), k.geometry).unwrap();
    for mutate in [
        |k: &mut KernelDisk| k.partitions[0].offset_bytes += 512,
        |k: &mut KernelDisk| k.partitions[0].size_bytes -= 512,
        |k: &mut KernelDisk| k.partitions[0].number = 1,
        |k: &mut KernelDisk| k.partitions[1].device = k.device,
        |k: &mut KernelDisk| k.partitions[1].device = k.partitions[0].device,
        |k: &mut KernelDisk| k.partitions[1].device.minor = 1 << 20,
        |k: &mut KernelDisk| {
            k.partitions.pop();
        },
        |k: &mut KernelDisk| k.partitions.push(k.partitions[0].clone()),
        |k: &mut KernelDisk| k.geometry.logical = 4096,
    ] {
        let mut bad = k.clone();
        mutate(&mut bad);
        assert!(check_extents(&table, &bad).is_err());
    }
}

#[test]
fn rejects_stale_scan_wrong_selection_and_busy_guest_but_allows_mounted_esp() {
    let bytes = image(512);
    let (k, mut scan, selection) = inputs(&bytes, 512);
    let check = |s: &Scan, i: &Installation| validate(&mut Cursor::new(&bytes), &k, s, i);
    scan.disks[0].partitions[0]
        .in_use
        .push(Usage::Mounted { at: "/boot".into() });
    check(&scan, &selection).unwrap();
    let mut moved = selection.clone();
    moved.source.partitions[2].first_lba += 8;
    for bad in [
        moved,
        Installation {
            source: GptTable {
                disk_guid: id(1),
                ..selection.source.clone()
            },
            ..selection.clone()
        },
        Installation {
            system: id(4),
            ..selection.clone()
        },
        Installation {
            esp: id(4),
            ..selection.clone()
        },
        Installation {
            dedicated: vec![id(4)],
            ..selection.clone()
        },
        Installation {
            dedicated: vec![id(2), id(2)],
            ..selection.clone()
        },
        Installation {
            dedicated: vec![id(8)],
            ..selection.clone()
        },
    ] {
        assert!(check(&scan, &bad).is_err());
    }
    for usage in [
        Usage::Mounted { at: "/mnt".into() },
        Usage::Swap,
        Usage::HeldBy {
            device: "md".into(),
        },
    ] {
        scan.disks[0].partitions[2].in_use = vec![usage];
        assert!(matches!(check(&scan, &selection), Err(Rejection::Busy(3))));
    }
    scan.disks[0].partitions[2].in_use.clear();
    scan.disks[0].partitions[3].offset += 512;
    assert!(matches!(
        check(&scan, &selection),
        Err(Rejection::StaleScan)
    ));
}

/// A host scan of the test image, `/` on partition 4 ("host") through
/// `layers`, with the scan's view of partition 4 set to `usage`.
fn host_scan(scan: &mut Scan, disk_device: &str, layers: Vec<Layer>, usage: Vec<Usage>) {
    let leaf = PartitionRef {
        disk: "image".into(),
        number: 4,
    };
    for p in &mut scan.disks[0].partitions {
        p.path = Some(format!("image{}", p.number));
    }
    scan.disks[0].partitions[3].in_use = usage;
    scan.source = Source::Host {
        running_system: vec![leaf.clone()],
        root: Some(RootStack {
            partition: leaf,
            disk_device: disk_device.into(),
            layers,
            fstype: "btrfs".into(),
        }),
    };
}

fn luks(device: &str) -> Layer {
    Layer::Luks {
        device: device.into(),
    }
}

fn held_by(device: &str) -> Usage {
    Usage::HeldBy {
        device: device.into(),
    }
}

fn mounted_root() -> Usage {
    Usage::Mounted { at: "/".into() }
}

/// The test image with its "host" partition holding `fs`.
fn image_with_host(sector: u64, fs: Filesystem) -> Vec<u8> {
    let m = MIB as u64 / sector;
    let mut bytes = image(sector);
    let host = DiskImage::new(8 * MIB, sector)
        .partition(Part::new(types::LINUX_FILESYSTEM, 4 * m, 5 * m - 1, "host").with_fs(fs))
        .build();
    let at = 4 * MIB;
    bytes[at..at + MIB].copy_from_slice(&host[at..at + MIB]);
    bytes
}

#[test]
fn requires_one_identified_host_root_chain() {
    let bytes = image(512);
    let (k, mut scan, selection) = inputs(&bytes, 512);
    let check = |s: &Scan| validate(&mut Cursor::new(&bytes), &k, s, &selection);
    let this_disk = k.device.to_string();

    // Direct on this disk: accepted, and the scan must agree.
    host_scan(&mut scan, &this_disk, vec![], vec![mounted_root()]);
    check(&scan).unwrap();
    host_scan(
        &mut scan,
        &this_disk,
        vec![],
        vec![mounted_root(), held_by("dm-0")],
    );
    assert!(matches!(check(&scan), Err(Rejection::Root)));
    host_scan(&mut scan, &this_disk, vec![], vec![]);
    assert!(matches!(check(&scan), Err(Rejection::Root)));

    // No chain, several leaves, or a chain for another partition.
    host_scan(&mut scan, &this_disk, vec![], vec![mounted_root()]);
    if let Source::Host { root, .. } = &mut scan.source {
        *root = None;
    }
    assert!(matches!(check(&scan), Err(Rejection::Root)));
    host_scan(&mut scan, &this_disk, vec![], vec![mounted_root()]);
    if let Source::Host { running_system, .. } = &mut scan.source {
        running_system.push(PartitionRef {
            disk: "another".into(),
            number: 2,
        });
    }
    assert!(matches!(check(&scan), Err(Rejection::Root)));
    host_scan(&mut scan, &this_disk, vec![], vec![mounted_root()]);
    if let Source::Host { root: Some(r), .. } = &mut scan.source {
        r.partition.number = 3;
    }
    assert!(matches!(check(&scan), Err(Rejection::Root)));

    // Only ext4, XFS and btrfs at `/`.
    host_scan(&mut scan, &this_disk, vec![], vec![mounted_root()]);
    if let Source::Host { root: Some(r), .. } = &mut scan.source {
        r.fstype = "zfs".into();
    }
    assert!(matches!(check(&scan), Err(Rejection::Root)));
}

#[test]
fn accepts_a_luks_root_on_this_disk_only_when_the_scan_agrees() {
    let bytes = image_with_host(512, Filesystem::Luks);
    let (k, mut scan, selection) = inputs(&bytes, 512);
    let check = |s: &Scan| validate(&mut Cursor::new(&bytes), &k, s, &selection);
    let this_disk = k.device.to_string();

    host_scan(
        &mut scan,
        &this_disk,
        vec![luks("dm-0")],
        vec![held_by("dm-0")],
    );
    check(&scan).unwrap();
    // The scan must show the same mapping holding the LUKS partition, and
    // nothing else on it.
    for usage in [
        vec![held_by("dm-1")],
        vec![held_by("dm-0"), held_by("dm-1")],
        vec![held_by("dm-0"), mounted_root()],
        vec![],
    ] {
        host_scan(&mut scan, &this_disk, vec![luks("dm-0")], usage);
        assert!(matches!(check(&scan), Err(Rejection::Root)));
    }
    // LVM on LUKS, LUKS on LUKS, or a mapping that is not LUKS.
    for layers in [
        vec![
            luks("dm-0"),
            Layer::Other {
                device: "dm-1".into(),
            },
        ],
        vec![luks("dm-0"), luks("dm-1")],
        vec![Layer::Other {
            device: "dm-0".into(),
        }],
    ] {
        host_scan(&mut scan, &this_disk, layers, vec![held_by("dm-0")]);
        assert!(matches!(check(&scan), Err(Rejection::Root)));
    }
}

#[test]
fn a_luks_partition_is_not_a_direct_root() {
    // The probe says LUKS, so a scan claiming `/` is mounted from it directly
    // disagrees with the disk.
    let bytes = image_with_host(512, Filesystem::Luks);
    let (k, mut scan, selection) = inputs(&bytes, 512);
    host_scan(
        &mut scan,
        &k.device.to_string(),
        vec![],
        vec![mounted_root()],
    );
    let result = validate(&mut Cursor::new(&bytes), &k, &scan, &selection);
    assert!(matches!(result, Err(Rejection::Root)));
}

#[test]
fn accepts_a_root_on_another_disk_from_its_chain_alone() {
    // Omarchy on a second drive: the guest's disk holds none of the host's
    // root, and its scan need not include the other disk.
    let bytes = image(512);
    let (k, mut scan, selection) = inputs(&bytes, 512);
    let check = |s: &Scan| validate(&mut Cursor::new(&bytes), &k, s, &selection);
    for layers in [vec![], vec![luks("dm-0")]] {
        host_scan(&mut scan, "8:0", layers, vec![]);
        if let Source::Host {
            running_system,
            root: Some(r),
        } = &mut scan.source
        {
            running_system[0].disk = "/dev/sda".into();
            r.partition.disk = "/dev/sda".into();
            r.partition.number = 2;
            running_system[0].number = 2;
        }
        check(&scan).unwrap();
    }
    // The chain's shape is still checked there.
    host_scan(&mut scan, "8:0", vec![luks("dm-0"), luks("dm-1")], vec![]);
    assert!(matches!(check(&scan), Err(Rejection::Root)));
    // A disk number equal to this disk's but a scan naming another path is
    // a contradiction, not another disk.
    host_scan(
        &mut scan,
        &k.device.to_string(),
        vec![],
        vec![mounted_root()],
    );
    if let Source::Host {
        running_system,
        root: Some(r),
    } = &mut scan.source
    {
        running_system[0].disk = "/dev/sda".into();
        r.partition.disk = "/dev/sda".into();
    }
    assert!(matches!(check(&scan), Err(Rejection::Root)));
}

#[test]
fn rechecks_ntfs_and_rejects_multiple_installations_even_if_not_selected() {
    let mut bytes = image(512);
    let (k, scan, selection) = inputs(&bytes, 512);
    for bad in [
        NtfsImage::new().windows_dir().dirty(),
        NtfsImage::new().windows_dir().hiberfil(b"hibr"),
        NtfsImage::new(),
    ] {
        let volume = bad.build();
        bytes[3 * MIB..3 * MIB + volume.len()].copy_from_slice(&volume);
        assert!(matches!(
            validate(&mut Cursor::new(&bytes), &k, &scan, &selection),
            Err(Rejection::Windows(3))
        ));
    }
    let mut bytes = image(512);
    let other = NtfsImage::new().windows_dir().build();
    bytes[4 * MIB..4 * MIB + other.len()].copy_from_slice(&other);
    let (k, scan, selection) = inputs(&bytes, 512);
    assert!(matches!(
        validate(&mut Cursor::new(&bytes), &k, &scan, &selection),
        Err(Rejection::Windows(4))
    ));
    for fs in [
        Filesystem::BitLocker,
        Filesystem::LinuxRaid,
        Filesystem::Lvm,
        Filesystem::Ntfs,
    ] {
        let part = &mut bytes[4 * MIB..5 * MIB];
        part.fill(0);
        stamp(part, fs);
        let (k, scan, selection) = inputs(&bytes, 512);
        assert!(validate(&mut Cursor::new(&bytes), &k, &scan, &selection).is_err());
    }
}

pub(super) fn admitted(logical: u64) -> ValidatedLayout {
    let bytes = image(logical);
    let (kernel, scan, selection) = inputs(&bytes, logical);
    validate(&mut Cursor::new(bytes), &kernel, &scan, &selection).unwrap()
}
