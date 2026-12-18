use proptest::prelude::*;

use super::*;

const DISK: u64 = 2_000_398_934_016;
const GEOMETRY: Geometry = Geometry {
    bytes: DISK,
    logical: 512,
    physical: 4096,
    alignment_offset: 0,
};
const NAMES: Names = Names {
    drive: 0,
    head: "wada-head.img",
    tail: "wada-tail.img",
};

fn guid(n: u32) -> Guid {
    Guid::from_fields(n, 0x1111, 0x2222, [3; 8])
}

/// Partitions in order, each starting on the next MiB boundary.
fn table(parts: &[(Guid, u64)]) -> GptTable {
    let mut next = MIB;
    let partitions = parts
        .iter()
        .enumerate()
        .map(|(i, &(kind, bytes))| {
            let first = next / SECTOR;
            let last = first + bytes.div_ceil(SECTOR) - 1;
            next = ((last + 1) * SECTOR).next_multiple_of(MIB);
            GptPartition {
                number: i as u32 + 1,
                type_guid: kind,
                unique_guid: guid(i as u32 + 1),
                first_lba: first,
                last_lba: last,
                attributes: 0,
                name: format!("part{}", i + 1),
            }
        })
        .collect();
    GptTable {
        sector_size: SECTOR,
        disk_guid: guid(99),
        partitions,
    }
}

/// The layout Windows reported for the person's hard disk: D:, E:, the
/// Linux ESP and the LUKS partition.
fn person() -> GptTable {
    table(&[
        (types::MICROSOFT_BASIC_DATA, 996_129_370_112),
        (types::MICROSOFT_BASIC_DATA, 689_413_554_176),
        (types::EFI_SYSTEM, 2_147_484_160),
        (types::LINUX_FILESYSTEM, 312_689_558_016),
    ])
}

/// The disk's own GPT metadata for `t`: its first and last MiB, as the
/// encoder lays a GPT out.
fn meta(t: &GptTable) -> (Vec<u8>, Vec<u8>) {
    crate::firewall::planner::encode::metadata(t, GEOMETRY).unwrap()
}

fn plan_for(t: &GptTable, approved: &[Guid]) -> Result<VmdkPlan, VmdkError> {
    let (head, tail) = meta(t);
    plan(t, GEOMETRY, approved, head, tail)
}

fn range(t: &GptTable, n: u32) -> (u64, u64) {
    let p = &t.partitions[n as usize - 1];
    (p.first_lba, p.last_lba + 1)
}

#[test]
fn exposes_only_the_linux_partitions_of_the_persons_disk() {
    let t = person();
    let plan = plan_for(&t, &[guid(3), guid(4)]).unwrap();
    let rows = plan.rows();
    assert_eq!(rows.first().unwrap().extent, Extent::Head);
    assert_eq!(rows.last().unwrap().extent, Extent::Tail);
    let covered: u64 = rows.iter().map(|r| r.sectors).sum();
    assert_eq!(covered, DISK / SECTOR);
    let mut cursor = 0;
    for r in rows {
        assert_eq!(r.start, cursor);
        cursor += r.sectors;
    }
    let exposed: Vec<_> = rows
        .iter()
        .filter_map(|r| match r.extent {
            Extent::Partition { slot } => Some((slot, (r.start, r.start + r.sectors))),
            _ => None,
        })
        .collect();
    assert_eq!(exposed, [(3, range(&t, 3)), (4, range(&t, 4))]);
    // D: and E: fall in holes.
    for n in [1, 2] {
        let (a, b) = range(&t, n);
        assert!(
            rows.iter()
                .filter(|r| r.start < b && a < r.start + r.sectors)
                .all(|r| r.extent == Extent::Hole)
        );
    }
    assert_eq!((plan.head().len(), plan.tail().len()), (1 << 20, 1 << 20));
    let text = plan.descriptor(&NAMES).unwrap();
    verify(&text, &plan, &NAMES).unwrap();
    let device_lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("PhysicalDrive"))
        .collect();
    let (a3, b3) = range(&t, 3);
    let (a4, b4) = range(&t, 4);
    assert_eq!(
        device_lines,
        [
            format!(r#"RW {} FLAT "\\.\PhysicalDrive0" {a3}"#, b3 - a3),
            format!(r#"RW {} FLAT "\\.\PhysicalDrive0" {a4}"#, b4 - a4),
        ]
    );
    assert!(text.contains("RDONLY 2048 FLAT \"wada-head.img\" 0\n"));
    // D: and E: each get VMware's own extent with no backing.
    for n in [1, 2] {
        let (a, b) = range(&t, n);
        assert!(text.contains(&format!("\nRW {} ZERO\n", b - a)));
        assert!(
            rows.iter()
                .any(|r| r.start == a && r.sectors == b - a && r.extent == Extent::Hole)
        );
    }
    assert!(text.ends_with("ddb.virtualHWVersion = \"4\"\n"));
}

#[test]
fn the_guest_sees_the_disks_own_partition_table() {
    let t = person();
    let (head, tail) = meta(&t);
    let plan = plan_for(&t, &[guid(3), guid(4)]).unwrap();
    // VMware refuses a copy that differs from the disk.
    assert_eq!((plan.head(), plan.tail()), (&head[..], &tail[..]));
    let array = &plan.head()[1024..1024 + 4 * 128];
    assert_eq!(&array[16..32], guid(1).as_bytes());
    assert_eq!(&array[384 + 16..384 + 32], guid(4).as_bytes());
}

#[test]
fn refuses_metadata_that_is_not_the_tables() {
    let t = person();
    let (head, tail) = meta(&t);
    let approved = [guid(4)];
    // Another table's metadata, as if the disk changed in between.
    let mut other = person();
    other.partitions[1].name = "renamed".into();
    let (h2, t2) = meta(&other);
    for (h, tl) in [
        (h2.clone(), tail.clone()),
        (head.clone(), t2),
        (h2, tail.clone()),
        (head[..head.len() - 512].to_vec(), tail.clone()),
        (head.clone(), tail[512..].to_vec()),
        (vec![0; head.len()], tail.clone()),
    ] {
        assert!(
            matches!(
                plan(&t, GEOMETRY, &approved, h, tl),
                Err(VmdkError::Metadata)
            ),
            "accepted"
        );
    }
    // A single flipped byte breaks a checksum.
    let mut h = head.clone();
    h[1024 + 56] ^= 1;
    assert!(plan(&t, GEOMETRY, &approved, h, tail).is_err());
}

#[test]
fn sizes_the_metadata_from_the_primary_header() {
    let t = person();
    let (head, _) = meta(&t);
    let n = DISK / SECTOR;
    assert_eq!(metadata_sectors(&head[512..1024], n).unwrap(), (2048, 2048));
    // A typical disk: 34 sectors before, 33 after.
    let mut lba1 = head[512..1024].to_vec();
    lba1[40..48].copy_from_slice(&34u64.to_le_bytes());
    lba1[48..56].copy_from_slice(&(n - 34).to_le_bytes());
    assert_eq!(metadata_sectors(&lba1, n).unwrap(), (34, 33));
    for (first, last) in [
        (1, n - 34),
        (34, n),
        (34, n - 1),
        (9000, n - 34),
        (34, n - 9000),
        (n, 34),
    ] {
        lba1[40..48].copy_from_slice(&first.to_le_bytes());
        lba1[48..56].copy_from_slice(&last.to_le_bytes());
        assert!(metadata_sectors(&lba1, n).is_err(), "{first} {last}");
    }
    assert!(metadata_sectors(&[0; 512], n).is_err());
}

#[test]
fn refuses_windows_partitions_and_bad_approvals() {
    let t = person();
    assert!(matches!(
        plan_for(&t, &[guid(1), guid(4)]),
        Err(VmdkError::Type(1))
    ));
    for approved in [&[][..], &[guid(4), guid(4)], &[guid(4), guid(42)]] {
        assert!(matches!(plan_for(&t, approved), Err(VmdkError::Approval)));
    }
    let k4 = Geometry {
        logical: 4096,
        ..GEOMETRY
    };
    let (head, tail) = meta(&t);
    assert!(matches!(
        plan(&t, k4, &[guid(4)], head, tail),
        Err(VmdkError::SectorSize)
    ));
    let bad = Names {
        head: "../wada-head.img",
        ..NAMES
    };
    let plan = plan_for(&t, &[guid(4)]).unwrap();
    assert!(matches!(plan.descriptor(&bad), Err(VmdkError::Name)));
}

#[test]
fn verify_rejects_tampered_descriptors() {
    let t = person();
    let plan = plan_for(&t, &[guid(3), guid(4)]).unwrap();
    let text = plan.descriptor(&NAMES).unwrap();
    let (a1, b1) = range(&t, 1);
    let (a3, b3) = range(&t, 3);
    let first_hole = format!("RW {} ZERO", b1 - a1);
    assert!(text.contains(&first_hole), "{text}");
    let p3 = format!(r#"RW {} FLAT "\\.\PhysicalDrive0" {a3}"#, b3 - a3);
    let mutations: Vec<(&str, String)> = vec![
        // Map D: onto the drive instead of nothing.
        (
            &first_hole,
            format!(r#"RW {} FLAT "\\.\PhysicalDrive0" {a1}"#, b1 - a1),
        ),
        // Or onto a file.
        (&first_hole, format!(r#"RW {} FLAT "d.img" 0"#, b1 - a1)),
        // Shift the ESP onto the end of E:.
        (
            &p3,
            format!(r#"RW {} FLAT "\\.\PhysicalDrive0" {}"#, b3 - a3, a3 - 8),
        ),
        // Another drive, the Windows SSD.
        (
            &p3,
            format!(r#"RW {} FLAT "\\.\PhysicalDrive1" {a3}"#, b3 - a3),
        ),
        // Make the private GPT writable, or point it at the drive.
        (
            "RDONLY 2048 FLAT \"wada-head.img\" 0",
            "RW 2048 FLAT \"wada-head.img\" 0".into(),
        ),
        (
            "RDONLY 2048 FLAT \"wada-head.img\" 0",
            r#"RDONLY 2048 FLAT "\\.\PhysicalDrive0" 0"#.into(),
        ),
        // A read-only window onto D: still leaks its data.
        (
            &first_hole,
            format!(r#"RDONLY {} FLAT "\\.\PhysicalDrive0" {a1}"#, b1 - a1),
        ),
        (
            &first_hole,
            format!("RDONLY {} FLAT \"wada-head.img\" 0", b1 - a1),
        ),
        // A sparse or VMFS extent, a parent disk, or a changed type.
        (&first_hole, format!("RW {} SPARSE \"x.vmdk\"", b1 - a1)),
        (
            "CID=fffffffe",
            "CID=fffffffe\nparentFileNameHint=\"x.vmdk\"".into(),
        ),
        (
            "createType=\"partitionedDevice\"",
            "createType=\"fullDevice\"".into(),
        ),
        (
            "ddb.virtualHWVersion = \"4\"",
            "ddb.virtualHWVersion = \"4\"\nddb.extra = \"\\\\.\\PhysicalDrive1\"".into(),
        ),
        // Coverage: a missing or oversized extent.
        (&p3, String::new()),
        (
            &p3,
            format!(r#"RW {} FLAT "\\.\PhysicalDrive0" {a3}"#, b3 - a3 + 8),
        ),
        // Exposing the same partition twice.
        (&p3, format!("{p3}\n{p3}")),
    ];
    for (from, to) in mutations {
        assert!(text.contains(from), "{from}");
        let tampered = text.replacen(from, &to, 1);
        assert_ne!(tampered, text);
        assert!(
            verify(&tampered, &plan, &NAMES).is_err(),
            "accepted after replacing {from:?} with {to:?}"
        );
    }
    let other = Names { drive: 1, ..NAMES };
    assert!(verify(&text, &plan, &other).is_err());
}

proptest! {
    // Any layout and approval: the descriptor verifies, and the drive is
    // reachable only over the approved partitions, at their own offsets.
    #[test]
    fn drive_extents_are_exactly_the_approved_partitions(
        sizes in prop::collection::vec((0usize..3, 1u64..400_000), 1..8),
        pick in prop::collection::vec(any::<bool>(), 8),
    ) {
        let kinds = [types::MICROSOFT_BASIC_DATA, types::LINUX_FILESYSTEM, types::EFI_SYSTEM];
        let parts: Vec<_> = sizes.iter().map(|&(k, s)| (kinds[k], s * 4096)).collect();
        let t = table(&parts);
        let approved: Vec<Guid> = t
            .partitions
            .iter()
            .filter(|p| p.type_guid != types::MICROSOFT_BASIC_DATA && pick[p.number as usize - 1])
            .map(|p| p.unique_guid)
            .collect();
        prop_assume!(!approved.is_empty());
        let plan = plan_for(&t, &approved).unwrap();
        let text = plan.descriptor(&NAMES).unwrap();
        verify(&text, &plan, &NAMES).unwrap();
        // Every partition the VM is not given has an extent with no backing.
        for p in t.partitions.iter().filter(|p| !approved.contains(&p.unique_guid)) {
            let row = plan.rows().iter().find(|r| r.start == p.first_lba).unwrap();
            prop_assert_eq!(row.extent, Extent::Hole);
            prop_assert_eq!(row.sectors, p.last_lba + 1 - p.first_lba);
        }
        let mut seen = Vec::new();
        for line in text.lines().filter(|l| l.contains("PhysicalDrive")) {
            let f: Vec<&str> = line.split(' ').collect();
            let (n, at): (u64, u64) = (f[1].parse().unwrap(), f[4].parse().unwrap());
            seen.push((at, at + n));
        }
        let mut want: Vec<_> = t
            .partitions
            .iter()
            .filter(|p| approved.contains(&p.unique_guid))
            .map(|p| (p.first_lba, p.last_lba + 1))
            .collect();
        want.sort_unstable();
        prop_assert_eq!(seen, want);
    }
}
