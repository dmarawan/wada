use std::collections::HashMap;
use std::io::Cursor;

use proptest::prelude::*;

use super::*;
use crate::firewall::{check_extents, tests::admitted};
use crate::gpt::{PartitionTable, read_table};

const LOOPS: Loops = Loops {
    primary: Device {
        major: 7,
        minor: 40,
    },
    esp: Device {
        major: 7,
        minor: 41,
    },
    backup: Device {
        major: 7,
        minor: 42,
    },
};

fn private(slot: u32) -> PrivateEsp {
    PrivateEsp {
        slot,
        guid: Guid::from_fields(0x12345678, 0x9abc, 0xdef0, [1; 8]),
    }
}

fn approved(layout: &ValidatedLayout) -> Vec<Guid> {
    let i = layout.installation();
    let mut ids = i.dedicated.clone();
    ids.push(i.system);
    ids
}

// Start with an admitted in-memory disk, then vary its addresses in both
// snapshots. This keeps even the largest generated disk a small fixture.
fn extent(layout: &mut ValidatedLayout, index: usize, slot: u32, start: u64, stop: u64) {
    let l = layout.kernel.geometry.logical;
    let p = &mut layout.installation.source.partitions[index];
    let k = layout
        .kernel
        .partitions
        .iter_mut()
        .find(|k| k.device.minor == index as u32 + 1)
        .unwrap();
    k.number = slot;
    k.offset_bytes = start;
    k.size_bytes = stop - start;
    p.number = slot;
    p.first_lba = start / l;
    p.last_lba = stop / l - 1;
}

fn field(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().unwrap())
}

#[test]
fn worked_32_gib_table_has_the_same_dm_sectors_for_all_geometries() {
    for (l, p) in [(512, 512), (512, 4096), (4096, 4096)] {
        let mut layout = admitted(l);
        layout.kernel.geometry.physical = p;
        layout.kernel.geometry.bytes = 32768 * MIB;
        for (index, bounds) in [1, 513, 529, 16913, 32767].windows(2).enumerate() {
            extent(
                &mut layout,
                index,
                index as u32 + 1,
                bounds[0] * MIB,
                bounds[1] * MIB,
            );
        }
        check_extents(layout.table(), layout.kernel()).unwrap();
        let result = plan(&layout, &approved(&layout), private(1), LOOPS).unwrap();
        assert_eq!(
            result.dm_table(),
            concat!(
                "0 2048 linear 7:40 0\n",
                "2048 1048576 linear 7:41 0\n",
                "1050624 32768 linear 259:2 0\n",
                "1083392 33554432 linear 259:3 0\n",
                "34637824 32468992 error\n",
                "67106816 2048 linear 7:42 0\n",
            )
        );
        check_metadata(&layout, &result, private(1));
    }
}

// Parse the text as a consumer would. Subtract each full linear interval
// from the expected map by device identity. Exact coverage and no repeats
// then force every remaining byte (including hidden partitions) to be error.
fn check_rows(layout: &ValidatedLayout, result: &Plan, ids: &[Guid]) {
    let kernel = layout.kernel();
    let g = kernel.geometry;
    let mut expected = HashMap::from([
        (
            LOOPS.primary.to_string(),
            (0, MIB, Target::Primary(LOOPS.primary)),
        ),
        (
            LOOPS.backup.to_string(),
            (g.bytes - MIB, MIB, Target::Backup(LOOPS.backup)),
        ),
    ]);
    for p in &layout.table().partitions {
        let k = kernel
            .partitions
            .iter()
            .find(|k| k.number == p.number)
            .unwrap();
        let (device, target) = if p.unique_guid == layout.installation().esp {
            (LOOPS.esp, Target::Esp(LOOPS.esp))
        } else if ids.contains(&p.unique_guid) {
            (
                k.device,
                Target::Guest {
                    slot: k.number,
                    device: k.device,
                },
            )
        } else {
            continue;
        };
        assert!(
            expected
                .insert(device.to_string(), (k.offset_bytes, k.size_bytes, target))
                .is_none()
        );
    }
    assert_eq!(expected.len(), ids.len() + 3);
    let text = result.dm_table();
    assert_eq!(text.lines().count(), result.rows().len());
    let mut cursor = 0u64;
    for (line, row) in text.lines().zip(result.rows()) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let start = fields[0].parse::<u64>().unwrap();
        let len = fields[1].parse::<u64>().unwrap();
        assert_eq!((start, len), (row.start, row.sectors));
        let bytes = len.checked_mul(512).unwrap();
        assert!(bytes > 0);
        assert_eq!(start.checked_mul(512), Some(cursor));
        assert_eq!((cursor % g.physical, bytes % g.physical), (0, 0));
        match &fields[2..] {
            ["error"] => assert_eq!(row.target, Target::Error),
            ["linear", device, "0"] => {
                assert_ne!(*device, kernel.device.to_string());
                assert_eq!(expected.remove(*device), Some((cursor, bytes, row.target)));
            }
            _ => panic!("unexpected row {line}"),
        }
        cursor = cursor.checked_add(bytes).unwrap();
    }
    assert_eq!(cursor, g.bytes);
    assert!(expected.is_empty());
}

fn check_metadata(layout: &ValidatedLayout, result: &Plan, esp: PrivateEsp) {
    let g = layout.kernel().geometry;
    let l = g.logical as usize;
    let n = g.bytes / g.logical;
    let a = 16384 / g.logical;
    let first = result.primary();
    let last = result.backup();
    assert_eq!((first.len(), last.len()), (1 << 20, 1 << 20));
    assert!(first[..447].iter().all(|&b| b == 0));
    assert_eq!(&first[447..451], &[0, 2, 0, 0xee]);
    assert_eq!(&first[454..458], &1u32.to_le_bytes());
    assert_eq!(
        &first[458..462],
        &u32::try_from(n - 1).unwrap_or(u32::MAX).to_le_bytes()
    );
    assert!(
        first[462..510]
            .iter()
            .chain(&first[512..l])
            .all(|&b| b == 0)
    );
    assert_eq!(&first[510..512], &[0x55, 0xaa]);
    let backup = last.len() - l;
    for (h, here, other, array) in [
        (&first[l..2 * l], 1, n - 1, 2),
        (&last[backup..], n - 1, 1, n - 1 - a),
    ] {
        assert_eq!(
            (field(h, 24), field(h, 32), field(h, 72)),
            (here, other, array)
        );
        assert_eq!(
            (field(h, 40), field(h, 48)),
            (MIB / g.logical, n - 1 - MIB / g.logical)
        );
        assert_eq!(field(h, 80), 128 | (128 << 32));
    }
    let entries = &first[2 * l..2 * l + 16384];
    assert_eq!(entries, &last[backup - 16384..backup]);
    assert!(
        first[2 * l + 16384..]
            .iter()
            .chain(&last[..backup - 16384])
            .all(|&b| b == 0)
    );

    let PartitionTable::Gpt(view) = read_table(&mut Cursor::new(first), &[g.logical]).unwrap()
    else {
        panic!("missing primary GPT")
    };
    assert_eq!(view.disk_guid, layout.table().disk_guid);
    let ids = approved(layout);
    for (i, raw) in entries.as_chunks::<128>().0.iter().enumerate() {
        let slot = i as u32 + 1;
        let original = layout.table().partitions.iter().find(|p| p.number == slot);
        let projected = view.partitions.iter().find(|p| p.number == slot);
        if slot == esp.slot {
            let p = projected.unwrap();
            let source = original.unwrap();
            assert_eq!(
                (p.first_lba, p.last_lba),
                (source.first_lba, source.last_lba)
            );
            assert_eq!(
                (p.type_guid, p.unique_guid, p.attributes),
                (types::EFI_SYSTEM, esp.guid, 0)
            );
            assert_eq!(p.name, "Wada EFI");
        } else if original.is_some_and(|p| ids.contains(&p.unique_guid)) {
            assert_eq!(projected, original);
        } else {
            assert!(projected.is_none());
            assert_eq!(raw, &[0; 128]);
        }
    }
}

#[test]
fn plans_an_admitted_image_without_changing_the_source_esp() {
    let layout = admitted(512);
    let ids = approved(&layout);
    let result = plan(&layout, &ids, private(1), LOOPS).unwrap();
    check_rows(&layout, &result, &ids);
    check_metadata(&layout, &result, private(1));
    assert_eq!(
        layout.table().partitions[0].unique_guid,
        layout.installation().esp
    );
    // LBA 16383 fits the 255/63 CHS encoding.
    assert_eq!(&result.primary()[451..454], &[5, 4, 1]);
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 80, failure_persistence: None, ..ProptestConfig::default()
    })]
    #[test]
    fn maps_only_approved_partitions(
        (logical, physical) in prop_oneof![Just((512, 512)), Just((512, 4096)), Just((4096, 4096))],
        gaps in prop::array::uniform4(0u64..1024),
        lengths in prop::array::uniform4(256u64..65536),
        stride in 1u32..=32,
        order in Just([0usize, 1, 2, 3]).prop_shuffle(),
        with_msr in any::<bool>(),
        near_limit in any::<bool>(),
        tail in 0u64..1024,
    ) {
        let mut layout = admitted(logical);
        if !with_msr {
            layout.installation.dedicated.clear();
        }
        layout.kernel.geometry.physical = physical;
        let mut pos = MIB;
        let max_aligned = u64::MAX - (physical - 1);
        for (j, index) in order.into_iter().enumerate() {
            let size = lengths[index] * physical;
            let start = if near_limit && j == 3 {
                max_aligned - MIB - size - tail * physical
            } else {
                pos + gaps[index] * physical
            };
            pos = start + size;
            extent(&mut layout, index, (index as u32 + 1) * stride, start, pos);
        }
        layout.kernel.geometry.bytes = pos + MIB + tail * physical;
        let os = &mut layout.installation.source.partitions[2];
        os.name = "Windows 🌐".into();
        os.attributes = 0x8000_0000_0000_0001;
        check_extents(layout.table(), layout.kernel()).unwrap();
        let ids = approved(&layout);
        let esp = private(stride);
        let result = plan(&layout, &ids, esp, LOOPS).unwrap();
        check_rows(&layout, &result, &ids);
        check_metadata(&layout, &result, esp);
    }
}

#[test]
fn preserves_the_last_available_slot_at_the_maximum_aligned_capacity() {
    for (l, p) in [(512, 512), (512, 4096), (4096, 4096)] {
        let mut layout = admitted(l);
        let bytes = u64::MAX - (p - 1);
        layout.kernel.geometry.bytes = bytes;
        layout.kernel.geometry.physical = p;
        extent(&mut layout, 2, 128, bytes - 2 * MIB, bytes - MIB);
        layout
            .installation
            .source
            .partitions
            .sort_by_key(|p| p.number);
        check_extents(layout.table(), layout.kernel()).unwrap();
        let ids = approved(&layout);
        let result = plan(&layout, &ids, private(1), LOOPS).unwrap();
        check_rows(&layout, &result, &ids);
        check_metadata(&layout, &result, private(1));
        assert_eq!(&result.primary()[451..454], &[0xff; 3]);
    }
}

#[test]
fn rejects_partial_duplicate_or_foreign_approval_and_aliased_devices() {
    let mut layout = admitted(512);
    let i = layout.installation();
    let ids = approved(&layout);
    let hidden = layout.table().partitions[3].unique_guid;
    for bad in [
        vec![],
        vec![i.system],
        vec![i.system, i.system],
        vec![i.system, hidden],
        vec![i.system, i.esp],
        vec![i.system, Guid::ZERO],
    ] {
        assert!(matches!(
            plan(&layout, &bad, private(1), LOOPS),
            Err(PlanError::Approval)
        ));
    }
    for bad in [
        private(2),
        PrivateEsp {
            slot: 1,
            guid: hidden,
        },
        PrivateEsp {
            slot: 1,
            guid: i.source.disk_guid,
        },
        PrivateEsp {
            slot: 1,
            guid: Guid::ZERO,
        },
    ] {
        assert!(matches!(
            plan(&layout, &ids, bad, LOOPS),
            Err(PlanError::Esp)
        ));
    }
    for esp in [
        LOOPS.primary,
        layout.kernel().device,
        layout.kernel().partitions[0].device,
        Device {
            major: 7,
            minor: 1 << 20,
        },
    ] {
        assert!(matches!(
            plan(&layout, &ids, private(1), Loops { esp, ..LOOPS }),
            Err(PlanError::Device)
        ));
    }
    // A simulated loop-backed source can collide even with a valid loop ID.
    layout.kernel.partitions[0].device = LOOPS.esp;
    assert!(matches!(
        plan(&layout, &ids, private(1), LOOPS),
        Err(PlanError::Device)
    ));
}

#[test]
fn rejects_metadata_intersections_and_slots_that_would_be_renumbered() {
    for (index, slot, start, stop) in [
        (0, 1, MIB - 4096, 2 * MIB),
        (2, 3, 6 * MIB, 7 * MIB + 4096),
        (2, 129, 3 * MIB, 4 * MIB),
    ] {
        let mut layout = admitted(512);
        extent(&mut layout, index, slot, start, stop);
        assert!(matches!(
            plan(&layout, &approved(&layout), private(1), LOOPS),
            Err(PlanError::Bounds)
        ));
    }
}
