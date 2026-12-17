use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::fixture::*;
use super::hive::{self, BASE, HiveError, Key};
use super::*;

const EFI_SYSTEM: &str = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}";

fn id(n: u32) -> Guid {
    Guid::from_fields(n, 0xb0b0, 0, [7; 8])
}

// ---- Stores Windows made (tests/fixtures/bcd, and fresh ones in CI) ----

/// The committed fixtures, plus fresh ones when the bcd-fixtures CI job
/// points WADA_BCD_FIXTURES at the stores it just built.
fn roots() -> Vec<PathBuf> {
    let mut roots = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bcd")];
    if let Some(fresh) = std::env::var_os("WADA_BCD_FIXTURES") {
        roots.push(fresh.into());
    }
    roots
}

struct Fixture {
    dir: PathBuf,
    bcd: Vec<u8>,
    ids: HashMap<String, String>,
}

impl Fixture {
    fn load(root: &Path, name: &str) -> Fixture {
        let dir = root.join(name);
        let bcd = std::fs::read(dir.join("BCD")).unwrap_or_else(|e| panic!("{dir:?}: {e}"));
        let mut ids = HashMap::new();
        for file in ["ids.txt", "objects.txt"] {
            let Ok(text) = std::fs::read_to_string(dir.join(file)) else {
                continue;
            };
            for line in text.lines() {
                if let Some((k, v)) = line.trim().split_once('=') {
                    ids.insert(k.to_string(), v.to_string());
                }
            }
        }
        Fixture { dir, bcd, ids }
    }

    fn text(&self, file: &str) -> String {
        std::fs::read_to_string(self.dir.join(file)).unwrap()
    }

    fn get(&self, key: &str) -> &str {
        self.ids
            .get(key)
            .unwrap_or_else(|| panic!("{:?} has no {key}", self.dir))
    }

    fn guid(&self, key: &str) -> Guid {
        parse_guid(self.get(key)).unwrap_or_else(|| panic!("{key} is not a GUID"))
    }

    /// The role (such as `esp`) of the partition with this type.
    fn role_of_type(&self, kind: &str) -> String {
        let key = self
            .ids
            .iter()
            .find(|(k, v)| k.ends_with("_type") && v.eq_ignore_ascii_case(kind))
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| panic!("no partition of type {kind}"));
        key.trim_end_matches("_type").to_string()
    }

    fn expected(&self) -> Expected {
        let esp = self.role_of_type(EFI_SYSTEM);
        Expected {
            disk: self.guid("disk_guid"),
            esp: self.guid(&format!("{esp}_guid")),
            system: self.guid("system_guid"),
            visible: Vec::new(),
        }
    }
}

fn all(name: &str) -> Vec<Fixture> {
    roots().iter().map(|r| Fixture::load(r, name)).collect()
}

/// How `reg query /s` prints a value.
fn render(kind: u32, data: &[u8]) -> (String, String) {
    let strings = || {
        let (units, _) = data.as_chunks::<2>();
        let units: Vec<u16> = units.iter().map(|u| u16::from_le_bytes(*u)).collect();
        String::from_utf16(&units).unwrap()
    };
    match kind {
        1 => ("REG_SZ".into(), strings().trim_end_matches('\0').into()),
        3 => (
            "REG_BINARY".into(),
            data.iter().map(|b| format!("{b:02X}")).collect(),
        ),
        4 => (
            "REG_DWORD".into(),
            format!("{:#x}", u32::from_le_bytes(data.try_into().unwrap())),
        ),
        7 => {
            let text = strings();
            let parts: Vec<&str> = text.trim_end_matches('\0').split('\0').collect();
            ("REG_MULTI_SZ".into(), parts.join("\\0"))
        }
        other => (format!("type {other}"), String::new()),
    }
}

type Values = BTreeSet<(String, String, String)>;

fn flatten(key: &Key, path: String, out: &mut BTreeMap<String, Values>) {
    let values = key
        .values
        .iter()
        .map(|v| {
            let (kind, data) = render(v.kind, &v.data);
            (v.name.clone(), kind, data)
        })
        .collect();
    for child in &key.subkeys {
        flatten(child, format!("{path}\\{}", child.name), out);
    }
    out.insert(path, values);
}

/// Parses `reg query HKLM\<hive> /s`, with key paths relative to the hive.
fn reg_query(text: &str) -> BTreeMap<String, Values> {
    let mut out = BTreeMap::new();
    let mut current = None;
    for line in text.lines() {
        if line.starts_with("HKEY_") {
            let rest: Vec<&str> = line.splitn(3, '\\').collect();
            let path = rest.get(2).map(|p| format!("\\{p}")).unwrap_or_default();
            out.insert(path.clone(), Values::new());
            current = Some(path);
        } else if let Some(value) = line.strip_prefix("    ") {
            let mut parts = value.splitn(3, "    ");
            let name = parts.next().unwrap().to_string();
            let kind = parts.next().unwrap().to_string();
            let data = parts.next().unwrap_or("").to_string();
            let key = current.as_ref().expect("a value before any key");
            out.get_mut(key).unwrap().insert((name, kind, data));
        }
    }
    out
}

#[test]
fn hive_reader_matches_reg_query_on_windows_made_stores() {
    for name in ["gpt", "mbr", "forms"] {
        for f in all(name) {
            let root = hive::read(&f.bcd).unwrap();
            let mut ours = BTreeMap::new();
            flatten(&root, String::new(), &mut ours);
            let mut theirs = reg_query(&f.text("reg.txt"));
            // reg query starts below the hive's root key, which has no values.
            assert!(root.values.is_empty());
            theirs.entry(String::new()).or_default();
            assert!(theirs.len() > 20, "{:?}", f.dir);
            assert_eq!(ours, theirs, "{:?}", f.dir);
        }
    }
}

/// Parses `bcdedit /enum all /v` into each object's fields.
fn bcdedit(text: &str) -> Vec<(Guid, HashMap<String, String>)> {
    let mut out: Vec<(Guid, HashMap<String, String>)> = Vec::new();
    for line in text.lines() {
        let Some((field, value)) = line.split_once(' ') else {
            continue;
        };
        let value = value.trim();
        if field == "identifier" {
            out.push((parse_guid(value).unwrap(), HashMap::new()));
        } else if !field.is_empty()
            && let Some((_, fields)) = out.last_mut()
        {
            fields.insert(field.to_string(), value.to_string());
        }
    }
    out
}

#[test]
fn decodes_bcdboot_devices_as_bcdedit_shows_them() {
    for (name, letters) in [
        ("gpt", [("S:", "esp"), ("W:", "system")]),
        ("mbr", [("T:", "esp"), ("V:", "system")]),
    ] {
        for f in all(name) {
            let store = Store::read(&f.bcd).unwrap();
            let shown = bcdedit(&f.text("bcdedit.txt"));
            let ids: HashSet<Guid> = shown.iter().map(|(g, _)| *g).collect();
            let ours: HashSet<Guid> = store.objects.iter().map(|o| o.id).collect();
            assert_eq!(ids.len(), ours.len());
            assert!(ids.iter().all(|g| ours.contains(g)));

            let mut checked = 0;
            for (object, fields) in &shown {
                for (field, element) in [("device", 0x1100_0001), ("osdevice", 0x2100_0001)] {
                    let Some(value) = fields.get(field) else {
                        continue;
                    };
                    let letter = value.strip_prefix("partition=").unwrap();
                    let role = letters.iter().find(|(l, _)| *l == letter).unwrap().1;
                    let role = if role == "esp" && name == "gpt" {
                        f.role_of_type(EFI_SYSTEM)
                    } else {
                        role.to_string()
                    };
                    let want = if name == "gpt" {
                        Device::GptPartition {
                            disk: f.guid("disk_guid"),
                            partition: f.guid(&format!("{role}_guid")),
                        }
                    } else {
                        Device::MbrPartition {
                            signature: f.get("disk_signature").parse().unwrap(),
                            offset: f.get(&format!("{role}_offset")).parse().unwrap(),
                        }
                    };
                    let got = store.object(object).unwrap().elements[&element].device();
                    assert_eq!(got, want, "{object} {field}");
                    checked += 1;
                }
            }
            // Every device element in the store is one bcdedit showed.
            assert_eq!(checked, store.devices().count());
            assert!(checked >= 4);
        }
    }
}

#[test]
fn accepts_bcdboot_store_and_repoints_it_to_a_private_esp() {
    for f in all("gpt") {
        let expected = f.expected();
        check(&f.bcd, &expected).unwrap();

        let private = id(0xe5);
        let moved = Expected {
            esp: private,
            ..expected.clone()
        };
        let e = check(&f.bcd, &moved).unwrap_err();
        assert!(
            matches!(
                e,
                BcdRejection::Wrong {
                    object: BOOTMGR,
                    element: elements::APPLICATION_DEVICE,
                    expected: Role::PrivateEsp,
                    ..
                }
            ),
            "{e}"
        );

        let mut copy = f.bcd.clone();
        // The boot manager and the memory tester live on the ESP.
        assert_eq!(
            repoint_partition(&mut copy, expected.esp, private).unwrap(),
            2
        );
        check(&copy, &moved).unwrap();
        assert_eq!(copy[..BASE], f.bcd[..BASE]);
        let differing = copy.iter().zip(&f.bcd).filter(|(a, b)| a != b).count();
        assert!(differing <= 32, "{differing}");
        assert_eq!(
            repoint_partition(&mut copy, expected.esp, private).unwrap(),
            0
        );
        // The real ESP's GUID is now nowhere in a device.
        let e = check(&copy, &expected).unwrap_err();
        assert!(matches!(e, BcdRejection::Wrong { .. }), "{e}");
    }
}

#[test]
fn refuses_bcdboot_store_on_an_mbr_disk() {
    for f in all("mbr") {
        let e = check(
            &f.bcd,
            &Expected {
                disk: id(1),
                esp: id(2),
                system: id(3),
                visible: Vec::new(),
            },
        )
        .unwrap_err();
        assert!(
            matches!(
                e,
                BcdRejection::Wrong {
                    found: Device::MbrPartition { .. },
                    ..
                }
            ),
            "{e}"
        );
    }
}

#[test]
fn decodes_every_device_form_bcdedit_writes() {
    for f in all("forms") {
        let store = Store::read(&f.bcd).unwrap();
        let device = |key: &str, element: u32| {
            store.object(&f.guid(key)).unwrap().elements[&element].device()
        };
        let in_vhd = |d: &Device, file: &str| match d {
            Device::VirtualDiskPartition { backing } => {
                matches!(&**backing, Device::File { kind: FileKind::File, path, .. } if path.ends_with(file))
            }
            _ => false,
        };
        for element in [elements::APPLICATION_DEVICE, elements::OS_DEVICE] {
            assert_eq!(device("boot_object", element), Device::Boot);
            assert_eq!(device("locate_object", element), Device::Locate);
            assert_eq!(device("locate_bare_object", element), Device::Locate);
            assert_eq!(
                device("other_disk_object", element),
                Device::GptPartition {
                    disk: f.guid("c_disk_guid"),
                    partition: f.guid("c_partition_guid"),
                }
            );
            assert!(in_vhd(&device("mbr_disk_object", element), "mbr.vhdx"));
            match device("ramdisk_object", element) {
                Device::File {
                    kind: FileKind::Ramdisk,
                    path,
                    parent,
                } => {
                    assert_eq!(path, r"\Recovery\WindowsRE\Winre.wim");
                    assert!(in_vhd(&parent, "gpt.vhdx"));
                }
                other => panic!("{other}"),
            }
            match device("file_object", element) {
                Device::File {
                    kind: FileKind::File,
                    path,
                    parent,
                } => {
                    assert_eq!(path, r"\disk.vhdx");
                    assert!(in_vhd(&parent, "gpt.vhdx"));
                }
                other => panic!("{other}"),
            }
        }
        let options = parse_guid("{ae5534e0-a924-466c-b836-758539a3ee3a}").unwrap();
        let sdi = store.object(&options).unwrap().elements[&0x3100_0003].device();
        assert!(in_vhd(&sdi, "gpt.vhdx"), "{sdi}");
        // Nothing in the store is unknown to the decoder.
        for (o, e) in store.devices() {
            assert!(
                !matches!(e.device(), Device::Unknown(_)),
                "{} {:08x}",
                o.id,
                e.kind
            );
        }
        let e = check(&f.bcd, &f.expected()).unwrap_err();
        assert!(matches!(e, BcdRejection::Outside { .. }), "{e}");
    }
}

// ---- Reference checks on stores built here ----

const DISK: Guid = Guid::from_fields(0xd15c, 0, 0, [1; 8]);
const ESP: Guid = Guid::from_fields(0xe5, 0, 0, [2; 8]);
const REAL_ESP: Guid = Guid::from_fields(0xe5e5, 0, 0, [2; 8]);
const SYSTEM: Guid = Guid::from_fields(0x5157, 0, 0, [3; 8]);
const RECOVERY: Guid = Guid::from_fields(0x4ec, 0, 0, [4; 8]);
const ELSEWHERE: Guid = Guid::from_fields(0xe15e, 0, 0, [5; 8]);

fn expected() -> Expected {
    Expected {
        disk: DISK,
        esp: ESP,
        system: SYSTEM,
        visible: vec![RECOVERY],
    }
}

fn with(change: impl FnOnce(&mut Vec<Entry>)) -> Result<Store, BcdRejection> {
    let mut objects = windows(DISK, ESP, SYSTEM);
    change(&mut objects);
    check(&store(&objects), &expected())
}

fn set(objects: &mut [Entry], object: Guid, element: u32, data: Vec<u8>) {
    let o = objects.iter_mut().find(|o| o.id == object).unwrap();
    o.elements.retain(|e| e.0 != element);
    o.elements.push((element, REG_BINARY, data));
}

fn extra(device: Vec<u8>) -> impl FnOnce(&mut Vec<Entry>) {
    move |objects| {
        objects.push(Entry {
            id: id(0xec5),
            kind: OS_LOADER,
            elements: vec![(elements::OS_DEVICE, REG_BINARY, device)],
        })
    }
}

/// A ramdisk image at `path` on `parent`, laid out as bcdedit writes one.
fn ramdisk(options: Guid, parent: &[u8], path: &str) -> Vec<u8> {
    let parent = &parent[16..];
    let path = utf16z(path);
    let record = 12 + parent.len() + path.len();
    let mut e = options.as_bytes().to_vec();
    e.extend(0u32.to_le_bytes());
    e.extend(1u32.to_le_bytes());
    e.extend(((16 + 4 + 20 + record) as u32).to_le_bytes());
    e.extend(0u32.to_le_bytes());
    e.extend(3u32.to_le_bytes());
    e.extend([0; 20]);
    e.extend(1u32.to_le_bytes());
    e.extend((record as u32).to_le_bytes());
    e.extend(5u32.to_le_bytes());
    e.extend(parent);
    e.extend(path);
    e
}

fn outside(r: Result<Store, BcdRejection>) -> Problem {
    match r {
        Err(BcdRejection::Outside { problem, .. }) => problem,
        other => panic!("{other:?}"),
    }
}

#[test]
fn accepts_a_store_whose_devices_are_all_inside_the_disk() {
    let store = with(|_| {}).unwrap();
    assert_eq!(store.devices().count(), 3);
    with(extra(gpt_partition(DISK, RECOVERY))).unwrap();
    with(extra(gpt_partition(DISK, ESP))).unwrap();
    // WinRE: a ramdisk on the recovery partition.
    with(extra(ramdisk(
        id(0x0b7),
        &gpt_partition(DISK, RECOVERY),
        r"\Recovery\WindowsRE\Winre.wim",
    )))
    .unwrap();
    with(extra(vec_boot())).unwrap();
}

fn vec_boot() -> Vec<u8> {
    let mut e = vec![0; 88];
    e[16] = 5;
    e[24] = 0x48;
    e
}

#[test]
fn refuses_wrong_required_devices() {
    let wrong = |r: Result<Store, BcdRejection>,
                 want_object: Guid,
                 want_element: u32,
                 role: Role| {
        match r {
            Err(BcdRejection::Wrong {
                object,
                element,
                expected,
                ..
            }) => {
                assert_eq!(
                    (object, element, expected),
                    (want_object, want_element, role)
                );
            }
            other => panic!("{other:?}"),
        }
    };
    // A store copied from the real ESP still names it.
    wrong(
        with(|o| {
            set(
                o,
                BOOTMGR,
                elements::APPLICATION_DEVICE,
                gpt_partition(DISK, REAL_ESP),
            )
        }),
        BOOTMGR,
        elements::APPLICATION_DEVICE,
        Role::PrivateEsp,
    );
    wrong(
        with(|o| {
            set(
                o,
                BOOTMGR,
                elements::APPLICATION_DEVICE,
                gpt_partition(ELSEWHERE, ESP),
            )
        }),
        BOOTMGR,
        elements::APPLICATION_DEVICE,
        Role::PrivateEsp,
    );
    wrong(
        with(|o| set(o, BOOTMGR, elements::APPLICATION_DEVICE, vec_boot())),
        BOOTMGR,
        elements::APPLICATION_DEVICE,
        Role::PrivateEsp,
    );
    // The loader on another partition: another installation.
    wrong(
        with(|o| {
            set(
                o,
                LOADER,
                elements::APPLICATION_DEVICE,
                gpt_partition(DISK, RECOVERY),
            )
        }),
        LOADER,
        elements::APPLICATION_DEVICE,
        Role::WindowsPartition,
    );
    wrong(
        with(|o| {
            set(
                o,
                LOADER,
                elements::OS_DEVICE,
                gpt_partition(DISK, ELSEWHERE),
            )
        }),
        LOADER,
        elements::OS_DEVICE,
        Role::WindowsPartition,
    );
    wrong(
        with(|o| {
            set(
                o,
                LOADER,
                elements::OS_DEVICE,
                gpt_partition(ELSEWHERE, SYSTEM),
            )
        }),
        LOADER,
        elements::OS_DEVICE,
        Role::WindowsPartition,
    );
    wrong(
        with(|o| {
            set(
                o,
                LOADER,
                elements::OS_DEVICE,
                mbr_partition(0x1234, 1 << 20),
            )
        }),
        LOADER,
        elements::OS_DEVICE,
        Role::WindowsPartition,
    );
}

#[test]
fn refuses_any_device_outside_the_disk() {
    assert_eq!(
        outside(with(extra(gpt_partition(ELSEWHERE, SYSTEM)))),
        Problem::OtherDisk
    );
    assert_eq!(
        outside(with(extra(gpt_partition(DISK, REAL_ESP)))),
        Problem::OtherPartition
    );
    assert_eq!(
        outside(with(extra(mbr_partition(0xabcd, 1 << 20)))),
        Problem::Mbr
    );
    assert_eq!(
        outside(with(extra(ramdisk(
            id(1),
            &gpt_partition(ELSEWHERE, RECOVERY),
            r"\x.wim"
        )))),
        Problem::OtherDisk
    );
    let mut locate = vec![0; 46];
    locate[16] = 8;
    locate[24] = 30;
    assert_eq!(outside(with(extra(locate))), Problem::Unresolved);
    // Damaged or unknown forms are refused, not guessed.
    let mut damaged = gpt_partition(DISK, SYSTEM);
    damaged[24] = 0x50;
    assert_eq!(outside(with(extra(damaged))), Problem::Unresolved);
    let mut unknown = gpt_partition(DISK, SYSTEM);
    unknown[16] = 9;
    assert_eq!(outside(with(extra(unknown))), Problem::Unresolved);
    let mut hidden = gpt_partition(DISK, SYSTEM);
    hidden[80] = 1;
    assert_eq!(outside(with(extra(hidden))), Problem::Unresolved);
    assert_eq!(
        outside(with(extra(gpt_partition(DISK, SYSTEM)[..80].to_vec()))),
        Problem::Unresolved
    );
    let mut style = gpt_partition(DISK, SYSTEM);
    style[52] = 2;
    assert_eq!(outside(with(extra(style))), Problem::Unresolved);
    // A device element whose data is not binary.
    let e = with(|o| {
        o[1].elements
            .push((0x2100_0005, REG_SZ, utf16z("partition=C:")));
    });
    assert_eq!(outside(e), Problem::Unresolved);
    // Even in an object nobody boots by default.
    let e = with(|o| {
        o.push(Entry {
            id: id(0x5e7),
            kind: 0x2020_0003,
            elements: vec![(0x3100_0003, REG_BINARY, gpt_partition(ELSEWHERE, ESP))],
        })
    });
    assert_eq!(outside(e), Problem::OtherDisk);
}

#[test]
fn refuses_a_store_without_its_boot_manager_or_default_loader() {
    let missing = |r: Result<Store, BcdRejection>| matches!(r, Err(BcdRejection::Missing(_)));
    assert!(missing(with(|o| {
        o.remove(0);
    })));
    assert!(missing(with(|o| o[0]
        .elements
        .retain(|e| e.0 != elements::DEFAULT_OBJECT))));
    assert!(missing(with(|o| o[0]
        .elements
        .retain(|e| e.0 != elements::APPLICATION_DEVICE))));
    assert!(missing(with(|o| o[1]
        .elements
        .retain(|e| e.0 != elements::OS_DEVICE))));
    assert!(missing(with(|o| {
        o.remove(1);
    })));
    assert!(missing(with(|o| o[1].kind = 0x1020_0005)));
    assert!(missing(with(|o| {
        o[0].elements.retain(|e| e.0 != elements::DEFAULT_OBJECT);
        o[0].elements
            .push((elements::DEFAULT_OBJECT, REG_SZ, utf16z("{not a guid}")));
    })));
}

#[test]
fn refuses_names_that_could_mean_two_things() {
    // Two object keys for one GUID, in different case.
    let mut objects = windows(DISK, ESP, SYSTEM);
    let mut twin = windows(DISK, REAL_ESP, SYSTEM).remove(0);
    twin.id = BOOTMGR;
    objects.push(twin);
    let mut root = node("NewStoreRoot").child(node("Objects"));
    let bytes = store(&objects);
    assert!(matches!(
        check(&bytes, &expected()),
        Err(BcdRejection::Store(BcdError::Malformed(_)))
    ));

    // Two Objects keys.
    root = root.child(node("objects"));
    assert!(matches!(
        Store::read(&hive(&root)),
        Err(BcdError::Malformed(_))
    ));
    // An element named twice, and one with two Element values.
    let element = |name: &str| node(name).value("Element", REG_BINARY, vec![1]);
    let object = |elements: Node| {
        hive(&node("R").child(node("Objects").child(node(&braced(BOOTMGR)).child(elements))))
    };
    let twice = node("Elements")
        .child(element("1600000a"))
        .child(element("1600000A"));
    assert!(matches!(
        Store::read(&object(twice)),
        Err(BcdError::Malformed(_))
    ));
    let values = node("Elements").child(element("16000020").value("ELEMENT", REG_BINARY, vec![0]));
    assert!(matches!(
        Store::read(&object(values)),
        Err(BcdError::Malformed(_))
    ));
    // A long s that Windows may read as the S of "Objects".
    let unicode = hive(
        &node("R")
            .child(node("Objects"))
            .child(node("Object\u{17f}")),
    );
    assert!(matches!(Store::read(&unicode), Err(BcdError::Malformed(_))));
    let bad = node("Elements").child(element("1600002"));
    assert!(matches!(
        Store::read(&object(bad)),
        Err(BcdError::Malformed(_))
    ));
}

#[test]
fn repoints_every_reference_including_a_ramdisk_parent() {
    let mut objects = windows(DISK, REAL_ESP, SYSTEM);
    extra(ramdisk(id(9), &gpt_partition(DISK, REAL_ESP), r"\boot.sdi"))(&mut objects);
    let mut bytes = store(&objects);
    assert!(check(&bytes, &expected()).is_err());
    let before = bytes.clone();
    assert_eq!(repoint_partition(&mut bytes, REAL_ESP, ESP).unwrap(), 2);
    check(&bytes, &expected()).unwrap();
    assert_eq!(bytes.len(), before.len());
    // The disk GUID and other partitions are left alone.
    assert_eq!(repoint_partition(&mut bytes, DISK, ESP).unwrap(), 0);
    assert_eq!(repoint_partition(&mut bytes, SYSTEM, SYSTEM).unwrap(), 2);
}

// ---- Hostile hives ----

fn small() -> Vec<u8> {
    store(&windows(DISK, ESP, SYSTEM))
}

#[test]
fn refuses_damaged_base_blocks() {
    let good = small();
    hive::read(&good).unwrap();
    assert!(matches!(
        hive::read(&good[..100]),
        Err(HiveError::Invalid(_))
    ));
    assert!(matches!(
        hive::read(&good[..BASE + 512]),
        Err(HiveError::Invalid(_))
    ));
    assert!(matches!(
        hive::read(&good[..good.len() - 1]),
        Err(HiveError::Invalid(_))
    ));

    let mut bad = good.clone();
    bad[12] ^= 1;
    assert_eq!(hive::read(&bad).unwrap_err(), HiveError::Checksum);

    let edits: [(usize, u32); 6] = [
        (4, 8),            // sequence numbers differ: needs its logs
        (24, 2),           // minor version
        (28, 1),           // a log file, not a primary
        (40, 0),           // no bins
        (40, 4097),        // bins not whole pages
        (40, 0x1000_0000), // more bins than the file holds
    ];
    for (at, value) in edits {
        let mut bad = good.clone();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        seal(&mut bad);
        let e = hive::read(&bad).unwrap_err();
        if at == 4 {
            assert_eq!(e, HiveError::Dirty);
        } else {
            assert!(matches!(e, HiveError::Invalid(_)), "{at}: {e}");
        }
    }
    let mut bad = good.clone();
    bad[BASE..BASE + 4].copy_from_slice(b"hbix");
    assert!(matches!(hive::read(&bad), Err(HiveError::Cell { .. })));
}

#[test]
fn refuses_cells_outside_the_hive() {
    let good = small();
    for root in [0, 4, 12, 0x7FFF_FFF8, u32::MAX, (good.len() - BASE) as u32] {
        let mut bad = good.clone();
        bad[36..40].copy_from_slice(&root.to_le_bytes());
        seal(&mut bad);
        assert!(
            matches!(hive::read(&bad), Err(HiveError::Cell { .. })),
            "{root:#x}"
        );
    }
}

fn read_cells(cells: Cells, root: u32) -> Result<Key, HiveError> {
    hive::read(&cells.finish(root))
}

#[test]
fn refuses_cycles() {
    // A key that lists itself.
    let mut cells = Cells::default();
    let root = cells.next() + 16;
    let list = cells.add(&lf(&[root]));
    assert_eq!(cells.add(&nk("loop", 1, list, 0, u32::MAX)), root);
    let e = read_cells(cells, root).unwrap_err();
    assert!(
        matches!(e, HiveError::Cell { reason, .. } if reason.contains("cycle")),
        "{e}"
    );

    // A child that lists its parent.
    let mut cells = Cells::default();
    let child_list = cells.next();
    let child = child_list + 16;
    let root_list = child + 88;
    let root = root_list + 16;
    cells.add(&lf(&[root]));
    assert_eq!(cells.add(&nk("child", 1, child_list, 0, u32::MAX)), child);
    cells.add(&lf(&[child]));
    assert_eq!(cells.add(&nk("root", 1, root_list, 0, u32::MAX)), root);
    let e = read_cells(cells, root).unwrap_err();
    assert!(
        matches!(e, HiveError::Cell { reason, .. } if reason.contains("cycle")),
        "{e}"
    );

    // An ri list inside an ri list.
    let mut cells = Cells::default();
    let ri = cells.next();
    let mut inner = b"ri".to_vec();
    inner.extend(1u16.to_le_bytes());
    inner.extend(ri.to_le_bytes());
    cells.add(&inner);
    let mut outer = b"ri".to_vec();
    outer.extend(1u16.to_le_bytes());
    outer.extend(ri.to_le_bytes());
    let outer = cells.add(&outer);
    let root = cells.add(&nk("root", 1, outer, 0, u32::MAX));
    assert!(read_cells(cells, root).is_err());
}

#[test]
fn refuses_oversized_counts_and_lengths() {
    let leaf = |cells: &mut Cells| cells.add(&nk("leaf", 0, u32::MAX, 0, u32::MAX));

    // More subkeys claimed than listed, and a list longer than its cell.
    let mut cells = Cells::default();
    let child = leaf(&mut cells);
    let list = cells.add(&lf(&[child]));
    let root = cells.add(&nk("root", u32::MAX, list, 0, u32::MAX));
    assert!(read_cells(cells, root).is_err());
    let mut cells = Cells::default();
    let child = leaf(&mut cells);
    let mut list = lf(&[child]);
    list[2..4].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let list = cells.add(&list);
    let root = cells.add(&nk("root", 0xFFFF, list, 0, u32::MAX));
    assert!(read_cells(cells, root).is_err());

    // More values than the hive could hold, and a value list too short.
    for count in [0x4000_0000, 1000] {
        let mut cells = Cells::default();
        let vk = vk(&mut cells, "v", REG_BINARY, &[1]);
        let value = cells.add(&vk);
        let values = cells.add(&value.to_le_bytes());
        let root = cells.add(&nk("root", 0, u32::MAX, count, values));
        assert!(read_cells(cells, root).is_err(), "{count}");
    }

    // Value data: inline longer than four bytes, longer than its cell, huge.
    for (size, offset) in [(0x8000_0005u32, 0), (64, 0), (0x7FFF_FFFF, 0)] {
        let mut cells = Cells::default();
        let data = cells.add(&[0; 8]);
        let mut vk = vk(&mut cells, "v", REG_BINARY, &[1]);
        vk[4..8].copy_from_slice(&size.to_le_bytes());
        vk[8..12].copy_from_slice(&(if offset == 0 { data } else { offset }).to_le_bytes());
        let value = cells.add(&vk);
        let values = cells.add(&value.to_le_bytes());
        let root = cells.add(&nk("root", 0, u32::MAX, 1, values));
        assert!(read_cells(cells, root).is_err(), "{size:#x}");
    }

    // A name longer than its cell.
    let mut cells = Cells::default();
    let mut key = nk("root", 0, u32::MAX, 0, u32::MAX);
    key[72..74].copy_from_slice(&500u16.to_le_bytes());
    let root = cells.add(&key);
    assert!(read_cells(cells, root).is_err());

    // Keys nested deeper than any BCD.
    let mut cells = Cells::default();
    let mut child = leaf(&mut cells);
    for _ in 0..40 {
        let list = cells.add(&lf(&[child]));
        child = cells.add(&nk("k", 1, list, 0, u32::MAX));
    }
    assert!(matches!(read_cells(cells, child), Err(HiveError::Limit(_))));
}

#[test]
fn refuses_free_misaligned_and_overlong_cells() {
    let good = small();
    let root = u32::from_le_bytes(good[36..40].try_into().unwrap()) as usize;
    let size_at = BASE + root;
    // The root cell marked free.
    let mut bad = good.clone();
    let size = i32::from_le_bytes(bad[size_at..size_at + 4].try_into().unwrap());
    bad[size_at..size_at + 4].copy_from_slice(&(-size).to_le_bytes());
    assert!(hive::read(&bad).is_err());
    // A cell that runs past its bin.
    let mut bad = good.clone();
    bad[size_at..size_at + 4].copy_from_slice(&(-0x10_0000i32).to_le_bytes());
    assert!(hive::read(&bad).is_err());
    // An offset inside a cell rather than at its start.
    let mut bad = good.clone();
    bad[36..40].copy_from_slice(&(root as u32 + 4).to_le_bytes());
    seal(&mut bad);
    assert!(hive::read(&bad).is_err());
}

#[test]
fn reads_big_data_records() {
    let mut cells = Cells::default();
    let data: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
    let first = cells.add(&data[..16_344]);
    let second = cells.add(&data[16_344..]);
    let mut list = first.to_le_bytes().to_vec();
    list.extend(second.to_le_bytes());
    let list = cells.add(&list);
    let mut db = b"db".to_vec();
    db.extend(2u16.to_le_bytes());
    db.extend(list.to_le_bytes());
    let db = cells.add(&db);
    let mut value = vk(&mut cells, "big", REG_BINARY, &[1]);
    value[4..8].copy_from_slice(&20_000u32.to_le_bytes());
    value[8..12].copy_from_slice(&db.to_le_bytes());
    let value = cells.add(&value);
    let values = cells.add(&value.to_le_bytes());
    let root = cells.add(&nk("root", 0, u32::MAX, 1, values));
    let mut bytes = cells.finish(root);
    // Big data records exist from format 1.4 on.
    bytes[24..28].copy_from_slice(&4u32.to_le_bytes());
    seal(&mut bytes);
    let key = hive::read(&bytes).unwrap();
    let value = key.value("BIG").unwrap();
    assert_eq!(value.data, data);
    assert_eq!(value.at.len(), 2);
    // With a segment missing it is refused.
    let mut short = bytes.clone();
    let at = BASE + db as usize + 4 + 2;
    short[at..at + 2].copy_from_slice(&1u16.to_le_bytes());
    assert!(hive::read(&short).is_err());
}
