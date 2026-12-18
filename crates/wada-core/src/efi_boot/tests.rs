use super::*;

const ESP: Guid = Guid::from_fields(
    0x3b34_d9ce,
    0x6dbf,
    0x446a,
    [0xa6, 0x9f, 0x90, 0xa9, 0x79, 0x5e, 0xfc, 0xa1],
);

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn node(kind: u8, sub: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len() + 4).unwrap();
    let mut n = vec![kind, sub];
    n.extend_from_slice(&len.to_le_bytes());
    n.extend_from_slice(body);
    n
}

fn hard_drive(partition: Guid) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(&3_292_111_104u64.to_le_bytes());
    body.extend_from_slice(&4_194_305u64.to_le_bytes());
    body.extend_from_slice(partition.as_bytes());
    body.extend_from_slice(&[0x02, 0x02]);
    node(0x04, 0x01, &body)
}

fn load_option(attributes: u32, description: &str, nodes: &[Vec<u8>]) -> Vec<u8> {
    let mut list: Vec<u8> = nodes.concat();
    list.extend(node(0x7f, 0xff, &[]));
    let mut data = attributes.to_le_bytes().to_vec();
    data.extend_from_slice(&u16::try_from(list.len()).unwrap().to_le_bytes());
    data.extend(utf16z(description));
    data.extend(list);
    // Optional data after the list is not part of the path.
    data.extend_from_slice(b"WINDOWS\0");
    data
}

#[test]
fn reads_a_limine_entry() {
    let data = load_option(
        1,
        "Limine",
        &[
            hard_drive(ESP),
            node(0x04, 0x04, &utf16z(r"\EFI\limine\BOOTX64.EFI")),
        ],
    );
    let o = parse_load_option(&data).unwrap();
    assert_eq!(
        o,
        LoadOption {
            active: true,
            description: "Limine".into(),
            partition: Some(ESP),
            path: Some("/EFI/limine/BOOTX64.EFI".into()),
        }
    );
    assert_eq!(native_loader(std::slice::from_ref(&o), ESP), Some(&o));
}

#[test]
fn reads_a_full_device_path_and_split_file_nodes() {
    // ACPI and PCI nodes before the partition, the file in two nodes.
    let data = load_option(
        1,
        "Omarchy",
        &[
            node(0x02, 0x01, &[0xd0, 0x41, 0x03, 0x0a, 0, 0, 0, 0]),
            node(0x01, 0x01, &[0x00, 0x17]),
            hard_drive(ESP),
            node(0x04, 0x04, &utf16z(r"\EFI\limine")),
            node(0x04, 0x04, &utf16z(r"\BOOTX64.EFI")),
        ],
    );
    let o = parse_load_option(&data).unwrap();
    assert_eq!(o.path.as_deref(), Some("/EFI/limine/BOOTX64.EFI"));
    assert_eq!(o.partition, Some(ESP));
}

#[test]
fn picks_the_first_active_entry_for_the_partition() {
    let other = Guid::from_fields(1, 2, 3, [4; 8]);
    let entry = |active: bool, partition: Guid, path: &str| LoadOption {
        active,
        description: String::new(),
        partition: Some(partition),
        path: Some(path.into()),
    };
    let disk_only = LoadOption {
        active: true,
        description: "UEFI OS".into(),
        partition: None,
        path: None,
    };
    let options = [
        entry(true, other, "/EFI/Microsoft/Boot/bootmgfw.efi"),
        disk_only,
        entry(false, ESP, "/EFI/old/old.efi"),
        entry(true, ESP, "/EFI/limine/notes.txt"),
        entry(true, ESP, "/EFI/limine/BOOTX64.EFI"),
        entry(true, ESP, "/EFI/Linux/omarchy.efi"),
    ];
    assert_eq!(
        native_loader(&options, ESP).and_then(|o| o.path.as_deref()),
        Some("/EFI/limine/BOOTX64.EFI")
    );
    assert_eq!(native_loader(&options[..1], ESP), None);
}

#[test]
fn refuses_what_is_not_a_load_option() {
    assert_eq!(parse_load_option(&[]), None);
    assert_eq!(
        parse_load_option(&[1, 0, 0, 0, 200, 0, b'x', 0, 0, 0]),
        None
    );
    // A node shorter than its own header would loop forever.
    let mut bad = 1u32.to_le_bytes().to_vec();
    bad.extend_from_slice(&4u16.to_le_bytes());
    bad.extend(utf16z("x"));
    bad.extend_from_slice(&[0x04, 0x04, 0x02, 0x00]);
    assert_eq!(parse_load_option(&bad), None);
}

#[test]
fn reads_boot_order() {
    assert_eq!(parse_boot_order(&[1, 0, 0x0a, 0, 3]), [1, 10]);
    assert_eq!(boot_variable(0x1a), "Boot001A");
}
