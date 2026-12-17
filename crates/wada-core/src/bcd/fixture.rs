//! Builds small registry hives and BCD stores for tests, laid out as Windows
//! lays them out: one base block, then hive bins of allocated cells.

use super::hive::{BASE, checksum};
use super::{BOOTMGR, OS_LOADER, elements};
use crate::guid::Guid;

pub(crate) use super::{REG_BINARY, REG_DWORD, REG_SZ};
const BIN_HEADER: usize = 32;

/// Cells of a single hive bin, written in order.
#[derive(Default)]
pub struct Cells {
    data: Vec<u8>,
}

impl Cells {
    /// The offset the next cell will get.
    pub fn next(&self) -> u32 {
        (BIN_HEADER + self.data.len()) as u32
    }

    /// Appends an allocated cell holding `content` and returns its offset.
    pub fn add(&mut self, content: &[u8]) -> u32 {
        let offset = (BIN_HEADER + self.data.len()) as u32;
        let size = (content.len() + 4).next_multiple_of(8);
        self.data.extend_from_slice(&(-(size as i32)).to_le_bytes());
        self.data.extend_from_slice(content);
        self.data
            .resize(self.data.len() + size - 4 - content.len(), 0);
        offset
    }

    /// The hive file: a base block naming `root`, then one bin.
    pub fn finish(self, root: u32) -> Vec<u8> {
        let bin_size = (BIN_HEADER + self.data.len() + 8).next_multiple_of(4096);
        let mut bin = vec![0; bin_size];
        bin[..4].copy_from_slice(b"hbin");
        bin[8..12].copy_from_slice(&(bin_size as u32).to_le_bytes());
        bin[BIN_HEADER..BIN_HEADER + self.data.len()].copy_from_slice(&self.data);
        // The rest of the bin is one free cell, as Windows leaves it.
        let free = bin_size - BIN_HEADER - self.data.len();
        let at = BIN_HEADER + self.data.len();
        bin[at..at + 4].copy_from_slice(&(free as i32).to_le_bytes());

        let mut base = vec![0; BASE];
        base[..4].copy_from_slice(b"regf");
        base[4..8].copy_from_slice(&7u32.to_le_bytes());
        base[8..12].copy_from_slice(&7u32.to_le_bytes());
        base[20..24].copy_from_slice(&1u32.to_le_bytes());
        base[24..28].copy_from_slice(&3u32.to_le_bytes());
        base[32..36].copy_from_slice(&1u32.to_le_bytes());
        base[36..40].copy_from_slice(&root.to_le_bytes());
        base[40..44].copy_from_slice(&(bin_size as u32).to_le_bytes());
        base[44..48].copy_from_slice(&1u32.to_le_bytes());
        seal(&mut base);
        base.extend(bin);
        base
    }
}

/// Recomputes the base block checksum after a test changes the base block.
pub fn seal(hive: &mut [u8]) {
    let sum = checksum(&hive[..BASE]);
    hive[508..512].copy_from_slice(&sum.to_le_bytes());
}

pub struct Node {
    pub name: String,
    pub values: Vec<(String, u32, Vec<u8>)>,
    pub subkeys: Vec<Node>,
}

pub fn node(name: &str) -> Node {
    Node {
        name: name.into(),
        values: Vec::new(),
        subkeys: Vec::new(),
    }
}

impl Node {
    pub fn value(mut self, name: &str, kind: u32, data: Vec<u8>) -> Node {
        self.values.push((name.into(), kind, data));
        self
    }

    pub fn child(mut self, child: Node) -> Node {
        self.subkeys.push(child);
        self
    }
}

/// An nk cell with the given lists and counts.
pub fn nk(name: &str, subkeys: u32, subkey_list: u32, values: u32, value_list: u32) -> Vec<u8> {
    let mut nk = vec![0; 76];
    nk[..2].copy_from_slice(b"nk");
    nk[2..4].copy_from_slice(&0x0020u16.to_le_bytes());
    nk[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    nk[20..24].copy_from_slice(&subkeys.to_le_bytes());
    nk[28..32].copy_from_slice(&subkey_list.to_le_bytes());
    nk[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    nk[36..40].copy_from_slice(&values.to_le_bytes());
    nk[40..44].copy_from_slice(&value_list.to_le_bytes());
    nk[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
    nk[48..52].copy_from_slice(&u32::MAX.to_le_bytes());
    // ASCII names are stored compressed, others as UTF-16.
    let stored: Vec<u8> = if name.is_ascii() {
        name.as_bytes().to_vec()
    } else {
        nk[2..4].fill(0);
        name.encode_utf16().flat_map(u16::to_le_bytes).collect()
    };
    nk[72..74].copy_from_slice(&(stored.len() as u16).to_le_bytes());
    nk.extend_from_slice(&stored);
    nk
}

/// An lf list of `keys`.
pub fn lf(keys: &[u32]) -> Vec<u8> {
    let mut list = b"lf".to_vec();
    list.extend_from_slice(&(keys.len() as u16).to_le_bytes());
    for k in keys {
        list.extend_from_slice(&k.to_le_bytes());
        list.extend_from_slice(&[0; 4]);
    }
    list
}

pub fn vk(cells: &mut Cells, name: &str, kind: u32, data: &[u8]) -> Vec<u8> {
    let (size, offset) = if data.len() <= 4 {
        let mut inline = [0; 4];
        inline[..data.len()].copy_from_slice(data);
        (0x8000_0000 | data.len() as u32, u32::from_le_bytes(inline))
    } else {
        (data.len() as u32, cells.add(data))
    };
    let mut vk = vec![0; 20];
    vk[..2].copy_from_slice(b"vk");
    vk[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
    vk[4..8].copy_from_slice(&size.to_le_bytes());
    vk[8..12].copy_from_slice(&offset.to_le_bytes());
    vk[12..16].copy_from_slice(&kind.to_le_bytes());
    vk[16..18].copy_from_slice(&1u16.to_le_bytes());
    vk.extend_from_slice(name.as_bytes());
    vk
}

fn write(cells: &mut Cells, node: &Node) -> u32 {
    let children: Vec<u32> = node.subkeys.iter().map(|k| write(cells, k)).collect();
    let subkey_list = if children.is_empty() {
        u32::MAX
    } else {
        cells.add(&lf(&children))
    };
    let mut value_offsets = Vec::new();
    for (name, kind, data) in &node.values {
        let vk = vk(cells, name, *kind, data);
        value_offsets.push(cells.add(&vk));
    }
    let value_list = if value_offsets.is_empty() {
        u32::MAX
    } else {
        let list: Vec<u8> = value_offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
        cells.add(&list)
    };
    cells.add(&nk(
        &node.name,
        children.len() as u32,
        subkey_list,
        value_offsets.len() as u32,
        value_list,
    ))
}

pub fn hive(root: &Node) -> Vec<u8> {
    let mut cells = Cells::default();
    let root = write(&mut cells, root);
    cells.finish(root)
}

pub fn braced(guid: Guid) -> String {
    format!("{{{}}}", guid.to_string().to_lowercase())
}

pub fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A device element naming a GPT partition, as bcdboot writes it.
pub fn gpt_partition(disk: Guid, partition: Guid) -> Vec<u8> {
    let mut e = vec![0; 88];
    e[16..20].copy_from_slice(&6u32.to_le_bytes());
    e[24..28].copy_from_slice(&0x48u32.to_le_bytes());
    e[32..48].copy_from_slice(partition.as_bytes());
    e[56..72].copy_from_slice(disk.as_bytes());
    e
}

/// A device element naming an MBR partition by disk signature and offset.
pub fn mbr_partition(signature: u32, offset: u64) -> Vec<u8> {
    let mut e = vec![0; 88];
    e[16..20].copy_from_slice(&6u32.to_le_bytes());
    e[24..28].copy_from_slice(&0x48u32.to_le_bytes());
    e[32..40].copy_from_slice(&offset.to_le_bytes());
    e[52..56].copy_from_slice(&1u32.to_le_bytes());
    e[56..60].copy_from_slice(&signature.to_le_bytes());
    e
}

pub struct Entry {
    pub id: Guid,
    pub kind: u32,
    pub elements: Vec<(u32, u32, Vec<u8>)>,
}

pub fn store(objects: &[Entry]) -> Vec<u8> {
    let mut list = node("Objects");
    for o in objects {
        let mut elements = node("Elements");
        for (kind, value_type, data) in &o.elements {
            elements = elements.child(node(&format!("{kind:08x}")).value(
                "Element",
                *value_type,
                data.clone(),
            ));
        }
        list = list.child(
            node(&braced(o.id))
                .child(node("Description").value("Type", REG_DWORD, o.kind.to_le_bytes().to_vec()))
                .child(elements),
        );
    }
    let description = node("Description")
        .value("KeyName", REG_SZ, utf16z("BCD00000000"))
        .value("System", REG_DWORD, 1u32.to_le_bytes().to_vec());
    hive(&node("NewStoreRoot").child(description).child(list))
}

pub const LOADER: Guid = Guid::from_fields(0x10ad, 0x10ad, 0x10ad, [0x10; 8]);

/// The boot manager and one Windows loader, as bcdboot sets them up.
pub fn windows(disk: Guid, esp: Guid, system: Guid) -> Vec<Entry> {
    vec![
        Entry {
            id: BOOTMGR,
            kind: 0x1010_0002,
            elements: vec![
                (
                    elements::APPLICATION_DEVICE,
                    REG_BINARY,
                    gpt_partition(disk, esp),
                ),
                (
                    0x1200_0002,
                    REG_SZ,
                    utf16z(r"\EFI\Microsoft\Boot\bootmgfw.efi"),
                ),
                (elements::DEFAULT_OBJECT, REG_SZ, utf16z(&braced(LOADER))),
            ],
        },
        Entry {
            id: LOADER,
            kind: OS_LOADER,
            elements: vec![
                (
                    elements::APPLICATION_DEVICE,
                    REG_BINARY,
                    gpt_partition(disk, system),
                ),
                (
                    0x1200_0002,
                    REG_SZ,
                    utf16z(r"\Windows\system32\winload.efi"),
                ),
                (elements::OS_DEVICE, REG_BINARY, gpt_partition(disk, system)),
                (0x2200_0002, REG_SZ, utf16z(r"\Windows")),
            ],
        },
    ]
}
