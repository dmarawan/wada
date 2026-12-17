//! Builds small in-memory disk images for tests. Development never touches
//! real disks: see `AGENTS.md`.

use crate::crc32::crc32;
use crate::guid::Guid;
use crate::probe::Filesystem;

pub struct Part {
    type_guid: Guid,
    first_lba: u64,
    last_lba: u64,
    name: String,
    fs: Option<Filesystem>,
    content: Option<Vec<u8>>,
}

impl Part {
    pub fn new(type_guid: Guid, first_lba: u64, last_lba: u64, name: &str) -> Part {
        Part {
            type_guid,
            first_lba,
            last_lba,
            name: name.to_owned(),
            fs: None,
            content: None,
        }
    }

    /// Writes the signature of `fs` into the partition, so probing finds it.
    pub fn with_fs(mut self, fs: Filesystem) -> Part {
        self.fs = Some(fs);
        self
    }

    /// Copies `bytes`, such as an [`NtfsImage`], to the start of the partition.
    pub fn with_content(mut self, bytes: Vec<u8>) -> Part {
        self.content = Some(bytes);
        self
    }
}

pub struct DiskImage {
    size: usize,
    sector: u64,
    entries: Vec<Option<Part>>,
}

impl DiskImage {
    pub fn new(size: usize, sector: u64) -> DiskImage {
        DiskImage {
            size,
            sector,
            entries: Vec::new(),
        }
    }

    pub fn partition(mut self, part: Part) -> DiskImage {
        self.entries.push(Some(part));
        self
    }

    pub fn empty_entry(mut self) -> DiskImage {
        self.entries.push(None);
        self
    }

    pub fn build(self) -> Vec<u8> {
        let sector = self.sector as usize;
        let mut img = vec![0u8; self.size];
        let last_lba = (self.size / sector - 1) as u64;

        // Protective MBR.
        img[447..450].copy_from_slice(&[0, 2, 0]);
        img[450..454].copy_from_slice(&[0xEE, 0xff, 0xff, 0xff]);
        img[454..458].copy_from_slice(&1u32.to_le_bytes());
        img[458..462].copy_from_slice(&(last_lba as u32).to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xAA;

        // Entry array: 128 entries of 128 bytes, starting at LBA 2.
        let mut array = vec![0u8; 128 * 128];
        for (i, entry) in self.entries.iter().enumerate() {
            let Some(part) = entry else { continue };
            let e = &mut array[i * 128..(i + 1) * 128];
            e[0..16].copy_from_slice(part.type_guid.as_bytes());
            e[16] = i as u8 + 1; // any non-zero unique GUID
            e[32..40].copy_from_slice(&part.first_lba.to_le_bytes());
            e[40..48].copy_from_slice(&part.last_lba.to_le_bytes());
            for (j, unit) in part.name.encode_utf16().take(36).enumerate() {
                e[56 + j * 2..58 + j * 2].copy_from_slice(&unit.to_le_bytes());
            }
            let start = part.first_lba as usize * sector;
            if let Some(content) = &part.content {
                img[start..start + content.len()].copy_from_slice(content);
            }
            if let Some(fs) = part.fs {
                stamp(&mut img[start..], fs);
            }
        }
        let array_at = 2 * sector;
        img[array_at..array_at + array.len()].copy_from_slice(&array);

        // Primary header at LBA 1.
        let first_usable = 2 + (array.len() / sector) as u64;
        let mut h = vec![0u8; 92];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&1u64.to_le_bytes());
        h[32..40].copy_from_slice(&last_lba.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&(last_lba - first_usable).to_le_bytes());
        h[56] = 0xAB; // disk GUID
        h[72..80].copy_from_slice(&2u64.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&crc32(&array).to_le_bytes());
        let header_crc = crc32(&h);
        h[16..20].copy_from_slice(&header_crc.to_le_bytes());
        img[sector..sector + 92].copy_from_slice(&h);

        let backup = self.size - sector;
        img[backup - array.len()..backup].copy_from_slice(&array);
        h[16..20].fill(0);
        h[24..32].copy_from_slice(&last_lba.to_le_bytes());
        h[32..40].copy_from_slice(&1u64.to_le_bytes());
        h[72..80].copy_from_slice(&(last_lba - array.len() as u64 / self.sector).to_le_bytes());
        let crc = crc32(&h);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        img[backup..backup + 92].copy_from_slice(&h);
        img
    }
}

/// Writes just enough of a filesystem's signature for `probe` to recognize it.
pub fn stamp(part: &mut [u8], fs: Filesystem) {
    match fs {
        Filesystem::Ntfs => part[3..11].copy_from_slice(b"NTFS    "),
        Filesystem::BitLocker => part[3..11].copy_from_slice(b"-FVE-FS-"),
        Filesystem::ExFat => part[3..11].copy_from_slice(b"EXFAT   "),
        Filesystem::Fat => part[82..90].copy_from_slice(b"FAT32   "),
        Filesystem::Ext => part[1080..1082].copy_from_slice(&0xEF53u16.to_le_bytes()),
        Filesystem::Btrfs => part[0x10040..0x10048].copy_from_slice(b"_BHRfS_M"),
        Filesystem::Xfs => part[0..4].copy_from_slice(b"XFSB"),
        Filesystem::Luks => part[0..6].copy_from_slice(b"LUKS\xBA\xBE"),
        Filesystem::Lvm => {
            part[512..520].copy_from_slice(b"LABELONE");
            part[536..544].copy_from_slice(b"LVM2 001");
        }
        Filesystem::LinuxRaid => {
            part[4096..4100].copy_from_slice(&0xa92b_4efcu32.to_le_bytes());
            part[4100..4104].copy_from_slice(&1u32.to_le_bytes());
        }
        Filesystem::Swap => part[4086..4096].copy_from_slice(b"SWAPSPACE2"),
        Filesystem::Unknown => {}
    }
}

/// A tiny NTFS volume, laid out the way Windows lays one out, with just the
/// records `ntfs` reads: `$MFT`, `$Volume`, the root and its entries.
pub struct NtfsImage {
    hiberfil: Option<Vec<u8>>,
    hiberfil_name: String,
    resident_hiberfil: bool,
    windows_dir: bool,
    dirty: bool,
    index_in_block: bool,
}

/// Geometry of [`NtfsImage`]: 4 KiB clusters and 1 KiB MFT records.
pub const NTFS_CLUSTER: usize = 4096;
pub const NTFS_RECORD: usize = 1024;
/// Where the pieces sit, in clusters.
pub const NTFS_MFT_LCN: usize = 4;
pub const NTFS_HIBERFIL_LCN: usize = 10;
pub const NTFS_INDEX_LCN: usize = 12;
const NTFS_SIZE: usize = 64 * NTFS_CLUSTER;
const NTFS_MFT_RECORDS: usize = 16;

impl NtfsImage {
    /// An empty volume: no `hiberfil.sys`, no `Windows` folder, clean.
    pub fn new() -> NtfsImage {
        NtfsImage {
            hiberfil: None,
            hiberfil_name: "hiberfil.sys".to_owned(),
            resident_hiberfil: false,
            windows_dir: false,
            dirty: false,
            index_in_block: false,
        }
    }

    /// Adds a `hiberfil.sys` whose content starts with `header`.
    pub fn hiberfil(mut self, header: &[u8]) -> NtfsImage {
        self.hiberfil = Some(header.to_vec());
        self
    }

    pub fn hiberfil_name(mut self, name: &str) -> NtfsImage {
        self.hiberfil_name = name.to_owned();
        self
    }

    /// Stores `hiberfil.sys` inside its MFT record, as NTFS does for tiny files.
    pub fn resident_hiberfil(mut self) -> NtfsImage {
        self.resident_hiberfil = true;
        self
    }

    pub fn windows_dir(mut self) -> NtfsImage {
        self.windows_dir = true;
        self
    }

    pub fn dirty(mut self) -> NtfsImage {
        self.dirty = true;
        self
    }

    /// Lists the root's entries in an index block instead of the index root,
    /// as NTFS does once a directory has more than a few entries.
    pub fn index_in_block(mut self) -> NtfsImage {
        self.index_in_block = true;
        self
    }

    pub fn build(self) -> Vec<u8> {
        let mut img = vec![0u8; NTFS_SIZE];

        // Boot sector: 512-byte sectors, 8 per cluster, 2^10-byte records.
        img[3..11].copy_from_slice(b"NTFS    ");
        img[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        img[0x0D] = 8;
        img[0x28..0x30].copy_from_slice(&((NTFS_SIZE / 512) as u64 - 1).to_le_bytes());
        img[0x30..0x38].copy_from_slice(&(NTFS_MFT_LCN as u64).to_le_bytes());
        img[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
        img[0x40] = (-10i8) as u8;
        img[0x44] = 1;
        img[510] = 0x55;
        img[511] = 0xAA;

        let mft_clusters = NTFS_MFT_RECORDS * NTFS_RECORD / NTFS_CLUSTER;
        let mut records: Vec<(usize, Vec<u8>)> = Vec::new();
        records.push((
            0,
            mft_record(
                0x01,
                1,
                &[non_resident(
                    0x80,
                    "",
                    &run(mft_clusters, NTFS_MFT_LCN),
                    (NTFS_MFT_RECORDS * NTFS_RECORD) as u64,
                )],
            ),
        ));
        let mut volume_info = vec![0u8; 12];
        volume_info[8] = 3;
        volume_info[9] = 1;
        let flags: u16 = if self.dirty { 0x0001 } else { 0 };
        volume_info[10..12].copy_from_slice(&flags.to_le_bytes());
        records.push((3, mft_record(0x01, 3, &[resident(0x70, "", &volume_info)])));

        let mut entries = Vec::new();
        if let Some(header) = &self.hiberfil {
            let name = file_name(5, &self.hiberfil_name);
            let data = if self.resident_hiberfil {
                resident(0x80, "", header)
            } else {
                let start = NTFS_HIBERFIL_LCN * NTFS_CLUSTER;
                img[start..start + header.len()].copy_from_slice(header);
                non_resident(
                    0x80,
                    "",
                    &run(2, NTFS_HIBERFIL_LCN),
                    2 * NTFS_CLUSTER as u64,
                )
            };
            records.push((6, mft_record(0x01, 1, &[resident(0x30, "", &name), data])));
            entries.push(index_entry(6 | 1 << 48, &name));
        }
        if self.windows_dir {
            let name = file_name(5, "Windows");
            records.push((7, mft_record(0x03, 1, &[resident(0x30, "", &name)])));
            entries.push(index_entry(7 | 1 << 48, &name));
        }

        let mut root_attrs = Vec::new();
        if self.index_in_block {
            let mut block = vec![0u8; NTFS_CLUSTER];
            block[0..4].copy_from_slice(b"INDX");
            block[4..6].copy_from_slice(&0x28u16.to_le_bytes());
            block[6..8].copy_from_slice(&9u16.to_le_bytes());
            let node = index_node(&entries, 0x28, (NTFS_CLUSTER - 0x18) as u32, 0, None);
            block[0x18..0x18 + node.len()].copy_from_slice(&node);
            fixup(&mut block, 0x28);
            let start = NTFS_INDEX_LCN * NTFS_CLUSTER;
            img[start..start + NTFS_CLUSTER].copy_from_slice(&block);
            root_attrs.push(resident(0x90, "$I30", &index_root(&[], Some(0))));
            root_attrs.push(non_resident(
                0xA0,
                "$I30",
                &run(1, NTFS_INDEX_LCN),
                NTFS_CLUSTER as u64,
            ));
        } else {
            root_attrs.push(resident(0x90, "$I30", &index_root(&entries, None)));
        }
        records.push((5, mft_record(0x03, 5, &root_attrs)));

        let mft = NTFS_MFT_LCN * NTFS_CLUSTER;
        for (number, record) in records {
            let at = mft + number * NTFS_RECORD;
            img[at..at + NTFS_RECORD].copy_from_slice(&record);
        }
        img
    }
}

/// One data run of `clusters` clusters at `lcn`, then the end marker.
fn run(clusters: usize, lcn: usize) -> Vec<u8> {
    vec![0x11, clusters as u8, lcn as u8, 0]
}

fn mft_record(flags: u16, sequence: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut rec = vec![0u8; NTFS_RECORD];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&0x30u16.to_le_bytes());
    rec[6..8].copy_from_slice(&3u16.to_le_bytes());
    rec[16..18].copy_from_slice(&sequence.to_le_bytes());
    rec[18..20].copy_from_slice(&1u16.to_le_bytes());
    rec[20..22].copy_from_slice(&0x38u16.to_le_bytes());
    rec[22..24].copy_from_slice(&flags.to_le_bytes());
    let mut pos = 0x38;
    for attr in attrs {
        rec[pos..pos + attr.len()].copy_from_slice(attr);
        pos += attr.len();
    }
    rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    pos += 8;
    rec[24..28].copy_from_slice(&(pos as u32).to_le_bytes());
    rec[28..32].copy_from_slice(&(NTFS_RECORD as u32).to_le_bytes());
    fixup(&mut rec, 0x30);
    rec
}

/// Writes the update sequence array the way NTFS does before writing a record.
fn fixup(buf: &mut [u8], usa_offset: usize) {
    let usn = [0x07, 0x00];
    buf[usa_offset..usa_offset + 2].copy_from_slice(&usn);
    for i in 0..buf.len() / 512 {
        let end = (i + 1) * 512 - 2;
        let saved = [buf[end], buf[end + 1]];
        let at = usa_offset + 2 + i * 2;
        buf[at..at + 2].copy_from_slice(&saved);
        buf[end..end + 2].copy_from_slice(&usn);
    }
}

fn utf16(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn align8(n: usize) -> usize {
    n.div_ceil(8) * 8
}

fn resident(ty: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let name = utf16(name);
    let value_at = align8(24 + name.len());
    let mut attr = vec![0u8; align8(value_at + value.len())];
    attr[0..4].copy_from_slice(&ty.to_le_bytes());
    let len = attr.len() as u32;
    attr[4..8].copy_from_slice(&len.to_le_bytes());
    attr[9] = (name.len() / 2) as u8;
    attr[10..12].copy_from_slice(&24u16.to_le_bytes());
    attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&(value_at as u16).to_le_bytes());
    attr[24..24 + name.len()].copy_from_slice(&name);
    attr[value_at..value_at + value.len()].copy_from_slice(value);
    attr
}

fn non_resident(ty: u32, name: &str, runs: &[u8], size: u64) -> Vec<u8> {
    let name = utf16(name);
    let runs_at = align8(64 + name.len());
    let mut attr = vec![0u8; align8(runs_at + runs.len())];
    attr[0..4].copy_from_slice(&ty.to_le_bytes());
    let len = attr.len() as u32;
    attr[4..8].copy_from_slice(&len.to_le_bytes());
    attr[8] = 1;
    attr[9] = (name.len() / 2) as u8;
    attr[10..12].copy_from_slice(&64u16.to_le_bytes());
    let last_vcn = size.div_ceil(NTFS_CLUSTER as u64) - 1;
    attr[24..32].copy_from_slice(&last_vcn.to_le_bytes());
    attr[32..34].copy_from_slice(&(runs_at as u16).to_le_bytes());
    let allocated = (last_vcn + 1) * NTFS_CLUSTER as u64;
    attr[40..48].copy_from_slice(&allocated.to_le_bytes());
    attr[48..56].copy_from_slice(&size.to_le_bytes());
    attr[56..64].copy_from_slice(&size.to_le_bytes());
    attr[64..64 + name.len()].copy_from_slice(&name);
    attr[runs_at..runs_at + runs.len()].copy_from_slice(runs);
    attr
}

/// A `$FILE_NAME` value for `name` in directory record `parent`.
fn file_name(parent: u64, name: &str) -> Vec<u8> {
    let name16 = utf16(name);
    let mut value = vec![0u8; 66 + name16.len()];
    value[0..8].copy_from_slice(&(parent | 5 << 48).to_le_bytes());
    value[64] = (name16.len() / 2) as u8;
    value[65] = 1; // Win32 namespace
    value[66..].copy_from_slice(&name16);
    value
}

fn index_entry(reference: u64, key: &[u8]) -> Vec<u8> {
    let mut entry = vec![0u8; align8(16 + key.len())];
    entry[0..8].copy_from_slice(&reference.to_le_bytes());
    let len = entry.len() as u16;
    entry[8..10].copy_from_slice(&len.to_le_bytes());
    entry[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
    entry[16..16 + key.len()].copy_from_slice(key);
    entry
}

/// An index node header followed by `entries` and the closing entry, which
/// points at index block `child` when the entries live in a block.
fn index_node(
    entries: &[Vec<u8>],
    entries_at: u32,
    allocated: u32,
    flags: u8,
    child: Option<u64>,
) -> Vec<u8> {
    let mut node = vec![0u8; entries_at as usize];
    for entry in entries {
        node.extend_from_slice(entry);
    }
    let mut last = vec![0u8; if child.is_some() { 24 } else { 16 }];
    let len = last.len() as u16;
    last[8..10].copy_from_slice(&len.to_le_bytes());
    last[12..14].copy_from_slice(&(0x02 | u16::from(child.is_some())).to_le_bytes());
    if let Some(vcn) = child {
        last[16..24].copy_from_slice(&vcn.to_le_bytes());
    }
    node.extend_from_slice(&last);
    let used = node.len() as u32;
    node[0..4].copy_from_slice(&entries_at.to_le_bytes());
    node[4..8].copy_from_slice(&used.to_le_bytes());
    node[8..12].copy_from_slice(&allocated.max(used).to_le_bytes());
    node[12] = flags;
    node
}

fn index_root(entries: &[Vec<u8>], child: Option<u64>) -> Vec<u8> {
    let mut value = vec![0u8; 16];
    value[0..4].copy_from_slice(&0x30u32.to_le_bytes());
    value[4..8].copy_from_slice(&1u32.to_le_bytes());
    value[8..12].copy_from_slice(&(NTFS_CLUSTER as u32).to_le_bytes());
    value[12] = 1;
    let flags = u8::from(child.is_some());
    value.extend_from_slice(&index_node(entries, 16, 0, flags, child));
    value
}

/// Whether the named external tools are installed. With
/// `WADA_REQUIRE_IMAGE_TOOLS=1` a missing tool fails the test instead.
#[cfg(unix)]
pub fn have_tools(test: &str, names: &[&str]) -> bool {
    let dirs = std::env::var("PATH").unwrap_or_default();
    let missing: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| {
            !dirs
                .split(':')
                .chain(["/sbin", "/usr/sbin"])
                .any(|dir| std::path::Path::new(dir).join(name).is_file())
        })
        .collect();
    if missing.is_empty() {
        return true;
    }
    let missing = missing.join(", ");
    assert!(
        std::env::var("WADA_REQUIRE_IMAGE_TOOLS").as_deref() != Ok("1"),
        "required image tools missing: {missing}"
    );
    eprintln!("Skipping {test}, missing: {missing}");
    false
}

/// A FAT32 volume made by mkfs.vfat and filled by mtools: a writer that shares
/// no code with Wada's reader. `None` when the tools are missing.
#[cfg(unix)]
pub fn fat_volume(
    dir: &std::path::Path,
    mib: u64,
    sector: u64,
    volume_id: u32,
    files: &[(&str, &[u8])],
) -> Option<std::path::PathBuf> {
    fat_volume_with(dir, mib << 20, sector, volume_id, &[], files)
}

/// [`fat_volume`] of any byte length, with extra mkfs.vfat arguments.
#[cfg(unix)]
pub fn fat_volume_with(
    dir: &std::path::Path,
    bytes: u64,
    sector: u64,
    volume_id: u32,
    mkfs_args: &[&str],
    files: &[(&str, &[u8])],
) -> Option<std::path::PathBuf> {
    use std::process::Command;

    if !have_tools("FAT volume tests", &["mkfs.vfat", "mmd", "mcopy"]) {
        return None;
    }
    let run = |command: &mut Command| {
        let out = command.output().expect("start tool");
        assert!(
            out.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let image = dir.join(format!("fat-{sector}-{volume_id:08x}.img"));
    let file = std::fs::File::create_new(&image).expect("new image");
    file.set_len(bytes).expect("size image");
    run(Command::new("mkfs.vfat")
        .args(["-F", "32", "-S", &sector.to_string()])
        .args(mkfs_args)
        .arg("-i")
        .arg(format!("{volume_id:08X}"))
        .arg(&image));
    let mut made = std::collections::HashSet::new();
    for (path, bytes) in files {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        for depth in 1..parts.len() {
            let parent = format!("::/{}", parts[..depth].join("/"));
            if made.insert(parent.clone()) {
                run(Command::new("mmd")
                    .env("MTOOLS_SKIP_CHECK", "1")
                    .arg("-i")
                    .arg(&image)
                    .arg(parent));
            }
        }
        let source = dir.join("source");
        std::fs::write(&source, bytes).expect("write source");
        run(Command::new("mcopy")
            .env("MTOOLS_SKIP_CHECK", "1")
            .arg("-i")
            .arg(&image)
            .arg(&source)
            .arg(format!("::/{}", parts.join("/"))));
    }
    Some(image)
}
