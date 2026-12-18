//! Reads a Windows BCD store (a registry hive) read-only and checks that every
//! device it names resolves inside the disk the VM sees.
//!
//! The private ESP replaces the real ESP with a new partition GUID while the
//! Windows partition and the disk keep theirs. A BCD copied from the real ESP
//! can still name the real ESP, another disk or another installation, so the
//! VM may only boot when the boot manager's device is the private ESP, the
//! default loader's `device` and `osdevice` are the Windows partition, and no
//! device element anywhere in the store points outside the projected disk.
//!
//! The device element layout follows the boot library's device descriptor as
//! described by Geoff Chappell (BOOT_ENVIRONMENT_DEVICE) and phnt's ntbcd.h,
//! and was checked against stores that Windows' bcdboot and bcdedit wrote in
//! the bcd-fixtures CI job (`tests/fixtures/bcd`). Forms not seen there are
//! reported as unresolved, never guessed.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::ops::Range;

use thiserror::Error;

use crate::guid::Guid;

#[cfg(any(test, feature = "claimed-fixture"))]
#[allow(
    dead_code,
    reason = "the CI service only needs the synthetic GPT store"
)]
pub(crate) mod fixture;
#[cfg(feature = "claimed-fixture")]
pub fn fixture_store(disk: Guid, esp: Guid, windows: Guid) -> Vec<u8> {
    fixture::store(&fixture::windows(disk, esp, windows))
}
pub mod hive;

use hive::{HiveError, Key};

/// `{bootmgr}`, the Windows Boot Manager object.
pub const BOOTMGR: Guid = Guid::from_fields(
    0x9dea862c,
    0x5cdd,
    0x4e70,
    [0xac, 0xc1, 0xf3, 0x2b, 0x34, 0x4d, 0x47, 0x95],
);

/// Element types the check reads (BcdLibraryDevice_ApplicationDevice and so on).
pub mod elements {
    pub const APPLICATION_DEVICE: u32 = 0x1100_0001;
    pub const OS_DEVICE: u32 = 0x2100_0001;
    pub const DEFAULT_OBJECT: u32 = 0x2300_0003;
}

/// Object type of a Windows OS loader (application, osloader).
pub const OS_LOADER: u32 = 0x1020_0003;

pub(crate) const REG_SZ: u32 = 1;
pub(crate) const REG_BINARY: u32 = 3;
pub(crate) const REG_DWORD: u32 = 4;
/// Format nibble of an element type that holds a device.
const FORMAT_DEVICE: u32 = 1;
const MAX_NESTING: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BcdError {
    #[error(transparent)]
    Hive(#[from] HiveError),
    #[error("the BCD store is malformed: {0}")]
    Malformed(String),
}

/// What a device element names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Device {
    /// A partition on a GPT disk, by the disk's and the partition's GUIDs.
    GptPartition { disk: Guid, partition: Guid },
    /// A partition on an MBR disk, by disk signature and byte offset.
    MbrPartition { signature: u32, offset: u64 },
    /// `boot`: whatever device the boot manager itself was loaded from.
    Boot,
    /// A file used as a device, such as a ramdisk image or a VHD, on `parent`.
    File {
        kind: FileKind,
        path: String,
        parent: Box<Device>,
    },
    /// A partition inside a virtual disk file (bcdedit's `vhd=`), backed by
    /// a file device.
    VirtualDiskPartition { backing: Box<Device> },
    /// `locate`: the boot manager searches every device for a path.
    Locate,
    /// A form Wada does not decode; it is refused, never guessed.
    Unknown(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Ramdisk,
    VirtualDisk,
    File,
}

impl fmt::Display for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Device::GptPartition { disk, partition } => {
                write!(f, "GPT partition {partition} on disk {disk}")
            }
            Device::MbrPartition { signature, offset } => {
                write!(f, "MBR partition at byte {offset} on disk {signature:08x}")
            }
            Device::Boot => f.write_str("the boot device"),
            Device::File { kind, path, parent } => write!(f, "{kind:?} {path} on {parent}"),
            Device::VirtualDiskPartition { backing } => {
                write!(f, "a partition inside the virtual disk {backing}")
            }
            Device::Locate => f.write_str("a located device"),
            Device::Unknown(what) => write!(f, "an unknown device ({what})"),
        }
    }
}

/// One element of an object, as stored.
#[derive(Debug, Clone)]
pub struct Element {
    pub kind: u32,
    /// Registry value type of the data.
    pub value_type: u32,
    pub data: Vec<u8>,
    /// Where `data` lies in the hive file.
    at: Vec<Range<usize>>,
}

impl Element {
    /// Whether the element's type says it holds a device.
    pub fn is_device(&self) -> bool {
        (self.kind >> 24) & 0xF == FORMAT_DEVICE
    }

    /// What a device element names; [`Device::Unknown`] for anything else.
    pub fn device(&self) -> Device {
        if !self.is_device() || self.value_type != REG_BINARY {
            return Device::Unknown(format!(
                "element {:08x} stored as registry type {}",
                self.kind, self.value_type
            ));
        }
        decode_device(&self.data).device
    }

    /// An object element (format 3) is a GUID in braces.
    pub fn object(&self) -> Option<Guid> {
        if self.value_type != REG_SZ {
            return None;
        }
        let text = utf16_string(&self.data)?;
        parse_guid(&text)
    }
}

#[derive(Debug, Clone)]
pub struct Object {
    pub id: Guid,
    /// `Description\Type`: what kind of object this is, such as [`OS_LOADER`].
    pub kind: Option<u32>,
    pub elements: BTreeMap<u32, Element>,
}

/// The objects of a BCD store, in the hive's order.
#[derive(Debug, Clone)]
pub struct Store {
    pub objects: Vec<Object>,
}

impl Store {
    pub fn read(bytes: &[u8]) -> Result<Store, BcdError> {
        let root = hive::read(bytes)?;
        ascii_names(&root)?;
        let objects_key =
            only_subkey(&root, "Objects")?.ok_or_else(|| malformed("no Objects key"))?;
        let mut objects = Vec::new();
        let mut seen = HashSet::new();
        for key in &objects_key.subkeys {
            let id = parse_guid(&key.name)
                .ok_or_else(|| malformed(format!("object key {:?} is not a GUID", key.name)))?;
            let kind = match only_subkey(key, "Description")? {
                Some(d) => match d.value("Type") {
                    Some(v) if v.kind == REG_DWORD && v.data.len() == 4 => {
                        Some(u32::from_le_bytes(v.data[..4].try_into().expect("4 bytes")))
                    }
                    Some(_) => return Err(malformed(format!("object {id} has a bad type"))),
                    None => None,
                },
                None => None,
            };
            let mut elements = BTreeMap::new();
            if let Some(list) = only_subkey(key, "Elements")? {
                for e in &list.subkeys {
                    let kind = parse_hex(&e.name).ok_or_else(|| {
                        malformed(format!("element {:?} of {id} is not a type", e.name))
                    })?;
                    let mut values = e
                        .values
                        .iter()
                        .filter(|v| v.name.eq_ignore_ascii_case("Element"));
                    let (Some(value), None) = (values.next(), values.next()) else {
                        return Err(malformed(format!(
                            "element {kind:08x} of {id} needs exactly one Element value"
                        )));
                    };
                    let element = Element {
                        kind,
                        value_type: value.kind,
                        data: value.data.clone(),
                        at: value.at.clone(),
                    };
                    if elements.insert(kind, element).is_some() {
                        return Err(malformed(format!("element {kind:08x} of {id} is repeated")));
                    }
                }
            }
            if !seen.insert(id) {
                return Err(malformed(format!("object {id} is repeated")));
            }
            objects.push(Object { id, kind, elements });
        }
        Ok(Store { objects })
    }

    pub fn object(&self, id: &Guid) -> Option<&Object> {
        self.objects.iter().find(|o| o.id == *id)
    }

    /// Every device element in the store, with its object.
    pub fn devices(&self) -> impl Iterator<Item = (&Object, &Element)> {
        self.objects.iter().flat_map(|o| {
            o.elements
                .values()
                .filter(|e| e.is_device())
                .map(move |e| (o, e))
        })
    }
}

/// BCD names are ASCII. Other names could match one Wada looks up under
/// Windows' Unicode case rules but not under ASCII ones, so they are refused.
fn ascii_names(key: &Key) -> Result<(), BcdError> {
    if !key.name.is_ascii() || key.values.iter().any(|v| !v.name.is_ascii()) {
        return Err(malformed(format!("non-ASCII name in {:?}", key.name)));
    }
    key.subkeys.iter().try_for_each(ascii_names)
}

fn malformed(reason: impl Into<String>) -> BcdError {
    BcdError::Malformed(reason.into())
}

/// The subkey named `name`, refusing two that differ only in case: which one
/// Windows would use is not something to guess.
fn only_subkey<'k>(key: &'k Key, name: &str) -> Result<Option<&'k Key>, BcdError> {
    let mut found = key
        .subkeys
        .iter()
        .filter(|k| k.name.eq_ignore_ascii_case(name));
    match (found.next(), found.next()) {
        (first, None) => Ok(first),
        _ => Err(malformed(format!("{name} appears twice in {}", key.name))),
    }
}

fn parse_hex(name: &str) -> Option<u32> {
    (name.len() == 8 && name.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u32::from_str_radix(name, 16).ok())
        .flatten()
}

/// Parses `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`, in any case.
pub fn parse_guid(text: &str) -> Option<Guid> {
    let inner = text.strip_prefix('{')?.strip_suffix('}')?;
    let groups: Vec<&str> = inner.split('-').collect();
    let lengths = [8, 4, 4, 4, 12];
    if groups.len() != 5
        || groups
            .iter()
            .zip(lengths)
            .any(|(g, n)| g.len() != n || !g.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let a = u32::from_str_radix(groups[0], 16).ok()?;
    let b = u16::from_str_radix(groups[1], 16).ok()?;
    let c = u16::from_str_radix(groups[2], 16).ok()?;
    let tail = format!("{}{}", groups[3], groups[4]);
    let mut d = [0u8; 8];
    for (i, byte) in d.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&tail[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(Guid::from_fields(a, b, c, d))
}

/// A NUL-terminated (or unterminated) UTF-16LE string.
fn utf16_string(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let (units, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = units
        .iter()
        .map(|u| u16::from_le_bytes(*u))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16(&units).ok()
}

fn guid_at(b: &[u8], at: usize) -> Option<Guid> {
    Some(Guid::from_bytes(b.get(at..at + 16)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// A decoded device and where in the element's data each GPT partition GUID
/// lies, for [`repoint_partition`].
struct Decoded {
    device: Device,
    partitions: Vec<usize>,
}

fn unknown(what: impl Into<String>) -> Decoded {
    Decoded {
        device: Device::Unknown(what.into()),
        partitions: Vec::new(),
    }
}

// Device descriptor types (the boot library's DEVICE_TYPE).
const DEVICE_BLOCK_IO: u32 = 0;
const DEVICE_BOOT: u32 = 5;
const DEVICE_PARTITION: u32 = 6;
const DEVICE_LOCATE: u32 = 8;
// What a block I/O identifier names.
const BLOCK_IO_HARD_DISK: u32 = 0;
const BLOCK_IO_RAMDISK: u32 = 3;
const BLOCK_IO_FILE: u32 = 5;
const BLOCK_IO_VIRTUAL_DISK: u32 = 6;
// The boot library's partition styles, which differ from IOCTL_DISK's.
const STYLE_GPT: u32 = 0;
const STYLE_MBR: u32 = 1;
/// Type, flags, size and a reserved dword.
const HEADER: usize = 16;
/// A block I/O type, partition style and 16-byte disk signature.
const DISK_ID: usize = 24;
/// Version, length and type of a FILE_PATH, before its device and path.
const FILE_PATH_HEADER: usize = 12;
const FILE_PATH_VERSION: u32 = 1;
const FILE_PATH_BOOT_ENVIRONMENT: u32 = 5;

/// Decodes a device element: a 16-byte additional options GUID (such as the
/// ramdisk options object) followed by one device descriptor that fills the
/// rest exactly.
fn decode_device(data: &[u8]) -> Decoded {
    let mut partitions = Vec::new();
    let result = if data.len() < 16 {
        Err("shorter than its options GUID".to_string())
    } else {
        descriptor(data, 16, data.len(), 0, &mut partitions)
    };
    match result {
        Ok(device) => Decoded { device, partitions },
        Err(reason) => unknown(reason),
    }
}

/// The descriptor at `at`, which must end exactly at `end`.
fn descriptor(
    b: &[u8],
    at: usize,
    end: usize,
    depth: usize,
    partitions: &mut Vec<usize>,
) -> Result<Device, String> {
    if depth > MAX_NESTING {
        return Err("devices nested too deeply".into());
    }
    let kind = u32_at(b, at).ok_or("truncated device header")?;
    let size = u32_at(b, at + 8).ok_or("truncated device header")? as usize;
    if size < HEADER || at.checked_add(size) != Some(end) || end > b.len() {
        return Err(format!("device size {size} does not fit its data"));
    }
    let body = at + HEADER;
    match kind {
        DEVICE_BOOT => {
            zeros(b, body, end)?;
            Ok(Device::Boot)
        }
        DEVICE_LOCATE => Ok(Device::Locate),
        DEVICE_PARTITION => {
            let id = body;
            if id + 16 > end {
                return Err("truncated partition identifier".into());
            }
            match block_io(b, id + 16, end, depth, partitions)? {
                BlockIo::HardDisk(Disk::Gpt(disk)) => {
                    partitions.push(id);
                    Ok(Device::GptPartition {
                        disk,
                        partition: guid_at(b, id).expect("bounded"),
                    })
                }
                BlockIo::HardDisk(Disk::Mbr(signature)) => {
                    zeros(b, id + 8, id + 16)?;
                    Ok(Device::MbrPartition {
                        signature,
                        offset: u64_at(b, id).expect("bounded"),
                    })
                }
                BlockIo::VirtualDisk(backing) => Ok(Device::VirtualDiskPartition {
                    backing: Box::new(backing),
                }),
                BlockIo::File(_) | BlockIo::Ramdisk(_) => {
                    Err("a partition of a file or ramdisk".into())
                }
            }
        }
        DEVICE_BLOCK_IO => match block_io(b, body, end, depth, partitions)? {
            BlockIo::File((path, parent)) => Ok(Device::File {
                kind: FileKind::File,
                path,
                parent: Box::new(parent),
            }),
            BlockIo::Ramdisk((path, parent)) => Ok(Device::File {
                kind: FileKind::Ramdisk,
                path,
                parent: Box::new(parent),
            }),
            BlockIo::HardDisk(_) | BlockIo::VirtualDisk(_) => Err("a whole disk".into()),
        },
        other => Err(format!("device type {other}")),
    }
}

enum Disk {
    Gpt(Guid),
    Mbr(u32),
}

enum BlockIo {
    HardDisk(Disk),
    /// A virtual disk and the file device that backs it.
    VirtualDisk(Device),
    Ramdisk((String, Device)),
    File((String, Device)),
}

fn block_io(
    b: &[u8],
    at: usize,
    end: usize,
    depth: usize,
    partitions: &mut Vec<usize>,
) -> Result<BlockIo, String> {
    let kind = u32_at(b, at).ok_or("truncated block I/O identifier")?;
    match kind {
        BLOCK_IO_HARD_DISK | BLOCK_IO_VIRTUAL_DISK => {
            if at + DISK_ID > end {
                return Err("truncated disk identifier".into());
            }
            let disk = match u32_at(b, at + 4).expect("bounded") {
                STYLE_GPT => Disk::Gpt(guid_at(b, at + 8).expect("bounded")),
                STYLE_MBR => {
                    zeros(b, at + 12, at + DISK_ID)?;
                    Disk::Mbr(u32_at(b, at + 8).expect("bounded"))
                }
                style => return Err(format!("partition style {style}")),
            };
            if kind == BLOCK_IO_HARD_DISK {
                zeros(b, at + DISK_ID, end)?;
                return Ok(BlockIo::HardDisk(disk));
            }
            // bcdedit's vhd=: the disk inside a file, described by a whole
            // device descriptor of its own.
            let backing = descriptor(b, at + DISK_ID, end, depth + 1, partitions)?;
            Ok(BlockIo::VirtualDisk(backing))
        }
        BLOCK_IO_FILE => Ok(BlockIo::File(file_path(b, at + 4, end, depth, partitions)?)),
        BLOCK_IO_RAMDISK => {
            // Image base, image size and image offset, unaligned.
            let path = at + 4 + 20;
            if path > end {
                return Err("truncated ramdisk".into());
            }
            Ok(BlockIo::Ramdisk(file_path(
                b, path, end, depth, partitions,
            )?))
        }
        other => Err(format!("block I/O type {other}")),
    }
}

/// A FILE_PATH in its boot environment form: a parent device descriptor
/// followed by a NUL-terminated UTF-16 path.
fn file_path(
    b: &[u8],
    at: usize,
    end: usize,
    depth: usize,
    partitions: &mut Vec<usize>,
) -> Result<(String, Device), String> {
    let header = (u32_at(b, at), u32_at(b, at + 4), u32_at(b, at + 8));
    let (Some(FILE_PATH_VERSION), Some(length), Some(FILE_PATH_BOOT_ENVIRONMENT)) = header else {
        return Err("not a boot environment file path".into());
    };
    if at.checked_add(length as usize) != Some(end) {
        return Err("file path length does not fit its data".into());
    }
    let parent_at = at + FILE_PATH_HEADER;
    let parent_size = u32_at(b, parent_at + 8).ok_or("truncated parent device")? as usize;
    let parent_end = parent_at
        .checked_add(parent_size)
        .filter(|&e| e <= end)
        .ok_or("parent device larger than its file path")?;
    let parent = descriptor(b, parent_at, parent_end, depth + 1, partitions)?;
    let path = &b[parent_end..end];
    let text = utf16_string(path).ok_or("path is not UTF-16")?;
    // Nothing may follow the terminating NUL.
    zeros(b, parent_end + 2 * text.encode_utf16().count(), end)?;
    if !path.ends_with(&[0, 0]) {
        return Err("path is not terminated".into());
    }
    Ok((text, parent))
}

fn zeros(b: &[u8], from: usize, to: usize) -> Result<(), String> {
    match b.get(from..to) {
        Some(rest) if rest.iter().all(|&x| x == 0) => Ok(()),
        _ => Err("unexpected bytes in a device".into()),
    }
}

/// Which identity a required element must name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    PrivateEsp,
    WindowsPartition,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Role::PrivateEsp => "the private ESP",
            Role::WindowsPartition => "the Windows partition",
        })
    }
}

/// Why a device does not resolve inside the projected disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    OtherDisk,
    /// A partition of this disk that the VM does not see, such as the real ESP.
    OtherPartition,
    Mbr,
    /// A partition inside a virtual disk file (`vhd=`).
    VirtualDisk,
    /// `locate`, or a form Wada does not decode.
    Unresolved,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Problem::OtherDisk => "another disk",
            Problem::OtherPartition => "a partition the VM does not see",
            Problem::Mbr => "an MBR disk, which Wada does not boot",
            Problem::VirtualDisk => "a virtual disk file, which Wada does not boot",
            Problem::Unresolved => "a device Wada cannot resolve",
        })
    }
}

/// The identities the projected disk gives the VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    /// The disk's GUID, which the projection keeps.
    pub disk: Guid,
    /// The private ESP's new partition GUID.
    pub esp: Guid,
    /// The Windows system partition's GUID.
    pub system: Guid,
    /// Other partitions the VM sees, such as a recovery partition.
    pub visible: Vec<Guid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BcdRejection {
    #[error(transparent)]
    Store(#[from] BcdError),
    #[error("the BCD store has no {0}")]
    Missing(&'static str),
    #[error("BCD object {object} element {element:08x} names {found}, not {expected}")]
    Wrong {
        object: Guid,
        element: u32,
        found: Device,
        expected: Role,
    },
    #[error("BCD object {object} element {element:08x} names {found}: {problem}")]
    Outside {
        object: Guid,
        element: u32,
        found: Device,
        problem: Problem,
    },
}

impl Expected {
    fn resolve(&self, device: &Device) -> Result<(), Problem> {
        match device {
            Device::GptPartition { disk, partition } => {
                if *disk != self.disk {
                    Err(Problem::OtherDisk)
                } else if *partition == self.esp
                    || *partition == self.system
                    || self.visible.contains(partition)
                {
                    Ok(())
                } else {
                    Err(Problem::OtherPartition)
                }
            }
            // The device the boot manager itself was loaded from: in the VM,
            // the private ESP.
            Device::Boot => Ok(()),
            Device::File { parent, .. } => self.resolve(parent),
            Device::MbrPartition { .. } => Err(Problem::Mbr),
            Device::VirtualDiskPartition { .. } => Err(Problem::VirtualDisk),
            Device::Locate | Device::Unknown(_) => Err(Problem::Unresolved),
        }
    }

    fn partition(&self, role: Role) -> Device {
        Device::GptPartition {
            disk: self.disk,
            partition: match role {
                Role::PrivateEsp => self.esp,
                Role::WindowsPartition => self.system,
            },
        }
    }
}

/// Checks a BCD store's bytes: the boot manager's device must be the private
/// ESP, the default loader's `device` and `osdevice` the Windows partition,
/// and every device element of every object must resolve inside the
/// projected disk.
pub fn check(bytes: &[u8], expected: &Expected) -> Result<Store, BcdRejection> {
    let store = Store::read(bytes)?;
    let require = |object: &Object, element: u32, role: Role, what| {
        let e = object
            .elements
            .get(&element)
            .ok_or(BcdRejection::Missing(what))?;
        let found = e.device();
        if found != expected.partition(role) {
            return Err(BcdRejection::Wrong {
                object: object.id,
                element,
                found,
                expected: role,
            });
        }
        Ok(())
    };

    let bootmgr = store
        .object(&BOOTMGR)
        .ok_or(BcdRejection::Missing("boot manager object"))?;
    require(
        bootmgr,
        elements::APPLICATION_DEVICE,
        Role::PrivateEsp,
        "boot manager device",
    )?;
    let default = bootmgr
        .elements
        .get(&elements::DEFAULT_OBJECT)
        .and_then(Element::object)
        .ok_or(BcdRejection::Missing("default loader"))?;
    let loader = store
        .object(&default)
        .filter(|o| o.kind == Some(OS_LOADER))
        .ok_or(BcdRejection::Missing("default Windows loader object"))?;
    require(
        loader,
        elements::APPLICATION_DEVICE,
        Role::WindowsPartition,
        "loader device",
    )?;
    require(
        loader,
        elements::OS_DEVICE,
        Role::WindowsPartition,
        "loader osdevice",
    )?;

    for (object, element) in store.devices() {
        let found = element.device();
        if let Err(problem) = expected.resolve(&found) {
            return Err(BcdRejection::Outside {
                object: object.id,
                element: element.kind,
                found,
                problem,
            });
        }
    }
    Ok(store)
}

/// Replaces partition GUID `from` with `to` wherever a device element names a
/// GPT partition (including the parents of ramdisks and files), in place.
/// Same length, so the hive keeps its layout; the base block does not change.
/// Returns how many references changed.
pub fn repoint_partition(bytes: &mut [u8], from: Guid, to: Guid) -> Result<usize, BcdError> {
    let store = Store::read(bytes)?;
    let mut changed = 0;
    for (_, element) in store.devices() {
        if element.value_type != REG_BINARY {
            continue;
        }
        for at in decode_device(&element.data).partitions {
            if element.data[at..at + 16] != from.as_bytes()[..] {
                continue;
            }
            for (i, byte) in to.as_bytes().iter().enumerate() {
                bytes[file_position(&element.at, at + i)] = *byte;
            }
            changed += 1;
        }
    }
    Ok(changed)
}

/// Where byte `index` of a value's data lies in the hive file.
fn file_position(ranges: &[Range<usize>], mut index: usize) -> usize {
    for range in ranges {
        if index < range.len() {
            return range.start + index;
        }
        index -= range.len();
    }
    unreachable!("index within the value's data")
}

#[cfg(test)]
mod tests;
