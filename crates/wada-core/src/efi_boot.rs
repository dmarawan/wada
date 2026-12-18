//! The PC firmware's boot entries (UEFI `Boot####` load options), parsed
//! from the bytes the firmware stores (T50). Wada reads them to learn which
//! bootloader the PC starts natively from a shared ESP, so the VM can start
//! the same one. Pure parsing: every platform tests it.

use crate::guid::Guid;

/// `EFI_GLOBAL_VARIABLE`, the vendor GUID of `BootOrder` and `Boot####`.
pub const GLOBAL_VARIABLE: &str = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";

const LOAD_OPTION_ACTIVE: u32 = 1;
const MEDIA: u8 = 0x04;
const HARD_DRIVE: u8 = 0x01;
const FILE_PATH: u8 = 0x04;
const END: u8 = 0x7f;
const GPT: u8 = 0x02;
const GUID_SIGNATURE: u8 = 0x02;

/// One firmware boot entry, as far as Wada needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadOption {
    pub active: bool,
    pub description: String,
    /// The GPT partition GUID of the entry's hard drive node, if it has one.
    pub partition: Option<Guid>,
    /// The file the firmware starts, with `/` separators, from the root of
    /// that partition's filesystem.
    pub path: Option<String>,
}

/// The `BootOrder` variable: a list of 16-bit entry numbers.
pub fn parse_boot_order(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect()
}

/// The variable name of entry `number`: `Boot0001`.
pub fn boot_variable(number: u16) -> String {
    format!("Boot{number:04X}")
}

/// Parses an `EFI_LOAD_OPTION`. `None` if the bytes are not one.
pub fn parse_load_option(data: &[u8]) -> Option<LoadOption> {
    let attributes = u32::from_le_bytes(data.get(..4)?.try_into().ok()?);
    let list_len = usize::from(u16::from_le_bytes(data.get(4..6)?.try_into().ok()?));
    let mut description = Vec::new();
    let mut at = 6;
    loop {
        let unit = u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?);
        at += 2;
        if unit == 0 {
            break;
        }
        description.push(unit);
    }
    let list = data.get(at..at.checked_add(list_len)?)?;
    let (partition, path) = parse_device_path(list)?;
    Some(LoadOption {
        active: attributes & LOAD_OPTION_ACTIVE != 0,
        description: String::from_utf16_lossy(&description),
        partition,
        path,
    })
}

/// The first device path instance of a file path list: its GPT partition
/// and the file, from consecutive file path nodes joined.
fn parse_device_path(list: &[u8]) -> Option<(Option<Guid>, Option<String>)> {
    let mut partition = None;
    let mut path: Option<String> = None;
    let mut at = 0;
    loop {
        let header = list.get(at..at + 4)?;
        let (kind, sub) = (header[0], header[1]);
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if len < 4 {
            return None;
        }
        let node = list.get(at..at + len)?;
        // Only the first instance counts: an instance end stops too.
        if kind == END {
            break;
        }
        if kind == MEDIA
            && sub == HARD_DRIVE
            && len == 42
            && node[40] == GPT
            && node[41] == GUID_SIGNATURE
        {
            partition = Some(Guid::from_bytes(node[24..40].try_into().ok()?));
        } else if kind == MEDIA && sub == FILE_PATH {
            let units: Vec<u16> = node[4..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&u| u != 0)
                .collect();
            let piece = String::from_utf16(&units).ok()?;
            let joined = match path.take() {
                None => piece,
                Some(p) => format!(
                    "{}\\{}",
                    p.trim_end_matches('\\'),
                    piece.trim_start_matches('\\')
                ),
            };
            path = Some(joined);
        }
        at += len;
    }
    let path = path.map(|p| {
        let p = p.replace('\\', "/");
        if p.starts_with('/') {
            p
        } else {
            format!("/{p}")
        }
    });
    Some((partition, path))
}

/// The file the firmware starts natively from partition `esp`: the first
/// active entry in boot order that names it. Entries that only name a disk
/// (the firmware's own fallback entries) are skipped.
pub fn native_loader(options: &[LoadOption], esp: Guid) -> Option<&LoadOption> {
    options
        .iter()
        .find(|o| o.active && o.partition == Some(esp) && o.path.as_deref().is_some_and(is_efi))
}

fn is_efi(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 5 && b[b.len() - 4..].eq_ignore_ascii_case(b".efi")
}

#[cfg(test)]
mod tests;
