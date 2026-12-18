//! GUIDs as stored on disk by GPT (the first three fields are little-endian).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Guid([u8; 16]);

impl Guid {
    pub const ZERO: Guid = Guid([0; 16]);

    /// Builds a GUID from the fields of its usual text form,
    /// `AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE`, where `d` holds the last two groups.
    pub const fn from_fields(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
        let a = a.to_le_bytes();
        let b = b.to_le_bytes();
        let c = c.to_le_bytes();
        Guid([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5],
            d[6], d[7],
        ])
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Guid {
        Guid(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 16]
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for Guid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseGuidError;

impl fmt::Display for ParseGuidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a GUID such as 0FC63DAF-8483-4772-8E79-3D69D8477DE4")
    }
}

impl std::error::Error for ParseGuidError {}

/// The usual text form, in either case, optionally in braces as Windows
/// writes it. Nothing else is accepted.
impl FromStr for Guid {
    type Err = ParseGuidError;

    fn from_str(text: &str) -> Result<Guid, ParseGuidError> {
        let t = text
            .strip_prefix('{')
            .and_then(|t| t.strip_suffix('}'))
            .unwrap_or(text);
        let b = t.as_bytes();
        let hyphens = [8, 13, 18, 23];
        if b.len() != 36
            || (0..36).any(|i| hyphens.contains(&i) != (b[i] == b'-'))
            || !b.iter().all(|c| *c == b'-' || c.is_ascii_hexdigit())
        {
            return Err(ParseGuidError);
        }
        let hex: String = t.chars().filter(|c| *c != '-').collect();
        let byte = |i: usize| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        let mut d = [0u8; 8];
        for (i, v) in d.iter_mut().enumerate() {
            *v = byte(8 + i);
        }
        Ok(Guid::from_fields(
            u32::from_be_bytes([byte(0), byte(1), byte(2), byte(3)]),
            u16::from_be_bytes([byte(4), byte(5)]),
            u16::from_be_bytes([byte(6), byte(7)]),
            d,
        ))
    }
}

impl<'de> Deserialize<'de> for Guid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Guid, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Partition type GUIDs Wada cares about.
pub mod types {
    use super::Guid;

    pub const EFI_SYSTEM: Guid = Guid::from_fields(
        0xC12A7328,
        0xF81F,
        0x11D2,
        [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B],
    );
    pub const MICROSOFT_RESERVED: Guid = Guid::from_fields(
        0xE3C9E316,
        0x0B5C,
        0x4DB8,
        [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE],
    );
    pub const MICROSOFT_BASIC_DATA: Guid = Guid::from_fields(
        0xEBD0A0A2,
        0xB9E5,
        0x4433,
        [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7],
    );
    pub const WINDOWS_RECOVERY: Guid = Guid::from_fields(
        0xDE94BBA4,
        0x06D1,
        0x4D40,
        [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC],
    );
    pub const LINUX_FILESYSTEM: Guid = Guid::from_fields(
        0x0FC63DAF,
        0x8483,
        0x4772,
        [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4],
    );
    pub const LINUX_ROOT_X86_64: Guid = Guid::from_fields(
        0x4F68BCE3,
        0xE8CD,
        0x4DB1,
        [0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84, 0xB7, 0x09],
    );
    pub const LINUX_ROOT_ARM64: Guid = Guid::from_fields(
        0xB921B045,
        0x1DF0,
        0x41C3,
        [0xAF, 0x44, 0x4C, 0x6F, 0x28, 0x0D, 0x3F, 0xAE],
    );
    pub const LINUX_HOME: Guid = Guid::from_fields(
        0x933AC7E1,
        0x2EB4,
        0x4F13,
        [0xB8, 0x44, 0x0E, 0x14, 0xE2, 0xAE, 0xF9, 0x15],
    );
    pub const LINUX_SWAP: Guid = Guid::from_fields(
        0x0657FD6D,
        0xA4AB,
        0x43C4,
        [0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F],
    );
    pub const LINUX_LUKS: Guid = Guid::from_fields(
        0xCA7D7CCB,
        0x63ED,
        0x4C53,
        [0x86, 0x1C, 0x17, 0x42, 0x53, 0x60, 0x59, 0xCC],
    );
    pub const LINUX_XBOOTLDR: Guid = Guid::from_fields(
        0xBC13C2FF,
        0x59E6,
        0x4262,
        [0xA3, 0x52, 0xB2, 0x75, 0xFD, 0x6F, 0x71, 0x72],
    );

    /// A short human name for a partition type, if it is one Wada knows.
    pub fn name(guid: &Guid) -> Option<&'static str> {
        Some(match *guid {
            g if g == EFI_SYSTEM => "EFI system",
            g if g == MICROSOFT_RESERVED => "Microsoft reserved",
            g if g == MICROSOFT_BASIC_DATA => "Basic data",
            g if g == WINDOWS_RECOVERY => "Windows recovery",
            g if g == LINUX_FILESYSTEM => "Linux filesystem",
            g if g == LINUX_ROOT_X86_64 => "Linux root (x86-64)",
            g if g == LINUX_ROOT_ARM64 => "Linux root (arm64)",
            g if g == LINUX_HOME => "Linux home",
            g if g == LINUX_SWAP => "Linux swap",
            g if g == LINUX_LUKS => "Linux LUKS",
            g if g == LINUX_XBOOTLDR => "Linux extended boot",
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_what_it_prints_and_nothing_looser() {
        let esp = super::types::EFI_SYSTEM;
        assert_eq!(esp.to_string().parse::<super::Guid>(), Ok(esp));
        for text in [
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
            "{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}",
        ] {
            assert_eq!(text.parse::<super::Guid>(), Ok(esp), "{text}");
        }
        for text in [
            "",
            "C12A7328F81F11D2BA4B00A0C93EC93B",
            "{C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93",
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93BB",
            "C12A732-8F81F-11D2-BA4B-00A0C93EC93B",
            "C12A7328-F81F-11D2-BA4B-00A0C93EC9+B",
            "+12A7328-F81F-11D2-BA4B-00A0C93EC93B",
            " C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
        ] {
            assert!(text.parse::<super::Guid>().is_err(), "{text}");
        }
        let json = serde_json::to_string(&esp).unwrap();
        assert_eq!(serde_json::from_str::<super::Guid>(&json).unwrap(), esp);
    }

    use super::types;

    #[test]
    fn displays_in_standard_form() {
        assert_eq!(
            types::EFI_SYSTEM.to_string(),
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
        );
        // On disk, the first field is little-endian.
        assert_eq!(
            &types::EFI_SYSTEM.as_bytes()[..4],
            &[0x28, 0x73, 0x2A, 0xC1]
        );
    }
}
