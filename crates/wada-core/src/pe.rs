//! Just enough of the PE format to read a section of a unified kernel
//! image, such as its built-in `.cmdline`. The image comes from the
//! guest's ESP: every offset is checked.

/// The bytes of the section `name` (at most 8 bytes, such as `.cmdline`),
/// as long as its virtual size says, or `None` when there is none.
pub fn section<'a>(image: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(image.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(image.get(at..at + 4)?.try_into().ok()?));
    if image.get(..2)? != b"MZ" || name.len() > 8 {
        return None;
    }
    let pe = u32_at(0x3c)? as usize;
    if image.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let sections = u16_at(pe + 6)? as usize;
    let optional = u16_at(pe + 20)? as usize;
    let table = pe + 24 + optional;
    let mut wanted = [0u8; 8];
    wanted[..name.len()].copy_from_slice(name.as_bytes());
    for i in 0..sections {
        let at = table + i * 40;
        if image.get(at..at + 8)? != wanted {
            continue;
        }
        let virtual_size = u32_at(at + 8)? as usize;
        let raw_size = u32_at(at + 16)? as usize;
        let raw = u32_at(at + 20)? as usize;
        let len = virtual_size.min(raw_size);
        return image.get(raw..raw.checked_add(len)?);
    }
    None
}

/// A unified kernel image's built-in command line.
pub fn uki_cmdline(image: &[u8]) -> Option<String> {
    let bytes = section(image, ".cmdline")?;
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A PE file with no code: headers and the given sections, each raw.
    pub(crate) fn image(sections: &[(&str, &[u8])]) -> Vec<u8> {
        let pe = 0x80;
        let optional = 0xf0;
        let table = pe + 24 + optional;
        let mut raw = (table + sections.len() * 40).next_multiple_of(0x200);
        let mut out = vec![0u8; raw];
        out[..2].copy_from_slice(b"MZ");
        out[0x3c..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        out[pe..pe + 4].copy_from_slice(b"PE\0\0");
        out[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        out[pe + 6..pe + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        out[pe + 20..pe + 22].copy_from_slice(&(optional as u16).to_le_bytes());
        for (i, (name, data)) in sections.iter().enumerate() {
            let at = table + i * 40;
            out[at..at + name.len()].copy_from_slice(name.as_bytes());
            let padded = data.len().next_multiple_of(0x200);
            out[at + 8..at + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
            out[at + 16..at + 20].copy_from_slice(&(padded as u32).to_le_bytes());
            out[at + 20..at + 24].copy_from_slice(&(raw as u32).to_le_bytes());
            let start = out.len();
            out.resize(start + padded, 0);
            out[start..start + data.len()].copy_from_slice(data);
            raw += padded;
        }
        out
    }

    #[test]
    fn reads_the_built_in_command_line() {
        let uki = image(&[
            (".osrel", b"ID=arch\n"),
            (".cmdline", b"root=/dev/mapper/root rw quiet\n\0"),
            (".linux", &[0x90; 1000]),
        ]);
        assert_eq!(
            uki_cmdline(&uki).as_deref(),
            Some("root=/dev/mapper/root rw quiet")
        );
        assert_eq!(section(&uki, ".linux"), Some(&[0x90u8; 1000][..]));
        assert_eq!(section(&uki, ".initrd"), None);
        assert_eq!(uki_cmdline(&image(&[(".linux", b"x")])), None);
        assert_eq!(uki_cmdline(&image(&[(".cmdline", b"\0\0")])), None);
    }

    #[test]
    fn refuses_broken_images() {
        let uki = image(&[(".cmdline", b"quiet")]);
        assert_eq!(uki_cmdline(b"MZ"), None);
        assert_eq!(uki_cmdline(&uki[..0x100]), None);
        let mut far = uki.clone();
        let table = 0x80 + 24 + 0xf0;
        far[table + 20..table + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(uki_cmdline(&far), None);
        let mut not_pe = uki;
        not_pe[0x80] = b'X';
        assert_eq!(uki_cmdline(&not_pe), None);
    }
}
