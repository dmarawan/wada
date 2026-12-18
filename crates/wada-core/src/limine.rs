//! The entry the PC's own Limine boots, read from its `limine.conf` on the
//! shared ESP. Hyper-V's mode B boots that kernel from Wada's boot
//! disk with `wada.nbd` added, because the guest cannot reach the ESP before
//! its initramfs connects. The file comes from the guest's disk, so it is
//! untrusted: anything Wada cannot follow exactly is refused.

use thiserror::Error;

use crate::guid::Guid;

/// Where Limine looks for its config on the boot partition, after the
/// directory of its own executable.
pub const SEARCH: [&str; 5] = [
    "/limine.conf",
    "/limine/limine.conf",
    "/boot/limine.conf",
    "/boot/limine/limine.conf",
    "/EFI/limine/limine.conf",
];

const MAX_ENTRIES: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LimineError {
    #[error("limine.conf has no entry Wada can boot")]
    NoEntry,
    #[error("limine.conf's default entry {0} does not exist")]
    Default(String),
    #[error("limine.conf's entry {0:?} uses protocol {1:?}; Wada boots linux and efi entries")]
    Protocol(String, String),
    #[error("limine.conf's entry {0:?} has no {1}")]
    Missing(String, &'static str),
    #[error("limine.conf names {0:?}; Wada follows only boot():/ paths and the ESP's own GUID")]
    Path(String),
    #[error("limine.conf has more than {MAX_ENTRIES} entries")]
    TooMany,
}

/// What a native entry boots. Paths are absolute on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kernel {
    /// Limine loads the kernel and its initramfs files itself.
    Linux {
        kernel: String,
        modules: Vec<String>,
    },
    /// A unified kernel image or another EFI program, started by Limine.
    Efi { image: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeEntry {
    pub name: String,
    pub kernel: Kernel,
    /// `None` when the entry sets none; a unified kernel image then uses
    /// its own.
    pub cmdline: Option<String>,
}

struct Entry {
    name: String,
    depth: usize,
    keys: Vec<(String, String)>,
}

impl Entry {
    fn get(&self, keys: &[&str]) -> Option<&str> {
        self.keys
            .iter()
            .find(|(k, _)| keys.contains(&k.as_str()))
            .map(|(_, v)| v.as_str())
    }
}

/// The entry Limine boots without a key pressed: `default_entry`, counting
/// every entry and directory from 1 in file order, or the first entry. A
/// directory stands for its first bootable entry.
pub fn native_entry(conf: &str, esp: Guid) -> Result<NativeEntry, LimineError> {
    let mut macros: Vec<(String, String)> = Vec::new();
    let mut globals: Vec<(String, String)> = Vec::new();
    let mut entries: Vec<Entry> = Vec::new();
    for line in conf.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("${") {
            if let Some((name, value)) = rest.split_once("}=") {
                macros.push((name.to_owned(), value.to_owned()));
            }
            continue;
        }
        if line.starts_with('/') {
            let depth = line.bytes().take_while(|&b| b == b'/').count();
            let name = line[depth..].trim_start_matches(['+', '-']).trim();
            if entries.len() == MAX_ENTRIES {
                return Err(LimineError::TooMany);
            }
            entries.push(Entry {
                name: name.to_owned(),
                depth,
                keys: Vec::new(),
            });
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let pair = (
            key.trim().to_ascii_lowercase(),
            expand(value.trim(), &macros),
        );
        match entries.last_mut() {
            Some(e) => e.keys.push(pair),
            None => globals.push(pair),
        }
    }
    let bootable = |e: &Entry| e.get(&["protocol"]).is_some();
    let start = match globals.iter().find(|(k, _)| k == "default_entry") {
        Some((_, n)) => {
            let index: usize = n.parse().map_err(|_| LimineError::Default(n.clone()))?;
            if index == 0 || index > entries.len() {
                return Err(LimineError::Default(n.clone()));
            }
            index - 1
        }
        None => entries
            .iter()
            .position(bootable)
            .ok_or(LimineError::NoEntry)?,
    };
    // A directory: its first bootable entry, before the next sibling.
    let depth = entries[start].depth;
    let entry = entries[start..]
        .iter()
        .enumerate()
        .take_while(|(i, e)| *i == 0 || e.depth > depth)
        .map(|(_, e)| e)
        .find(|e| bootable(e))
        .ok_or(LimineError::NoEntry)?;
    let name = entry.name.clone();
    let protocol = entry.get(&["protocol"]).unwrap_or_default();
    let path = |keys: &[&str], what| {
        entry
            .get(keys)
            .ok_or_else(|| LimineError::Missing(name.clone(), what))
            .and_then(|p| resolve(p, esp))
    };
    let kernel = match protocol.to_ascii_lowercase().as_str() {
        "linux" => Kernel::Linux {
            kernel: path(&["path", "kernel_path"], "kernel path")?,
            modules: entry
                .keys
                .iter()
                .filter(|(k, _)| k == "module_path")
                .map(|(_, v)| resolve(v, esp))
                .collect::<Result<_, _>>()?,
        },
        "efi" | "efi_chainload" | "uefi" => Kernel::Efi {
            image: path(&["path", "image_path"], "image path")?,
        },
        other => return Err(LimineError::Protocol(name, other.to_owned())),
    };
    Ok(NativeEntry {
        cmdline: entry.get(&["cmdline", "kernel_cmdline"]).map(str::to_owned),
        name,
        kernel,
    })
}

fn expand(value: &str, macros: &[(String, String)]) -> String {
    let mut out = value.to_owned();
    for (name, with) in macros {
        out = out.replace(&format!("${{{name}}}"), with);
    }
    out
}

/// `boot():/path`, or a resource naming the ESP's own partition GUID, as an
/// absolute path on the ESP. A `#hash` suffix is dropped: Wada copies the
/// file as it is.
fn resolve(path: &str, esp: Guid) -> Result<String, LimineError> {
    let bad = || LimineError::Path(path.to_owned());
    let (resource, rest) = path.split_once("):").ok_or_else(bad)?;
    let (kind, arg) = resource.split_once('(').ok_or_else(bad)?;
    let ours = match kind.to_ascii_lowercase().as_str() {
        "boot" => arg.is_empty(),
        "guid" | "uuid" => arg.parse::<Guid>().is_ok_and(|g| g == esp),
        _ => false,
    };
    let file = rest.split('#').next().unwrap_or_default();
    if !ours
        || !file.starts_with('/')
        || file[1..]
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(bad());
    }
    Ok(file.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESP: Guid = Guid::from_fields(0x3b34_d9ce, 1, 2, [3; 8]);

    /// What limine-entry-tool writes for Omarchy with unified kernel images.
    const OMARCHY: &str = "\
### Read more at config document: https://github.com/limine-bootloader/limine
#timeout: 3
default_entry: 2
interface_branding: Omarchy Bootloader

/+Omarchy
comment: Omarchy
//linux
comment: Arch Linux
protocol: efi
path: boot():/EFI/Linux/omarchy_linux.efi#d0b1c2
cmdline: cryptdevice=PARTUUID=aa:root root=/dev/mapper/root rw quiet splash
//Snapshots
//+linux-fallback
protocol: efi
path: boot():/EFI/Linux/omarchy_linux-fallback.efi

/EFI fallback
protocol: efi
path: boot():/EFI/BOOT/BOOTX64.EFI
";

    #[test]
    fn picks_omarchys_default_unified_image() {
        let e = native_entry(OMARCHY, ESP).unwrap();
        assert_eq!(e.name, "linux");
        assert_eq!(
            e.kernel,
            Kernel::Efi {
                image: "/EFI/Linux/omarchy_linux.efi".into()
            }
        );
        assert_eq!(
            e.cmdline.as_deref(),
            Some("cryptdevice=PARTUUID=aa:root root=/dev/mapper/root rw quiet splash")
        );
        // Entry 1 is the directory: its first bootable entry.
        let one = OMARCHY.replace("default_entry: 2", "default_entry: 1");
        assert_eq!(native_entry(&one, ESP).unwrap().name, "linux");
        let last = OMARCHY.replace("default_entry: 2", "default_entry: 5");
        assert_eq!(native_entry(&last, ESP).unwrap().name, "EFI fallback");
        for bad in ["default_entry: 0", "default_entry: 6", "default_entry: x"] {
            let text = OMARCHY.replace("default_entry: 2", bad);
            assert!(matches!(
                native_entry(&text, ESP),
                Err(LimineError::Default(_))
            ));
        }
        // An empty directory has nothing to boot.
        let empty = OMARCHY.replace("default_entry: 2", "default_entry: 3");
        assert_eq!(native_entry(&empty, ESP), Err(LimineError::NoEntry));
    }

    #[test]
    fn reads_a_linux_entry_with_macros_and_old_key_names() {
        let conf = format!(
            "${{ROOT}}=root=UUID=1234 rw\n\
             /Arch\n\
             protocol: linux\n\
             kernel_path: guid({ESP}):/vmlinuz-linux\n\
             module_path: boot():/intel-ucode.img\n\
             module_path: boot():/initramfs-linux.img\n\
             kernel_cmdline: ${{ROOT}} quiet\n"
        );
        let e = native_entry(&conf, ESP).unwrap();
        assert_eq!(
            e.kernel,
            Kernel::Linux {
                kernel: "/vmlinuz-linux".into(),
                modules: vec!["/intel-ucode.img".into(), "/initramfs-linux.img".into()],
            }
        );
        assert_eq!(e.cmdline.as_deref(), Some("root=UUID=1234 rw quiet"));
    }

    #[test]
    fn refuses_what_it_cannot_follow() {
        let entry = |body: &str| native_entry(&format!("/E\n{body}"), ESP);
        assert!(matches!(
            entry("protocol: multiboot2\npath: boot():/x"),
            Err(LimineError::Protocol(..))
        ));
        assert!(matches!(
            entry("protocol: linux\n"),
            Err(LimineError::Missing(..))
        ));
        for path in [
            "boot(2):/vmlinuz",
            "fslabel(ROOT):/vmlinuz",
            "guid(00000000-0000-0000-0000-000000000001):/vmlinuz",
            "boot():vmlinuz",
            "boot():/../vmlinuz",
            "boot():/a//b",
            "/vmlinuz",
        ] {
            assert!(
                matches!(
                    entry(&format!("protocol: linux\npath: {path}")),
                    Err(LimineError::Path(_))
                ),
                "{path}"
            );
        }
        assert_eq!(native_entry("timeout: 0\n", ESP), Err(LimineError::NoEntry));
        let many = "/E\nprotocol: efi\npath: boot():/x.efi\n".repeat(MAX_ENTRIES + 1);
        assert_eq!(native_entry(&many, ESP), Err(LimineError::TooMany));
    }
}
