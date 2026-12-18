//! Select an inseparable code/template pair from the system's QEMU
//! descriptors. Do not fall back to guessed names or user search paths.
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::Error;

#[derive(Debug)]
pub(crate) struct Firmware {
    pub code: String,
    pub template: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Descriptor {
    description: String,
    interface_types: Vec<String>,
    mapping: Mapping,
    targets: Vec<Target>,
    features: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Mapping {
    device: String,
    mode: Option<String>,
    executable: Image,
    nvram_template: Image,
}

#[derive(Deserialize)]
struct Image {
    filename: String,
    format: String,
}

#[derive(Deserialize)]
struct Target {
    architecture: String,
    machines: Vec<String>,
}

fn candidate(path: &Path, size: &impl Fn(&Path) -> Option<u64>) -> Result<Firmware, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let d: Descriptor = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if !d.interface_types.iter().any(|s| s == "uefi")
        || !d.targets.iter().any(|t| {
            t.architecture == "x86_64"
                && t.machines
                    .iter()
                    .any(|m| matches!(m.as_str(), "pc-q35-*" | "q35"))
        })
    {
        return Err("not x86_64 q35 UEFI".into());
    }
    if d.features
        .iter()
        .any(|f| matches!(f.as_str(), "secure-boot" | "enrolled-keys" | "requires-smm"))
    {
        return Err("Secure Boot, enrolled keys or required SMM".into());
    }
    let mapping = d.mapping;
    if mapping.device != "flash" || !matches!(mapping.mode.as_deref(), None | Some("split")) {
        return Err("requires split flash".into());
    }
    let code = mapping.executable;
    let vars = mapping.nvram_template;
    // Arch's IA32 firmware also targets the x86_64 *machine*. It cannot
    // execute the x64 boot manager. Reject that ABI even when sizes match.
    for hint in [&d.description, &code.filename, &vars.filename] {
        let lower = hint.to_ascii_lowercase();
        if ["ia32", "i386", "i686", "32-bit"]
            .iter()
            .any(|s| lower.contains(s))
        {
            return Err("32-bit UEFI".into());
        }
    }
    for (image, expected) in [(&code, 0x37c000), (&vars, 0x84000)] {
        let path = Path::new(&image.filename);
        // A comma starts another QEMU -drive option.
        if image.format != "raw"
            || !path.starts_with("/usr/share")
            || image.filename.contains(',')
            || image.filename.chars().any(char::is_control)
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err("unsupported format or unsafe firmware path".into());
        }
        let actual = size(path);
        if actual != Some(expected) {
            return Err(format!(
                "{}: expected {expected} bytes, found {actual:?}",
                image.filename
            ));
        }
    }
    Ok(Firmware {
        code: code.filename,
        template: vars.filename,
    })
}

fn select(dir: &Path, size: impl Fn(&Path) -> Option<u64>) -> Result<Firmware, Error> {
    let mut files = fs::read_dir(dir)
        .map_err(|e| Error::Discovery(format!("{}: {e}", dir.display())))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<Vec<PathBuf>, _>>()?;
    files.sort();
    let mut found = vec![];
    let mut choices = vec![];
    for path in files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
    {
        let outcome = match candidate(path, &size) {
            Ok(pair) => {
                let why = format!("{} + {}", pair.code, pair.template);
                choices.push(pair);
                why
            }
            Err(reason) => reason,
        };
        found.push(format!("{} ({outcome})", path.display()));
    }
    if choices.len() == 1 {
        return Ok(choices.remove(0));
    }
    Err(Error::Discovery(format!(
        "{} matches among {} descriptors in {}. {}",
        choices.len(),
        found.len(),
        dir.display(),
        found.join(", ")
    )))
}

pub(crate) fn discover() -> Result<Firmware, Error> {
    select(Path::new("/usr/share/qemu/firmware"), |path| {
        fs::metadata(path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    fn fixtures(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ovmf")
            .join(name)
    }
    fn length(p: &Path) -> Option<u64> {
        Some(if p.to_str()?.contains("VARS") {
            0x84000
        } else {
            0x37c000
        })
    }

    #[test]
    fn distro_pairs() -> Result<()> {
        for (distro, code, vars) in [
            (
                "debian",
                "/usr/share/OVMF/OVMF_CODE_4M.fd",
                "/usr/share/OVMF/OVMF_VARS_4M.fd",
            ),
            (
                "arch",
                "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
                "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
            ),
        ] {
            let pair = select(&fixtures(distro), length)?;
            assert_eq!(pair.code, code);
            assert_eq!(pair.template, vars);
        }
        Ok(())
    }

    #[test]
    fn ambiguity_size_and_invalid_descriptors_are_diagnostic() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let a = dir.path().join("a.json");
        let b = dir.path().join("b.json");
        fs::copy(fixtures("debian/60-edk2-x86_64.json"), &a)?;
        fs::copy(&a, &b)?;
        let message = select(dir.path(), length).unwrap_err().to_string();
        assert!(
            message.contains("2 matches")
                && message.contains("a.json")
                && message.contains("b.json")
        );
        assert!(select(dir.path(), |_| Some(2 << 20)).is_err());
        assert!(select(dir.path(), |_| None).is_err());
        fs::write(&b, b"malformed")?;
        let template = fs::read_to_string(&a)?;
        for (old, new) in [
            ("pc-q35-*", "microvm"),
            ("x86_64", "aarch64"),
            ("raw", "qcow2"),
            ("amd-sev", "secure-boot"),
            ("OVMF_CODE", "../CODE"),
            ("CODE", "CODE,readonly=off"),
        ] {
            fs::write(&a, template.replace(old, new))?;
            let message = select(dir.path(), length).unwrap_err().to_string();
            assert!(message.contains("0 matches") && message.contains("b.json"));
        }
        Ok(())
    }

    #[test]
    fn arch_blank_template() -> Result<()> {
        // CI reads the unmodified Arch file. Locally exercise the layout
        // selection with the exact same package descriptors.
        let Some(root) = std::env::var_os("WADA_ARCH_ROOT") else {
            select(&fixtures("arch"), length)?;
            return Ok(());
        };
        let root = PathBuf::from(root);
        let pair = select(&root.join("usr/share/qemu/firmware"), |path| {
            fs::metadata(root.join(path.strip_prefix("/").ok()?))
                .ok()
                .map(|m| m.len())
        })?;
        let mut vars = fs::read(root.join(pair.template.trim_start_matches('/')))?;
        super::super::ovmf::seed(&mut vars, super::super::tests::CONFIG.esp)?;
        Ok(())
    }
}
