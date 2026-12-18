//! The VM's root disk is virtio-blk on virtio-pci. Unless both drivers are
//! built into the kernel, the initramfs must carry them, and a host-only
//! initramfs (mkinitcpio's autodetect, dracut's hostonly) leaves them out on
//! hardware that has no virtio devices.

use std::fs;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::Change;
use super::files::{self, at};

/// The drivers the VM needs to find its root disk.
pub const MODULES: [&str; 2] = ["virtio_pci", "virtio_blk"];

pub const MKINITCPIO_DROPIN: &str = "/etc/mkinitcpio.conf.d/wada.conf";
pub const DRACUT_DROPIN: &str = "/etc/dracut.conf.d/90-wada.conf";
const HEADER: &str =
    "# Written by wada prepare so the VM finds its root disk. Removed by wada prepare --undo.\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Generator {
    Mkinitcpio,
    Dracut,
    InitramfsTools,
}

impl Generator {
    const ALL: [Self; 3] = [Self::Mkinitcpio, Self::Dracut, Self::InitramfsTools];

    pub fn name(self) -> &'static str {
        match self {
            Self::Mkinitcpio => "mkinitcpio",
            Self::Dracut => "dracut",
            Self::InitramfsTools => "initramfs-tools",
        }
    }

    pub fn regenerate(self, root: &Path) -> &'static [&'static str] {
        match self {
            // Omarchy signs the UKI through Limine and can have no presets.
            Self::Mkinitcpio if root.join("usr/bin/limine-mkinitcpio").is_file() => {
                &["limine-mkinitcpio"]
            }
            Self::Mkinitcpio => &["mkinitcpio", "-P"],
            Self::Dracut => &["dracut", "--regenerate-all", "--force"],
            Self::InitramfsTools => &["update-initramfs", "-u", "-k", "all"],
        }
    }

    fn binary(self) -> &'static str {
        match self {
            Self::Mkinitcpio => "mkinitcpio",
            Self::Dracut => "dracut",
            Self::InitramfsTools => "update-initramfs",
        }
    }

    // The configuration that shows this generator builds the boot's images.
    fn configured(self, root: &Path) -> Result<bool> {
        Ok(match self {
            Self::Mkinitcpio => {
                present(root, "/etc/mkinitcpio.conf")? || !presets(root)?.is_empty()
            }
            Self::Dracut => {
                present(root, "/etc/dracut.conf")? || present(root, "/etc/dracut.conf.d")?
            }
            Self::InitramfsTools => present(root, "/etc/initramfs-tools/initramfs.conf")?,
        })
    }

    fn installed(self, root: &Path) -> Result<bool> {
        for dir in ["/usr/bin", "/usr/sbin", "/bin", "/sbin"] {
            if present(root, &format!("{dir}/{}", self.binary()))? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub fn is_dropin(path: &str) -> bool {
    path == MKINITCPIO_DROPIN || path == DRACUT_DROPIN
}

fn present(root: &Path, path: &str) -> Result<bool> {
    Ok(fs::symlink_metadata(at(root, path)?).is_ok())
}

pub fn read_text(root: &Path, path: &str) -> Result<Option<String>> {
    Ok(files::read_optional(&at(root, path)?)?.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

// Sorted file names in a directory, empty when it is missing.
pub fn list(root: &Path, dir: &str) -> Result<Vec<String>> {
    let mut names = vec![];
    if let Ok(entries) = fs::read_dir(at(root, dir)?) {
        for entry in entries {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn presets(root: &Path) -> Result<Vec<String>> {
    Ok(list(root, "/etc/mkinitcpio.d")?
        .into_iter()
        .filter(|n| n.ends_with(".preset"))
        .collect())
}

/// Which generator builds this system's initramfs. Refuses unless exactly
/// one is both installed and configured.
pub fn detect(root: &Path) -> Result<Generator> {
    let mut found = vec![];
    for generator in Generator::ALL {
        if generator.installed(root)? && generator.configured(root)? {
            found.push(generator);
        }
    }
    match found.as_slice() {
        [one] => Ok(*one),
        [] => bail!(
            "found no initramfs generator Wada supports (mkinitcpio, dracut, initramfs-tools) with its configuration. Add virtio_pci and virtio_blk to your initramfs by hand"
        ),
        many => bail!(
            "found more than one initramfs generator ({}), so Wada cannot tell which builds your boot images. Remove the unused one or add virtio_pci and virtio_blk by hand",
            many.iter().map(|g| g.name()).collect::<Vec<_>>().join(", ")
        ),
    }
}

fn module_name(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    let stem = file.split(".ko").next().unwrap_or(file);
    stem.replace('-', "_")
}

/// One installed kernel's view of the needed drivers.
#[derive(Debug, PartialEq, Eq)]
pub struct Kernel {
    pub release: String,
    pub builtin: Vec<&'static str>,
    pub loadable: Vec<&'static str>,
}

/// Every installed kernel: a release directory with a `modules.dep`, under
/// `/usr/lib/modules` (Arch, merged /usr) or `/lib/modules`. Leftover
/// directories of removed kernels have no `modules.dep`.
pub fn kernels(root: &Path) -> Result<Vec<Kernel>> {
    kernels_with(root, &MODULES)
}

/// [`kernels`], looking for `modules` instead of the virtio drivers.
pub fn kernels_with(root: &Path, modules: &[&'static str]) -> Result<Vec<Kernel>> {
    let mut kernels: Vec<Kernel> = vec![];
    for base in ["/usr/lib/modules", "/lib/modules"] {
        for release in list(root, base)? {
            if kernels.iter().any(|k| k.release == release) {
                continue;
            }
            let dir = format!("{base}/{release}");
            let Some(dep) = read_text(root, &format!("{dir}/modules.dep"))? else {
                continue;
            };
            let builtin = read_text(root, &format!("{dir}/modules.builtin"))?.unwrap_or_default();
            let has = |text: &str, module: &str| {
                text.lines().any(|line| {
                    let path = line.split(':').next().unwrap_or("").trim();
                    !path.is_empty() && module_name(path) == module
                })
            };
            kernels.push(Kernel {
                builtin: modules
                    .iter()
                    .copied()
                    .filter(|m| has(&builtin, m))
                    .collect(),
                loadable: modules.iter().copied().filter(|m| has(&dep, m)).collect(),
                release,
            });
        }
    }
    kernels.sort_by(|a, b| a.release.cmp(&b.release));
    Ok(kernels)
}

/// The drivers some installed kernel has only as loadable modules.
pub fn needed(kernels: &[Kernel]) -> Result<Vec<&'static str>> {
    ensure!(
        !kernels.is_empty(),
        "found no installed kernel under /usr/lib/modules or /lib/modules"
    );
    for kernel in kernels {
        for module in MODULES {
            ensure!(
                kernel.builtin.contains(&module) || kernel.loadable.contains(&module),
                "kernel {} has no {module} driver, so it cannot boot in the VM. Install a kernel with virtio support or remove this one",
                kernel.release
            );
        }
    }
    Ok(MODULES
        .into_iter()
        .filter(|m| kernels.iter().any(|k| !k.builtin.contains(m)))
        .collect())
}

pub fn mkinitcpio_contents(modules: &[&str]) -> String {
    format!("{HEADER}MODULES+=({})\n", modules.join(" "))
}

pub fn dracut_contents(modules: &[&str]) -> String {
    format!("{HEADER}add_drivers+=\" {} \"\n", modules.join(" "))
}

// mkinitcpio reads /etc/mkinitcpio.conf.d only without -c, so a preset that
// names its own config file (ALL_config, <preset>_config) would skip it.
pub fn check_mkinitcpio(root: &Path) -> Result<()> {
    let script = [
        "/usr/bin/mkinitcpio",
        "/bin/mkinitcpio",
        "/usr/sbin/mkinitcpio",
    ]
    .into_iter()
    .map(|p| read_text(root, p))
    .collect::<Result<Vec<_>>>()?
    .into_iter()
    .flatten()
    .next()
    .unwrap_or_default();
    ensure!(
        script.contains("_d_config") || script.contains("mkinitcpio.conf.d"),
        "this mkinitcpio does not read /etc/mkinitcpio.conf.d. Update mkinitcpio, or add virtio_pci and virtio_blk to MODULES in /etc/mkinitcpio.conf by hand"
    );
    for preset in presets(root)? {
        let text = read_text(root, &format!("/etc/mkinitcpio.d/{preset}"))?.unwrap_or_default();
        for line in text.lines() {
            let line = line.trim();
            if let Some((name, value)) = line.split_once('=')
                && !line.starts_with('#')
                && name.ends_with("_config")
                && !value.trim().trim_matches(['"', '\'']).is_empty()
            {
                bail!(
                    "/etc/mkinitcpio.d/{preset} sets {name}, so mkinitcpio would ignore Wada's drop-in in /etc/mkinitcpio.conf.d. Comment that line out (the default config is the same file), then retry"
                );
            }
        }
    }
    Ok(())
}

// Debian's MODULES: "most" (the default) already includes every virtio
// storage driver; "dep" keeps only the running hardware's.
fn initramfs_tools_modules(root: &Path) -> Result<Option<String>> {
    let mut value = None;
    let mut sources = vec!["/etc/initramfs-tools/initramfs.conf".to_owned()];
    sources.extend(
        list(root, "/etc/initramfs-tools/conf.d")?
            .into_iter()
            .map(|n| format!("/etc/initramfs-tools/conf.d/{n}")),
    );
    for source in sources {
        for line in read_text(root, &source)?.unwrap_or_default().lines() {
            if let Some(v) = line.trim().strip_prefix("MODULES=") {
                value = Some(v.trim().trim_matches(['"', '\'']).to_owned());
            }
        }
    }
    Ok(value)
}

#[derive(Debug)]
pub struct InitramfsPlan {
    pub generator: Option<Generator>,
    pub change: Option<Change>,
    pub notes: Vec<String>,
}

pub fn plan(root: &Path) -> Result<InitramfsPlan> {
    let kernels = kernels(root)?;
    let modules = needed(&kernels)?;
    let releases = kernels
        .iter()
        .map(|k| k.release.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut plan = InitramfsPlan {
        generator: None,
        change: None,
        notes: vec![],
    };
    if modules.is_empty() {
        plan.notes.push(format!(
            "virtio_pci and virtio_blk are built into every installed kernel ({releases})"
        ));
        return Ok(plan);
    }
    let generator = detect(root)?;
    let (path, contents) = match generator {
        Generator::Mkinitcpio => {
            check_mkinitcpio(root)?;
            (MKINITCPIO_DROPIN, mkinitcpio_contents(&modules))
        }
        Generator::Dracut => (DRACUT_DROPIN, dracut_contents(&modules)),
        Generator::InitramfsTools => {
            match initramfs_tools_modules(root)?.as_deref() {
                Some("most") => plan.notes.push(format!(
                    "initramfs-tools uses MODULES=most, which already includes {}",
                    modules.join(" and ")
                )),
                Some(other) => bail!(
                    "initramfs-tools uses MODULES={other}, which leaves out the VM's disk drivers. Wada does not edit that yet: set MODULES=most in /etc/initramfs-tools/initramfs.conf, or add {} to /etc/initramfs-tools/modules, and run update-initramfs -u -k all",
                    modules.join(" and ")
                ),
                None => bail!(
                    "could not find MODULES= in /etc/initramfs-tools/initramfs.conf, so Wada cannot tell whether the VM's disk drivers are included"
                ),
            }
            return Ok(plan);
        }
    };
    match files::plan(root, path, &contents)? {
        Some(change) => {
            plan.generator = Some(generator);
            plan.change = Some(change);
        }
        None => plan.notes.push(format!(
            "{path} already adds {} for {}",
            modules.join(" and "),
            generator.name()
        )),
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prepare::linux::tests::Fake;

    #[test]
    fn module_names_from_paths() {
        assert_eq!(
            module_name("kernel/drivers/block/virtio_blk.ko"),
            "virtio_blk"
        );
        assert_eq!(
            module_name("kernel/drivers/virtio/virtio_pci.ko.zst"),
            "virtio_pci"
        );
        assert_eq!(
            module_name("kernel/drivers/x/virtio-pci.ko.xz"),
            "virtio_pci"
        );
    }

    #[test]
    fn detects_each_generator_and_refuses_ambiguity() {
        let fake = Fake::new();
        let err = detect(fake.root()).unwrap_err();
        assert!(err.to_string().contains("no initramfs generator"));

        fake.write("/usr/bin/mkinitcpio", "_d_config");
        // Installed but not configured is not enough.
        assert!(detect(fake.root()).is_err());
        fake.write("/etc/mkinitcpio.d/linux.preset", "PRESETS=('default')\n");
        assert_eq!(detect(fake.root()).unwrap(), Generator::Mkinitcpio);

        let fake = Fake::new();
        fake.write("/usr/bin/dracut", "");
        fake.dir("/etc/dracut.conf.d");
        assert_eq!(detect(fake.root()).unwrap(), Generator::Dracut);
        // A dracut configuration left behind without dracut is ignored...
        let fake = Fake::new();
        fake.dir("/etc/dracut.conf.d");
        fake.write("/usr/sbin/update-initramfs", "");
        fake.write("/etc/initramfs-tools/initramfs.conf", "MODULES=most\n");
        assert_eq!(detect(fake.root()).unwrap(), Generator::InitramfsTools);
        // ...but two installed and configured generators are refused.
        fake.write("/usr/bin/dracut", "");
        let err = detect(fake.root()).unwrap_err().to_string();
        assert!(err.contains("dracut, initramfs-tools"), "{err}");
    }

    #[test]
    fn builtin_only_counts_when_every_kernel_has_it() {
        let fake = Fake::new();
        assert!(needed(&kernels(fake.root()).unwrap()).is_err());
        fake.kernel("/usr/lib/modules", "6.12.1-arch1-1", &[], &MODULES);
        fake.kernel("/usr/lib/modules", "6.6.60-1-lts", &MODULES, &[]);
        // A removed kernel's leftovers are not an installed kernel.
        fake.write("/usr/lib/modules/6.1.0-old/extramodules/x.ko", "");
        let found = kernels(fake.root()).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(needed(&found).unwrap(), MODULES);

        let fake = Fake::new();
        fake.kernel("/usr/lib/modules", "6.12.1-arch1-1", &MODULES, &[]);
        fake.kernel(
            "/lib/modules",
            "6.6.60-1-lts",
            &["virtio_pci"],
            &["virtio_blk"],
        );
        assert_eq!(
            needed(&kernels(fake.root()).unwrap()).unwrap(),
            ["virtio_blk"]
        );

        let fake = Fake::new();
        fake.kernel("/usr/lib/modules", "6.12.1-arch1-1", &MODULES, &[]);
        assert!(needed(&kernels(fake.root()).unwrap()).unwrap().is_empty());
        assert!(plan(fake.root()).unwrap().change.is_none());

        // A kernel with no virtio_blk at all cannot boot in the VM.
        fake.kernel("/usr/lib/modules", "6.13.0-custom", &["virtio_pci"], &[]);
        let err = needed(&kernels(fake.root()).unwrap()).unwrap_err();
        assert!(err.to_string().contains("6.13.0-custom has no virtio_blk"));
    }

    #[test]
    fn mkinitcpio_dropin_planned_skipped_or_refused() {
        let fake = Fake::arch();
        let p = plan(fake.root()).unwrap();
        assert_eq!(p.generator, Some(Generator::Mkinitcpio));
        let Some(Change::File {
            path,
            contents,
            created_dir,
            ..
        }) = p.change
        else {
            panic!("no drop-in planned")
        };
        assert_eq!(path, MKINITCPIO_DROPIN);
        assert!(contents.ends_with("\nMODULES+=(virtio_pci virtio_blk)\n"));
        assert!(created_dir);

        fake.write(MKINITCPIO_DROPIN, &contents);
        let p = plan(fake.root()).unwrap();
        assert!(p.change.is_none() && p.generator.is_none());
        assert!(p.notes[0].contains("already adds"));

        fake.write(MKINITCPIO_DROPIN, "MODULES+=(virtio_blk)\n");
        assert!(
            plan(fake.root())
                .unwrap_err()
                .to_string()
                .contains("not written by Wada")
        );
    }

    #[test]
    fn mkinitcpio_without_dropins_or_with_preset_config_is_refused() {
        let fake = Fake::arch();
        fake.write(
            "/etc/mkinitcpio.d/linux.preset",
            "ALL_kver='/boot/vmlinuz-linux'\n#ALL_config=\"/etc/mkinitcpio.conf\"\n",
        );
        assert!(plan(fake.root()).is_ok());
        fake.write(
            "/etc/mkinitcpio.d/linux.preset",
            "ALL_config=\"/etc/mkinitcpio.conf\"\n",
        );
        let err = plan(fake.root()).unwrap_err().to_string();
        assert!(err.contains("sets ALL_config"), "{err}");

        let fake = Fake::arch();
        fake.write(
            "/usr/bin/mkinitcpio",
            "#!/bin/bash\n. /etc/mkinitcpio.conf\n",
        );
        let err = plan(fake.root()).unwrap_err().to_string();
        assert!(
            err.contains("does not read /etc/mkinitcpio.conf.d"),
            "{err}"
        );
    }

    #[test]
    fn dracut_dropin() {
        let fake = Fake::new();
        fake.kernel("/usr/lib/modules", "6.11.4-301.fc41.x86_64", &[], &MODULES);
        fake.write("/usr/bin/dracut", "");
        fake.write("/etc/dracut.conf", "");
        fake.dir("/etc/dracut.conf.d");
        let p = plan(fake.root()).unwrap();
        assert_eq!(p.generator, Some(Generator::Dracut));
        let Some(Change::File {
            path,
            contents,
            created_dir,
            ..
        }) = p.change
        else {
            panic!("no drop-in planned")
        };
        assert_eq!(path, DRACUT_DROPIN);
        assert!(contents.ends_with("\nadd_drivers+=\" virtio_pci virtio_blk \"\n"));
        assert!(!created_dir);
    }

    #[test]
    fn initramfs_tools_most_needs_nothing_and_dep_is_refused() {
        let fake = Fake::new();
        fake.kernel("/lib/modules", "6.1.0-27-amd64", &[], &MODULES);
        fake.write("/usr/sbin/update-initramfs", "");
        fake.write(
            "/etc/initramfs-tools/initramfs.conf",
            "# c\nMODULES=most\nBUSYBOX=auto\n",
        );
        let p = plan(fake.root()).unwrap();
        assert!(p.change.is_none() && p.generator.is_none());
        assert!(p.notes[0].contains("MODULES=most"));

        fake.write("/etc/initramfs-tools/conf.d/driver-policy", "MODULES=dep\n");
        let err = plan(fake.root()).unwrap_err().to_string();
        assert!(err.contains("MODULES=dep"), "{err}");
        assert!(!fake.root().join("etc/initramfs-tools/modules").exists());

        fake.write("/etc/initramfs-tools/conf.d/driver-policy", "");
        fake.write("/etc/initramfs-tools/initramfs.conf", "BUSYBOX=auto\n");
        assert!(plan(fake.root()).is_err());
    }
}
