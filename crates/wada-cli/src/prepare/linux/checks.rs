//! Read-only facts about the running system.

use std::path::Path;

use super::System;
use super::files::{at, read_optional};

fn text(root: &Path, path: &str) -> String {
    at(root, path)
        .ok()
        .and_then(|p| read_optional(&p).ok().flatten())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn has_resume_parameter(cmdline: &str) -> bool {
    cmdline
        .split(|c: char| c.is_ascii_whitespace() || c == '"' || c == '\'')
        .any(|word| word.starts_with("resume=") && word != "resume=")
}

/// Where this Linux is set up to resume from hibernation. Empty if nowhere.
pub fn resume_sources(root: &Path) -> Vec<String> {
    let mut found = vec![];
    for path in ["/proc/cmdline", "/etc/kernel/cmdline", "/etc/default/grub"] {
        if has_resume_parameter(&text(root, path)) {
            found.push(format!("resume= in {path}"));
        }
    }
    let mut mkinitcpio = text(root, "/etc/mkinitcpio.conf");
    if let Ok(dir) = std::fs::read_dir(at(root, "/etc/mkinitcpio.conf.d").unwrap_or_default()) {
        for entry in dir.flatten() {
            mkinitcpio.push_str(&text(
                root,
                &format!(
                    "/etc/mkinitcpio.conf.d/{}",
                    entry.file_name().to_string_lossy()
                ),
            ));
        }
    }
    if mkinitcpio.lines().any(|line| {
        let line = line.trim();
        line.starts_with("HOOKS")
            && line
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                .any(|w| w == "resume")
    }) {
        found.push("the resume hook in mkinitcpio's HOOKS".into());
    }
    let debian = text(root, "/etc/initramfs-tools/conf.d/resume");
    if debian.lines().any(|l| {
        l.trim()
            .strip_prefix("RESUME=")
            .is_some_and(|v| !matches!(v.trim_matches(['"', '\'']), "" | "none"))
    }) {
        found.push("RESUME= in /etc/initramfs-tools/conf.d/resume".into());
    }
    let device = text(root, "/sys/power/resume");
    let device = device.trim();
    if !device.is_empty() && device != "0:0" {
        found.push(format!("/sys/power/resume is {device}"));
    }
    found
}

pub fn hibernation(root: &Path) -> Vec<String> {
    let found = resume_sources(root);
    if found.is_empty() {
        return vec![];
    }
    vec![format!(
        "This Linux can resume from hibernation ({}). Always shut it down fully, never hibernate it, before Windows boots it as a VM: resuming an image after the VM used the disk loses data.",
        found.join(", ")
    )]
}

const VM_VENDORS: [&str; 8] = [
    "qemu",
    "kvm",
    "virtualbox",
    "innotek",
    "vmware",
    "xen",
    "bochs",
    "parallels",
];

/// Whether this Linux runs in a VM now, and how that shows.
pub fn virtualization(root: &Path, system: &mut impl System) -> Option<String> {
    if let Some(kind) = system.detect_virt() {
        return Some(kind);
    }
    let cpuinfo = text(root, "/proc/cpuinfo");
    if cpuinfo
        .lines()
        .any(|l| l.starts_with("flags") && l.split_ascii_whitespace().any(|f| f == "hypervisor"))
    {
        return Some("the CPU reports a hypervisor".into());
    }
    for field in ["sys_vendor", "product_name", "board_vendor"] {
        let value = text(root, &format!("/sys/class/dmi/id/{field}"));
        let lower = value.trim().to_ascii_lowercase();
        if VM_VENDORS.iter().any(|v| lower.contains(v))
            || (lower.contains("microsoft")
                && text(root, "/sys/class/dmi/id/product_name").contains("Virtual Machine"))
        {
            return Some(format!("firmware {field} is {}", value.trim()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prepare::linux::tests::{Fake, Recorder};

    #[test]
    fn finds_every_resume_source() {
        let fake = Fake::new();
        assert!(hibernation(fake.root()).is_empty());
        fake.write("/sys/power/resume", "0:0\n");
        fake.write(
            "/proc/cmdline",
            "BOOT_IMAGE=/vmlinuz root=UUID=1 rw resume=\n",
        );
        fake.write(
            "/etc/mkinitcpio.conf",
            "#HOOKS=(base resume)\nHOOKS=(base udev)\n",
        );
        assert!(hibernation(fake.root()).is_empty());

        fake.write("/proc/cmdline", "root=UUID=1 resume=UUID=2 rw\n");
        fake.write(
            "/etc/default/grub",
            "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet resume=/dev/sda2\"\n",
        );
        fake.write(
            "/etc/mkinitcpio.conf.d/x.conf",
            "HOOKS=(base udev block filesystems resume fsck)\n",
        );
        fake.write("/etc/initramfs-tools/conf.d/resume", "RESUME=UUID=2\n");
        fake.write("/sys/power/resume", "259:3\n");
        assert_eq!(
            resume_sources(fake.root()),
            [
                "resume= in /proc/cmdline",
                "resume= in /etc/default/grub",
                "the resume hook in mkinitcpio's HOOKS",
                "RESUME= in /etc/initramfs-tools/conf.d/resume",
                "/sys/power/resume is 259:3",
            ]
        );
        assert!(hibernation(fake.root())[0].contains("never hibernate"));
    }

    #[test]
    fn detects_a_vm_three_ways() {
        let fake = Fake::new();
        let mut system = Recorder::default();
        assert_eq!(virtualization(fake.root(), &mut system), None);
        fake.write("/proc/cpuinfo", "flags\t\t: fpu vme sse2\n");
        fake.write("/sys/class/dmi/id/sys_vendor", "LENOVO\n");
        assert_eq!(virtualization(fake.root(), &mut system), None);

        fake.write("/sys/class/dmi/id/sys_vendor", "QEMU\n");
        assert!(
            virtualization(fake.root(), &mut system)
                .unwrap()
                .contains("QEMU")
        );
        fake.write("/proc/cpuinfo", "flags\t\t: fpu hypervisor sse2\n");
        assert!(
            virtualization(fake.root(), &mut system)
                .unwrap()
                .contains("hypervisor")
        );
        system.virt = Some("kvm".into());
        assert_eq!(
            virtualization(fake.root(), &mut system).as_deref(),
            Some("kvm")
        );
        assert!(system.commands.is_empty());
    }
}
