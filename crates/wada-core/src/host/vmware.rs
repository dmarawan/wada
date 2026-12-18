//! VMware Workstation as the engine for a Linux guest on a Windows host
//! (T49): the `.vmx` Wada writes, and how it reads `vmrun`. Pure text, so
//! every platform tests it. See docs/design/windows-host-vmware.md.

use std::fmt::Write as _;

use thiserror::Error;

pub mod boot_disk;

/// Files in the VM folder that Wada writes before every start.
pub const VMX: &str = "wada.vmx";
pub const DESCRIPTOR: &str = "disk.vmdk";
pub const HEAD: &str = "head.bin";
pub const TAIL: &str = "tail.bin";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// VMware's NAT. Unlike passt on a Linux host, it cannot hide the
    /// host's own services from the guest.
    Nat,
    /// No network adapter.
    Off,
}

#[derive(Debug, Clone)]
pub struct Settings<'a> {
    pub name: &'a str,
    pub memory_mib: u32,
    pub cpus: u8,
    pub network: Network,
    /// Attach Wada's own boot disk ([`boot_disk`]) behind the shared disk.
    pub boot_disk: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VmxError {
    #[error("the VM name must be 1 to 64 printable characters without quotes or |")]
    Name,
    #[error("the VM's memory must be a multiple of 4 MiB between 1 GiB and 128 GiB")]
    Memory,
    #[error("the VM needs 1 to 64 virtual CPUs")]
    Cpus,
}

/// The VM Wada starts: UEFI without Secure Boot, the descriptor as a SATA
/// disk that is never snapshotted, vmwgfx with 3D, and no way to suspend,
/// snapshot, share folders or drag files. A suspended raw-disk VM corrupts
/// the disk when the native boot or Windows touches it in the meantime.
pub fn vmx(s: &Settings) -> Result<String, VmxError> {
    if s.name.is_empty()
        || s.name.chars().count() > 64
        || s.name
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '|')
    {
        return Err(VmxError::Name);
    }
    if !s.memory_mib.is_multiple_of(4) || !(1024..=131_072).contains(&s.memory_mib) {
        return Err(VmxError::Memory);
    }
    if !(1..=64).contains(&s.cpus) {
        return Err(VmxError::Cpus);
    }
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut set = |key: &str, value: &str| lines.push((key.to_owned(), value.to_owned()));
    set(".encoding", "UTF-8");
    set("config.version", "8");
    // Workstation 17.5 and later. Version 20 is the first whose SVGA device
    // gives Linux guests OpenGL 4.3 rather than 3.3.
    set("virtualHW.version", "21");
    set("displayName", s.name);
    set("guestOS", "other5xlinux-64");
    set("firmware", "efi");
    set("uefi.secureBoot.enabled", "FALSE");
    set("memsize", &s.memory_mib.to_string());
    set("numvcpus", &s.cpus.to_string());
    set("cpuid.coresPerSocket", &s.cpus.to_string());
    set("pciBridge0.present", "TRUE");
    for n in 4..8 {
        set(&format!("pciBridge{n}.present"), "TRUE");
        set(&format!("pciBridge{n}.virtualDev"), "pcieRootPort");
        set(&format!("pciBridge{n}.functions"), "8");
    }
    for (key, value) in [
        ("sata0.present", "TRUE"),
        ("sata0:0.present", "TRUE"),
        ("sata0:0.deviceType", "rawDisk"),
        ("sata0:0.fileName", DESCRIPTOR),
        ("sata0:0.mode", "independent-persistent"),
        ("svga.present", "TRUE"),
        ("mks.enable3d", "TRUE"),
        ("usb.present", "TRUE"),
        ("ehci.present", "TRUE"),
        ("usb_xhci.present", "TRUE"),
        ("sound.present", "TRUE"),
        ("sound.virtualDev", "hdaudio"),
        ("sound.autoDetect", "TRUE"),
        ("floppy0.present", "FALSE"),
        ("snapshot.disabled", "TRUE"),
        ("suspend.disabled", "TRUE"),
        ("mainMem.useNamedFile", "FALSE"),
        ("isolation.tools.hgfs.disable", "TRUE"),
        ("sharedFolder.maxNum", "0"),
        ("isolation.tools.dnd.disable", "TRUE"),
    ] {
        set(key, value);
    }
    // Room for a compositor's and its clients' textures, within half the
    // VM's memory.
    let graphics_kib = (u64::from(s.memory_mib) * 1024 / 2).min(4 * 1024 * 1024);
    set("svga.graphicsMemoryKB", &graphics_kib.to_string());
    if s.boot_disk {
        // Behind the shared disk: the firmware tries SATA 0:0 first, finds
        // no fallback loader there and goes on to this one. Writes to it
        // are gone at power-off.
        set("sata0:1.present", "TRUE");
        set("sata0:1.fileName", boot_disk::BOOT_DESCRIPTOR);
        set("sata0:1.mode", "independent-nonpersistent");
    }
    // The guest clock reads UTC, as Linux expects, not Windows' local time.
    set("rtc.diffFromUTC", "0");
    match s.network {
        Network::Nat => {
            set("ethernet0.present", "TRUE");
            set("ethernet0.connectionType", "nat");
            set("ethernet0.virtualDev", "vmxnet3");
            set("ethernet0.addressType", "generated");
        }
        Network::Off => set("ethernet0.present", "FALSE"),
    }
    let mut text = String::new();
    for (key, value) in lines {
        let _ = writeln!(text, "{key} = \"{value}\"");
    }
    Ok(text)
}

/// Whether `vmrun -T ws list` output names `vmx`. Windows paths compare
/// without regard to case.
pub fn is_running(list: &str, vmx: &str) -> bool {
    list.lines()
        .skip_while(|l| !l.starts_with("Total running VMs:"))
        .skip(1)
        .any(|l| l.trim().eq_ignore_ascii_case(vmx))
}

/// A file VMware leaves when a VM was suspended or snapshotted. Wada never
/// asks for either; finding one means the folder was used another way, and
/// resuming it could write stale data to the disk. Not the `.vmsd`
/// snapshot index: VMware writes it, empty, at every power-on.
pub fn leftover_state(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".vmss", ".vmsn", ".vmem"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

#[cfg(test)]
mod tests;
