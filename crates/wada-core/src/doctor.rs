//! `wada doctor`: looks at the scanned disks and the host, and says whether the
//! other OS can be booted as a VM, and what stands in the way.

use serde::Serialize;

use crate::classify::Role;
use crate::ntfs::WindowsState;
use crate::probe::Filesystem;
use crate::scan::{DiskScan, PartitionRef, PartitionScan, Scan, Source, TableKind, Usage};

#[derive(Debug, Clone, Serialize)]
pub struct HostInfo {
    pub os: HostOs,
    /// Whether this host can run a VM at all, when Wada knows how to check it.
    pub virtualization: Option<HostVirtualization>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostOs {
    Linux,
    Windows,
    Other,
}

/// What the host offers for running VMs. Each OS has its own facts; in JSON,
/// `kind` says which.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum HostVirtualization {
    Linux(LinuxVirtualization),
    Windows(WindowsVirtualization),
}

/// KVM on a Linux host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinuxVirtualization {
    /// The CPU reports VT-x or AMD-V.
    pub cpu_support: bool,
    /// `/dev/kvm` exists.
    pub kvm_device: bool,
    /// The current user can open `/dev/kvm`.
    pub kvm_accessible: bool,
}

/// Hardware virtualization and Windows Hypervisor Platform on a Windows host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowsVirtualization {
    /// Windows says VT-x or AMD-V is turned on in the firmware
    /// (`PF_VIRT_FIRMWARE_ENABLED`). Windows also says no when its own
    /// hypervisor is running, because the hypervisor then holds the feature.
    pub firmware_enabled: bool,
    /// A hypervisor is running beneath Windows (CPUID leaf 1, ECX bit 31):
    /// usually Windows' own, which Hyper-V, WSL 2, Windows Sandbox and Memory
    /// integrity start; also set when Windows itself runs inside a VM. `None`
    /// on processors where Wada cannot ask.
    pub hypervisor_present: Option<bool>,
    /// Windows Hypervisor Platform, the API other virtualization software
    /// uses to run VMs on Windows' hypervisor.
    pub whp: Whp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Whp {
    /// `WinHvPlatform.dll` is missing: the "Windows Hypervisor Platform"
    /// optional feature is off.
    NotInstalled,
    /// Installed, but it reports no hypervisor it can use: Windows' hypervisor
    /// is not running (Windows was not restarted since the feature was turned
    /// on, or the hypervisor is turned off at boot).
    NoHypervisor,
    /// Installed, and it reports a hypervisor it can use.
    Available,
    /// Wada could not ask.
    Unknown { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Ok,
    Info,
    Warn,
    /// Booting must not go ahead until this is fixed.
    Block,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// Stable identifier, for scripts and the GUI.
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SystemKind {
    Windows,
    Linux,
}

/// An operating system installation found on the disks.
#[derive(Debug, Clone, Serialize)]
pub struct System {
    pub kind: SystemKind,
    pub disk: String,
    pub volumes: Vec<String>,
    pub encrypted: bool,
    /// This is the system Wada is running on.
    pub running_here: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Nothing found blocks booting the other system as a VM.
    Ready,
    /// At least one finding has severity `Block`.
    Blocked,
    /// No other system was found to boot.
    NothingToBoot,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub host: HostInfo,
    pub disks: Vec<DiskScan>,
    pub systems: Vec<System>,
    pub findings: Vec<Finding>,
    pub verdict: Verdict,
}

/// `host` is the machine Wada runs on, which decides which system is the
/// guest and how hints are worded, even when `scan` holds disk images.
pub fn diagnose(host: HostInfo, scan: Scan) -> Report {
    let mut findings = Vec::new();
    let images = scan.source == Source::Images;
    let running = scan.running_system().to_vec();
    let disks = scan.disks;

    for disk in &disks {
        match disk.table {
            TableKind::Unreadable => {
                let error = disk.error.clone().unwrap_or_default();
                let hint = disk
                    .access_denied
                    .then(|| access_hint(host.os, images))
                    .flatten();
                findings.push(finding(
                    Severity::Warn,
                    "disk-unreadable",
                    format!("Could not read {}: {error}", disk.path),
                    hint,
                ));
            }
            TableKind::Mbr => findings.push(finding(
                Severity::Info,
                "mbr-disk",
                format!(
                    "{} uses an old MBR partition table. Wada only supports GPT disks for now.",
                    disk.path
                ),
                None,
            )),
            TableKind::Gpt | TableKind::None => {}
        }
    }

    let systems = find_systems(&disks, &running);
    let guest_kind = match host.os {
        HostOs::Linux => Some(SystemKind::Windows),
        HostOs::Windows => Some(SystemKind::Linux),
        HostOs::Other => None,
    };
    let guests: Vec<&System> = systems
        .iter()
        .filter(|s| Some(s.kind) == guest_kind && !s.running_here)
        .collect();

    if let Some(kind) = guest_kind
        && guests.is_empty()
    {
        findings.push(finding(
            Severity::Info,
            "no-guest",
            format!("No {kind:?} installation was found on the disks Wada could read."),
            None,
        ));
    }

    for guest in &guests {
        check_guest(guest, &disks, host.os, &mut findings);
    }

    match &host.virtualization {
        Some(HostVirtualization::Linux(virt)) => check_linux_virtualization(virt, &mut findings),
        Some(HostVirtualization::Windows(virt)) => {
            check_windows_virtualization(virt, &mut findings);
        }
        None => {}
    }

    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let verdict = if guests.is_empty() {
        Verdict::NothingToBoot
    } else if findings.iter().any(|f| f.severity == Severity::Block) {
        Verdict::Blocked
    } else {
        Verdict::Ready
    };

    Report {
        host,
        disks,
        systems,
        findings,
        verdict,
    }
}

/// What to do when a disk or image could not be opened for lack of rights.
fn access_hint(os: HostOs, images: bool) -> Option<String> {
    if images {
        return Some("Check that your user can read the image file.".to_owned());
    }
    match os {
        HostOs::Linux => Some("Run it with sudo. Wada only reads the disks.".to_owned()),
        HostOs::Windows => Some(
            "Run Wada from a terminal opened as administrator. Wada only reads the disks."
                .to_owned(),
        ),
        HostOs::Other => None,
    }
}

/// Groups partitions into installations. A disk holds a Windows installation
/// when it has an NTFS or BitLocker volume next to a Microsoft reserved,
/// Windows recovery or EFI partition, or when the running Windows is on it;
/// otherwise its NTFS volumes are data drives.
///
/// A system that holds any of `running`, the partitions of the running
/// system, is running here, whatever its kind.
fn find_systems(disks: &[DiskScan], running: &[PartitionRef]) -> Vec<System> {
    let mut systems = Vec::new();
    for disk in disks {
        let has = |role: Role| disk.partitions.iter().any(|p| p.role == role);
        let runs_here = |parts: &[&PartitionScan]| {
            running
                .iter()
                .any(|r| r.disk == disk.path && parts.iter().any(|p| p.number == r.number))
        };

        let windows: Vec<&PartitionScan> = disk
            .partitions
            .iter()
            .filter(|p| p.role.is_windows())
            .collect();
        let windows_running = runs_here(&windows);
        if windows_running
            || !windows.is_empty()
                && (has(Role::MicrosoftReserved) || has(Role::WindowsRecovery) || has(Role::Esp))
        {
            systems.push(System {
                kind: SystemKind::Windows,
                disk: disk.path.clone(),
                volumes: windows.iter().map(|p| label(disk, p)).collect(),
                encrypted: windows
                    .iter()
                    .any(|p| p.filesystem == Filesystem::BitLocker),
                running_here: windows_running,
            });
        }

        let linux: Vec<&PartitionScan> = disk
            .partitions
            .iter()
            .filter(|p| p.role.is_linux())
            .collect();
        if !linux.is_empty() {
            systems.push(System {
                kind: SystemKind::Linux,
                disk: disk.path.clone(),
                volumes: linux.iter().map(|p| label(disk, p)).collect(),
                encrypted: linux.iter().any(|p| p.role == Role::LinuxEncrypted),
                running_here: runs_here(&linux),
            });
        }
    }
    systems
}

fn check_guest(guest: &System, disks: &[DiskScan], os: HostOs, findings: &mut Vec<Finding>) {
    let Some(disk) = disks.iter().find(|d| d.path == guest.disk) else {
        return;
    };
    let guest_parts = disk.partitions.iter().filter(|p| match guest.kind {
        SystemKind::Windows => p.role.is_windows(),
        SystemKind::Linux => p.role.is_linux(),
    });

    for part in guest_parts {
        for usage in &part.in_use {
            let (what, hint) = match usage {
                Usage::Mounted { at } => mounted_guest(os, &disk.path, at),
                Usage::Swap => (
                    "is in use as swap".to_owned(),
                    "Turn the swap off first.".to_owned(),
                ),
                Usage::HeldBy { device } => (
                    format!("is held open by {device}"),
                    format!("Close {device} first."),
                ),
            };
            findings.push(finding(
                Severity::Block,
                "guest-in-use",
                format!(
                    "{} ({:?}) {what}. A VM must never use a partition the host is using: \
                     that corrupts it.",
                    label(disk, part),
                    guest.kind
                ),
                Some(hint),
            ));
        }
    }

    match guest.kind {
        SystemKind::Windows => {
            if guest.encrypted {
                findings.push(finding(
                    Severity::Warn,
                    "bitlocker",
                    "Windows is encrypted with BitLocker. In a VM it will ask for the \
                     recovery key at every boot."
                        .to_owned(),
                    Some(
                        "Keep the 48-digit recovery key at hand: it is in your Microsoft \
                         account, under Devices."
                            .to_owned(),
                    ),
                ));
            }
            check_hibernation(disk, findings);
        }
        SystemKind::Linux => {
            if guest.encrypted {
                findings.push(finding(
                    Severity::Info,
                    "luks",
                    "Linux is encrypted with LUKS. You will type its passphrase in the VM, \
                     as at a normal boot."
                        .to_owned(),
                    None,
                ));
            }
        }
    }

    for esp in disk.partitions.iter().filter(|p| p.role == Role::Esp) {
        if let Some(Usage::Mounted { at }) = esp
            .in_use
            .iter()
            .find(|u| matches!(u, Usage::Mounted { .. }))
        {
            let used = match (os, windows_mount(at)) {
                (HostOs::Windows, WindowsMount::Volume) => "is in use by Windows".to_owned(),
                _ => format!("is mounted by this system at {at}"),
            };
            findings.push(finding(
                Severity::Info,
                "shared-esp",
                format!(
                    "The EFI partition {} {used}. The VM will get its own copy of the boot \
                     files instead of sharing it.",
                    label(disk, esp)
                ),
                None,
            ));
        }
    }

    if disk
        .partitions
        .iter()
        .any(|p| !p.in_use.is_empty() && p.role != Role::Esp)
    {
        findings.push(finding(
            Severity::Info,
            "shared-disk",
            format!(
                "{:?} shares {} with this system. Wada will show the VM only {:?}'s \
                 partitions.",
                guest.kind, disk.path, guest.kind
            ),
            None,
        ));
    }
}

/// Windows must have been shut down fully: a hibernated Windows, or one shut
/// down with Fast Startup, resumes a kernel that still believes it owns the
/// disk as it was, and booting it anywhere else loses or corrupts data.
fn check_hibernation(disk: &DiskScan, findings: &mut Vec<Finding>) {
    let mut hibernated = false;
    let mut dirty_system = false;
    let mut shut_down = Vec::new();
    let mut unknown = Vec::new();

    for part in disk.partitions.iter().filter(|p| p.role.is_windows()) {
        let Some(state) = &part.windows_state else {
            continue;
        };
        let name = label(disk, part);
        match state {
            WindowsState::Hibernated { signature } => {
                hibernated = true;
                findings.push(finding(
                    Severity::Block,
                    "windows-hibernated",
                    format!(
                        "Windows on {name} is hibernated, or was shut down with Fast Startup \
                         (hiberfil.sys starts with \"{signature}\"). Booting it in a VM would \
                         corrupt it."
                    ),
                    Some(
                        "Start Windows, turn off Fast Startup (Control Panel > Power Options > \
                         Choose what the power buttons do), then choose Shut down. Or, in \
                         Windows, run: shutdown /s /t 0. To turn hibernation and Fast \
                         Startup off for good, run powercfg /h off as administrator."
                            .to_owned(),
                    ),
                ));
            }
            WindowsState::Dirty { system_volume } => {
                dirty_system |= system_volume;
                findings.push(finding(
                    Severity::Warn,
                    "windows-dirty",
                    format!(
                        "{name} was not cleanly unmounted: Windows may have crashed or lost \
                         power. Windows will check the disk when it next starts."
                    ),
                    Some(
                        "Start Windows normally, let it finish, then choose Shut down.".to_owned(),
                    ),
                ));
            }
            WindowsState::Clean {
                system_volume: true,
            } => shut_down.push(name),
            WindowsState::Clean {
                system_volume: false,
            } => {}
            WindowsState::Unknown { reason } => unknown.push(format!("{name}: {reason}")),
        }
    }

    if hibernated || dirty_system {
        return;
    }
    let hint = Some(
        "In Windows, turn off Fast Startup (Control Panel > Power Options), and always \
         choose Shut down rather than Hibernate."
            .to_owned(),
    );
    if !unknown.is_empty() {
        findings.push(finding(
            Severity::Warn,
            "hibernation-unchecked",
            format!(
                "Wada could not check whether Windows is hibernated ({}). Booting a \
                 hibernated Windows in a VM can corrupt it.",
                unknown.join("; ")
            ),
            hint,
        ));
    } else if shut_down.is_empty() {
        findings.push(finding(
            Severity::Warn,
            "hibernation-unchecked",
            "Wada could not find the volume Windows is installed on (one with a Windows \
             folder or hiberfil.sys), so it could not check whether Windows is hibernated. \
             Booting a hibernated Windows in a VM can corrupt it."
                .to_owned(),
            hint,
        ));
    } else {
        findings.push(finding(
            Severity::Ok,
            "windows-shut-down",
            format!(
                "Windows was shut down fully, not hibernated ({} checked).",
                shut_down.join(", ")
            ),
            None,
        ));
    }
}

fn check_linux_virtualization(virt: &LinuxVirtualization, findings: &mut Vec<Finding>) {
    if !virt.cpu_support {
        findings.push(finding(
            Severity::Block,
            "no-cpu-virtualization",
            "The CPU does not report hardware virtualization (VT-x or AMD-V).".to_owned(),
            Some("Turn on Intel VT-x or AMD SVM in your firmware (BIOS/UEFI) settings.".to_owned()),
        ));
    } else if !virt.kvm_device {
        findings.push(finding(
            Severity::Block,
            "no-kvm",
            "/dev/kvm does not exist, so KVM is not available.".to_owned(),
            Some("Load the module: sudo modprobe kvm_intel (or kvm_amd).".to_owned()),
        ));
    } else if !virt.kvm_accessible {
        findings.push(finding(
            Severity::Warn,
            "kvm-permission",
            "You cannot open /dev/kvm as this user.".to_owned(),
            Some("Add yourself to the kvm group: sudo usermod -aG kvm $USER".to_owned()),
        ));
    } else {
        findings.push(finding(
            Severity::Ok,
            "kvm",
            "KVM hardware virtualization is available.".to_owned(),
            None,
        ));
    }
}

const FIRMWARE_HINT: &str = "Turn on Intel VT-x (Intel Virtualization Technology) or AMD SVM \
     (AMD-V) in your firmware (BIOS/UEFI) settings. To get there from Windows: Settings > System \
     > Recovery (Windows 10: Update & Security > Recovery) > Advanced startup > Restart now, then \
     Troubleshoot > Advanced options > UEFI Firmware Settings.";

const ENABLE_WHP: &str = "turn on \"Windows Hypervisor Platform\" in Turn Windows features on \
     or off (run optionalfeatures.exe), or run in a terminal opened as administrator: dism \
     /online /enable-feature /featurename:HypervisorPlatform. Then restart Windows.";

/// Whether this Windows host can run a VM at all.
///
/// The Windows backends reach the CPU's virtualization in two ways. VMware
/// Workstation and VirtualBox use VT-x or AMD-V directly while no hypervisor
/// runs beneath Windows; while one does, it holds the CPU feature, and they can
/// only run VMs through Windows Hypervisor Platform (WHP). QEMU always needs
/// WHP. So:
///
/// - WHP has a hypervisor it can use: every backend can run. Ok.
/// - A hypervisor runs but WHP cannot use it: no backend can reach the CPU.
///   Block.
/// - No hypervisor, virtualization on in the firmware: VMware Workstation and
///   VirtualBox, the first backends, can run; only QEMU, a later one, needs
///   WHP. Warn rather than block.
/// - No hypervisor, virtualization off in the firmware: nothing can run. Block.
/// - Virtualization off, and Wada cannot ask the CPU whether a hypervisor runs
///   (not x86_64): Windows also says "off" while its hypervisor runs, so this
///   only warns.
/// - Wada could not ask WHP: warn, as for other checks Wada could not make.
///
/// So `whp-off` and `whp-unavailable` block only when a hypervisor runs.
fn check_windows_virtualization(virt: &WindowsVirtualization, findings: &mut Vec<Finding>) {
    if virt.whp == Whp::Available {
        findings.push(finding(
            Severity::Ok,
            "whp",
            "Hardware virtualization is on, and Windows Hypervisor Platform can run VMs."
                .to_owned(),
            None,
        ));
        return;
    }

    let hypervisor = virt.hypervisor_present == Some(true);
    if !hypervisor && !virt.firmware_enabled {
        if virt.hypervisor_present == Some(false) {
            findings.push(finding(
                Severity::Block,
                "no-cpu-virtualization",
                "Hardware virtualization (Intel VT-x or AMD-V) is turned off in the firmware, \
                 or the CPU does not have it, so no VM can run."
                    .to_owned(),
                Some(FIRMWARE_HINT.to_owned()),
            ));
        } else {
            findings.push(finding(
                Severity::Warn,
                "virtualization-unchecked",
                "Windows says hardware virtualization is turned off in the firmware, but it \
                 says the same while its own hypervisor is running, and Wada cannot check for \
                 one on this processor."
                    .to_owned(),
                Some(format!(
                    "If no VM will start, check the firmware: {FIRMWARE_HINT} If that is \
                     already on, {ENABLE_WHP}"
                )),
            ));
        }
        return;
    }

    // From here the CPU's virtualization is usable: by the hypervisor beneath
    // Windows, or directly.
    let (severity, reach) = if hypervisor {
        (
            Severity::Block,
            "A hypervisor is running beneath Windows (Hyper-V, WSL 2, Windows Sandbox and \
             Memory integrity start one), so VMware Workstation and VirtualBox can only run \
             VMs through Windows Hypervisor Platform",
        )
    } else {
        (
            Severity::Warn,
            "Hardware virtualization is on, so VMware Workstation and VirtualBox can run VMs \
             without Windows Hypervisor Platform; QEMU cannot",
        )
    };
    let only_qemu = if hypervisor {
        ""
    } else {
        "Only needed for QEMU: "
    };
    match &virt.whp {
        Whp::Available => {}
        Whp::NotInstalled => findings.push(finding(
            severity,
            "whp-off",
            format!("Windows Hypervisor Platform is turned off. {reach}."),
            Some(if hypervisor {
                capitalize(ENABLE_WHP)
            } else {
                format!(
                    "{only_qemu}{ENABLE_WHP} VMware Workstation and VirtualBox then run their \
                     VMs through it too."
                )
            }),
        )),
        Whp::NoHypervisor => findings.push(finding(
            severity,
            "whp-unavailable",
            format!(
                "Windows Hypervisor Platform is turned on but finds no hypervisor it can use. \
                 {reach}."
            ),
            Some(if hypervisor {
                "Restart Windows if you just turned on Windows Hypervisor Platform. If this \
                 Windows is itself running in a VM, run Wada on the real computer instead."
                    .to_owned()
            } else {
                format!(
                    "{only_qemu}restart Windows if you just turned on Windows Hypervisor \
                     Platform. If Windows' hypervisor is turned off at boot, run in a terminal \
                     opened as administrator: bcdedit /set hypervisorlaunchtype auto, then \
                     restart Windows."
                )
            }),
        )),
        Whp::Unknown { reason } => findings.push(finding(
            Severity::Warn,
            "whp-unchecked",
            format!("Wada could not check Windows Hypervisor Platform ({reason}). {reach}."),
            Some(
                "Check that \"Windows Hypervisor Platform\" is on in Turn Windows features on \
                 or off (run optionalfeatures.exe)."
                    .to_owned(),
            ),
        )),
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// What a guest partition on `disk` that the host has mounted at `at` means,
/// and how to release it, in the host's words.
fn mounted_guest(os: HostOs, disk: &str, at: &str) -> (String, String) {
    if os != HostOs::Windows {
        return (
            format!("is mounted at {at}"),
            format!(
                "Unmount it (sudo umount {at}), and mark it noauto in /etc/fstab \
                 so it stays unmounted."
            ),
        );
    }
    // Windows makes a volume of a partition typed "basic data", as some Linux
    // installers type theirs, and often gives it a drive letter; a
    // third-party ext4 driver can then mount it.
    let remove = "In Disk Management, right-click the partition, choose Change Drive \
                  Letter and Paths, and remove";
    match windows_mount(at) {
        WindowsMount::Letter(letter) => (
            format!("has the drive letter {letter}:"),
            format!(
                "{remove} the drive letter. Or, in a terminal opened as administrator, \
                 run: mountvol {letter}: /D"
            ),
        ),
        WindowsMount::Folder(folder) => {
            let folder = if folder.contains(' ') {
                format!("\"{folder}\"")
            } else {
                folder.to_owned()
            };
            (
                format!("is mounted at {at}"),
                format!(
                    "{remove} the folder path. Or, in a terminal opened as administrator, \
                     run: mountvol {folder} /D"
                ),
            )
        }
        WindowsMount::Volume => (
            format!("is a volume Windows is using ({at})"),
            format!(
                "Stop any program that lets Windows read Linux partitions, such as an ext4 \
                 driver. If WSL is using the disk (wsl --mount), run: wsl --unmount {disk}"
            ),
        ),
    }
}

/// The ways Windows can be using a volume, from the `at` of a
/// `Usage::Mounted` that the Windows scanner recorded.
#[derive(Debug, PartialEq, Eq)]
enum WindowsMount<'a> {
    /// `E:\`.
    Letter(char),
    /// `D:\Linux\`, without its trailing backslash.
    Folder(&'a str),
    /// No drive letter or folder: `at` is the volume's name, `\\?\Volume{GUID}\`.
    Volume,
}

fn windows_mount(at: &str) -> WindowsMount<'_> {
    if at.starts_with(r"\\?\") {
        return WindowsMount::Volume;
    }
    let path = at.trim_end_matches('\\');
    let mut chars = path.chars();
    match (chars.next(), chars.next(), chars.next()) {
        (Some(letter), Some(':'), None) if letter.is_ascii_alphabetic() => {
            WindowsMount::Letter(letter.to_ascii_uppercase())
        }
        _ => WindowsMount::Folder(path),
    }
}

/// The partition's device path, or `disk#number` when it has none (images).
pub fn label(disk: &DiskScan, part: &PartitionScan) -> String {
    part.path
        .clone()
        .unwrap_or_else(|| format!("{}#{}", disk.path, part.number))
}

fn finding(
    severity: Severity,
    code: &'static str,
    message: String,
    hint: Option<String>,
) -> Finding {
    Finding {
        severity,
        code,
        message,
        hint,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use super::*;
    use crate::gpt::COMMON_SECTOR_SIZES;
    use crate::guid::types;
    use crate::scan::scan_disk;
    use crate::testutil::{DiskImage, NtfsImage, Part};

    fn windows_part() -> Part {
        Part::new(types::MICROSOFT_BASIC_DATA, 6144, 40959, "Windows")
    }

    /// A Windows partition holding `volume`.
    fn ntfs(volume: NtfsImage) -> Part {
        windows_part().with_content(volume.build())
    }

    /// Windows, shut down fully with hibernation turned on.
    fn shut_down() -> Part {
        ntfs(NtfsImage::new().hiberfil(&[0; 8]).windows_dir())
    }

    /// ESP, MSR, `windows` as partition 3 and an ext4 Linux as partition 4,
    /// scanned as the disk `path`, whose partitions are named by `part_path`.
    fn scan_dual_boot(windows: Part, path: &str, part_path: impl Fn(u32) -> String) -> DiskScan {
        let image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(Part::new(types::EFI_SYSTEM, 2048, 4095, "EFI").with_fs(Filesystem::Fat))
            .partition(Part::new(types::MICROSOFT_RESERVED, 4096, 6143, "MSR"))
            .partition(windows)
            .partition(
                Part::new(types::LINUX_FILESYSTEM, 40960, 120000, "arch").with_fs(Filesystem::Ext),
            )
            .build();
        let mut disk = scan_disk(&mut Cursor::new(image), path.into(), &COMMON_SECTOR_SIZES);
        for part in &mut disk.partitions {
            part.path = Some(part_path(part.number));
        }
        disk
    }

    /// A dual boot as the Linux host sees it, from its Linux.
    fn dual_boot(windows: Part) -> DiskScan {
        let mut disk = scan_dual_boot(windows, "/dev/sda", |n| format!("/dev/sda{n}"));
        disk.partitions[0]
            .in_use
            .push(Usage::Mounted { at: "/boot".into() });
        disk.partitions[3]
            .in_use
            .push(Usage::Mounted { at: "/".into() });
        disk
    }

    const DRIVE0: &str = r"\\.\PhysicalDrive0";

    /// A dual boot as the Windows host sees it, from the Windows on
    /// partition 3 (`C:`), on `\\.\PhysicalDrive{number}`.
    fn windows_dual_boot(number: u32, windows: Part) -> DiskScan {
        let path = format!(r"\\.\PhysicalDrive{number}");
        let mut disk = scan_dual_boot(windows, &path, |n| format!("{path} partition {n}"));
        disk.partitions[0].in_use.push(Usage::Mounted {
            at: format!(r"\\?\Volume{{esp{number}}}\"),
        });
        disk
    }

    /// This computer's disks, with the running system on partition `number`
    /// of `disk`.
    fn host_scan(disks: Vec<DiskScan>, disk: &str, number: u32) -> Scan {
        Scan {
            disks,
            source: Source::Host {
                running_system: vec![PartitionRef {
                    disk: disk.into(),
                    number,
                }],
                root: None,
            },
        }
    }

    /// The Linux host's disk, running from `/dev/sda4`.
    fn on_linux(disk: DiskScan) -> Scan {
        host_scan(vec![disk], "/dev/sda", 4)
    }

    fn linux_host(kvm: bool) -> HostInfo {
        linux_virt(true, kvm, kvm)
    }

    fn linux_virt(cpu_support: bool, kvm_device: bool, kvm_accessible: bool) -> HostInfo {
        HostInfo {
            os: HostOs::Linux,
            virtualization: Some(HostVirtualization::Linux(LinuxVirtualization {
                cpu_support,
                kvm_device,
                kvm_accessible,
            })),
        }
    }

    /// A Windows host whose Hyper-V runs and lets other software run VMs.
    fn windows_host() -> HostInfo {
        windows_virt(false, Some(true), Whp::Available)
    }

    fn windows_virt(
        firmware_enabled: bool,
        hypervisor_present: Option<bool>,
        whp: Whp,
    ) -> HostInfo {
        HostInfo {
            os: HostOs::Windows,
            virtualization: Some(HostVirtualization::Windows(WindowsVirtualization {
                firmware_enabled,
                hypervisor_present,
                whp,
            })),
        }
    }

    fn get<'a>(report: &'a Report, code: &str) -> &'a Finding {
        report
            .findings
            .iter()
            .find(|f| f.code == code)
            .unwrap_or_else(|| panic!("no {code} finding in {:#?}", report.findings))
    }

    fn hint<'a>(report: &'a Report, code: &str) -> &'a str {
        get(report, code).hint.as_deref().unwrap_or_default()
    }

    fn codes(report: &Report) -> Vec<&'static str> {
        report.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn a_clean_dual_boot_is_ready() {
        let report = diagnose(linux_host(true), on_linux(dual_boot(shut_down())));
        assert_eq!(report.verdict, Verdict::Ready);
        assert_eq!(report.systems.len(), 2);
        assert!(
            report
                .systems
                .iter()
                .any(|s| s.kind == SystemKind::Linux && s.running_here)
        );
        let codes = codes(&report);
        assert!(codes.contains(&"kvm"));
        assert!(codes.contains(&"shared-esp"));
        assert!(codes.contains(&"shared-disk"));
        assert!(codes.contains(&"windows-shut-down"));
        assert!(!codes.contains(&"hibernation-unchecked"));
        assert!(!codes.contains(&"bitlocker"));
    }

    #[test]
    fn a_hibernated_windows_blocks() {
        let windows = ntfs(NtfsImage::new().hiberfil(b"HIBR").windows_dir());
        let report = diagnose(linux_host(true), on_linux(dual_boot(windows)));
        assert_eq!(report.verdict, Verdict::Blocked);
        let first = &report.findings[0];
        assert_eq!(first.code, "windows-hibernated");
        assert!(first.message.contains("/dev/sda3"));
        assert!(first.message.contains("HIBR"));
        assert!(first.hint.as_deref().unwrap().contains("Fast Startup"));
        let codes = codes(&report);
        assert!(!codes.contains(&"windows-shut-down"));
        assert!(!codes.contains(&"hibernation-unchecked"));
    }

    #[test]
    fn a_dirty_windows_warns() {
        let windows = ntfs(NtfsImage::new().windows_dir().dirty());
        let report = diagnose(linux_host(true), on_linux(dual_boot(windows)));
        assert_eq!(report.verdict, Verdict::Ready);
        let codes = codes(&report);
        assert!(codes.contains(&"windows-dirty"));
        assert!(!codes.contains(&"windows-shut-down"));
        assert!(!codes.contains(&"hibernation-unchecked"));
    }

    #[test]
    fn hibernation_is_unchecked_without_a_system_volume() {
        // An NTFS volume with neither a Windows folder nor hiberfil.sys: a
        // missing hiberfil.sys there proves nothing.
        let report = diagnose(
            linux_host(true),
            on_linux(dual_boot(ntfs(NtfsImage::new()))),
        );
        let found = report
            .findings
            .iter()
            .find(|f| f.code == "hibernation-unchecked")
            .unwrap();
        assert_eq!(found.severity, Severity::Warn);
        assert!(found.message.contains("could not find"));
        assert!(!codes(&report).contains(&"windows-shut-down"));
    }

    #[test]
    fn an_unreadable_windows_volume_is_unchecked() {
        let report = diagnose(
            linux_host(true),
            on_linux(dual_boot(windows_part().with_fs(Filesystem::Ntfs))),
        );
        let found = report
            .findings
            .iter()
            .find(|f| f.code == "hibernation-unchecked")
            .unwrap();
        assert!(
            found
                .message
                .contains("/dev/sda3: the NTFS volume looks damaged")
        );
    }

    #[test]
    fn a_mounted_windows_partition_blocks() {
        let mut disk = dual_boot(shut_down());
        disk.partitions[2].in_use.push(Usage::Mounted {
            at: "/mnt/c".into(),
        });
        let report = diagnose(linux_host(true), on_linux(disk));
        assert_eq!(report.verdict, Verdict::Blocked);
        let first = &report.findings[0];
        assert_eq!(first.code, "guest-in-use");
        assert!(
            first
                .message
                .contains("/dev/sda3 (Windows) is mounted at /mnt/c.")
        );
        assert_eq!(
            first.hint.as_deref(),
            Some(
                "Unmount it (sudo umount /mnt/c), and mark it noauto in /etc/fstab so it \
                 stays unmounted."
            )
        );
        assert_eq!(
            get(&report, "shared-esp").message,
            "The EFI partition /dev/sda1 is mounted by this system at /boot. The VM will \
             get its own copy of the boot files instead of sharing it."
        );
    }

    #[test]
    fn bitlocker_warns_but_does_not_block() {
        let windows = windows_part().with_fs(Filesystem::BitLocker);
        let report = diagnose(linux_host(true), on_linux(dual_boot(windows)));
        assert_eq!(report.verdict, Verdict::Ready);
        assert!(codes(&report).contains(&"bitlocker"));
        let unchecked = report
            .findings
            .iter()
            .find(|f| f.code == "hibernation-unchecked")
            .unwrap();
        assert!(unchecked.message.contains("BitLocker"));
    }

    #[test]
    fn missing_kvm_blocks() {
        let report = diagnose(linux_host(false), on_linux(dual_boot(shut_down())));
        assert_eq!(report.verdict, Verdict::Blocked);
        assert!(codes(&report).contains(&"no-kvm"));
    }

    /// The one virtualization finding for `host`, on an otherwise ready dual
    /// boot, as (severity, code, message, hint).
    fn virtualization_finding(host: HostInfo) -> (Severity, &'static str, String, String) {
        let scan = match host.os {
            HostOs::Windows => {
                let mut disk = windows_dual_boot(0, shut_down());
                disk.partitions[2]
                    .in_use
                    .push(Usage::Mounted { at: r"C:\".into() });
                host_scan(vec![disk], DRIVE0, 3)
            }
            _ => on_linux(dual_boot(shut_down())),
        };
        let report = diagnose(host, scan);
        let virt: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| !matches!(f.code, "shared-esp" | "shared-disk" | "windows-shut-down"))
            .collect();
        assert_eq!(virt.len(), 1, "{virt:#?}");
        let f = virt[0];
        let blocked = f.severity == Severity::Block;
        assert_eq!(report.verdict == Verdict::Blocked, blocked);
        (
            f.severity,
            f.code,
            f.message.clone(),
            f.hint.clone().unwrap_or_default(),
        )
    }

    #[test]
    fn linux_virtualization_findings_are_unchanged() {
        let cases = [
            (
                linux_virt(false, true, true),
                Severity::Block,
                "no-cpu-virtualization",
                "The CPU does not report hardware virtualization (VT-x or AMD-V).",
                "Turn on Intel VT-x or AMD SVM in your firmware (BIOS/UEFI) settings.",
            ),
            (
                linux_virt(true, false, false),
                Severity::Block,
                "no-kvm",
                "/dev/kvm does not exist, so KVM is not available.",
                "Load the module: sudo modprobe kvm_intel (or kvm_amd).",
            ),
            (
                linux_virt(true, true, false),
                Severity::Warn,
                "kvm-permission",
                "You cannot open /dev/kvm as this user.",
                "Add yourself to the kvm group: sudo usermod -aG kvm $USER",
            ),
            (
                linux_virt(true, true, true),
                Severity::Ok,
                "kvm",
                "KVM hardware virtualization is available.",
                "",
            ),
        ];
        for (host, severity, code, message, hint) in cases {
            assert_eq!(
                virtualization_finding(host),
                (severity, code, message.to_owned(), hint.to_owned())
            );
        }
    }

    #[test]
    fn windows_virtualization_findings() {
        use Severity::{Block, Ok, Warn};
        let unknown = || Whp::Unknown {
            reason: "access denied".into(),
        };
        // (firmware enabled, hypervisor present, WHP) -> (severity, code)
        let cases = [
            // WHP can run VMs: whatever else Windows says.
            (false, Some(true), Whp::Available, Ok, "whp"),
            (true, Some(false), Whp::Available, Ok, "whp"),
            (false, None, Whp::Available, Ok, "whp"),
            // Virtualization is off and no hypervisor holds it.
            (
                false,
                Some(false),
                Whp::NotInstalled,
                Block,
                "no-cpu-virtualization",
            ),
            (
                false,
                Some(false),
                Whp::NoHypervisor,
                Block,
                "no-cpu-virtualization",
            ),
            (
                false,
                Some(false),
                unknown(),
                Block,
                "no-cpu-virtualization",
            ),
            // A hypervisor holds the CPU, and WHP cannot reach it.
            (false, Some(true), Whp::NotInstalled, Block, "whp-off"),
            (
                false,
                Some(true),
                Whp::NoHypervisor,
                Block,
                "whp-unavailable",
            ),
            (false, Some(true), unknown(), Warn, "whp-unchecked"),
            // The CPU is free: VMware Workstation and VirtualBox can use it.
            (true, Some(false), Whp::NotInstalled, Warn, "whp-off"),
            (
                true,
                Some(false),
                Whp::NoHypervisor,
                Warn,
                "whp-unavailable",
            ),
            (true, Some(false), unknown(), Warn, "whp-unchecked"),
            (true, None, Whp::NotInstalled, Warn, "whp-off"),
            // Not x86_64: "off" may mean a hypervisor holds it.
            (
                false,
                None,
                Whp::NotInstalled,
                Warn,
                "virtualization-unchecked",
            ),
            (
                false,
                None,
                Whp::NoHypervisor,
                Warn,
                "virtualization-unchecked",
            ),
        ];
        for (firmware, hypervisor, whp, severity, code) in cases {
            let label = format!("{firmware} {hypervisor:?} {whp:?}");
            let (got_severity, got_code, message, hint) =
                virtualization_finding(windows_virt(firmware, hypervisor, whp));
            assert_eq!((got_severity, got_code), (severity, code), "{label}");
            assert!(!message.is_empty(), "{label}");
            if severity != Ok {
                assert!(!hint.is_empty(), "{label}");
            }
        }
    }

    #[test]
    fn windows_virtualization_hints() {
        let (_, _, message, hint) =
            virtualization_finding(windows_virt(false, Some(false), Whp::NotInstalled));
        assert!(message.contains("turned off in the firmware"));
        assert!(hint.contains("AMD SVM"));
        assert!(hint.contains("UEFI Firmware Settings"));

        let (_, _, message, hint) =
            virtualization_finding(windows_virt(false, Some(true), Whp::NotInstalled));
        assert!(message.starts_with("Windows Hypervisor Platform is turned off."));
        assert!(message.contains("can only run VMs through Windows Hypervisor Platform"));
        assert!(hint.starts_with("Turn on \"Windows Hypervisor Platform\""));
        assert!(hint.contains("optionalfeatures.exe"));
        assert!(hint.contains("dism /online /enable-feature /featurename:HypervisorPlatform"));

        let (_, _, message, hint) =
            virtualization_finding(windows_virt(true, Some(false), Whp::NotInstalled));
        assert!(message.contains("can run VMs without Windows Hypervisor Platform; QEMU cannot"));
        assert!(hint.starts_with("Only needed for QEMU: turn on"));

        let (_, _, _, hint) =
            virtualization_finding(windows_virt(true, Some(false), Whp::NoHypervisor));
        assert!(hint.contains("bcdedit /set hypervisorlaunchtype auto"));

        let (_, _, message, _) = virtualization_finding(windows_virt(
            false,
            Some(true),
            Whp::Unknown {
                reason: "access denied".into(),
            },
        ));
        assert!(message.contains("(access denied)"));
    }

    #[test]
    fn virtualization_json_says_which_os() {
        let json = |host: HostInfo| serde_json::to_value(host.virtualization).unwrap();
        assert_eq!(
            json(linux_host(true)),
            serde_json::json!({
                "kind": "linux",
                "cpu_support": true,
                "kvm_device": true,
                "kvm_accessible": true,
            })
        );
        assert_eq!(
            json(windows_virt(true, None, Whp::NotInstalled)),
            serde_json::json!({
                "kind": "windows",
                "firmware_enabled": true,
                "hypervisor_present": null,
                "whp": { "state": "not-installed" },
            })
        );
        assert_eq!(
            json(windows_virt(
                false,
                Some(true),
                Whp::Unknown { reason: "x".into() }
            ))["whp"],
            serde_json::json!({ "state": "unknown", "reason": "x" })
        );
    }

    #[test]
    fn an_ntfs_data_drive_is_not_windows() {
        let image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(
                Part::new(types::MICROSOFT_BASIC_DATA, 2048, 100000, "Games")
                    .with_fs(Filesystem::Ntfs),
            )
            .build();
        let disk = scan_disk(
            &mut Cursor::new(image),
            "/dev/sdb".into(),
            &COMMON_SECTOR_SIZES,
        );
        let report = diagnose(linux_host(true), on_linux(disk));
        assert!(report.systems.is_empty());
        assert_eq!(report.verdict, Verdict::NothingToBoot);
    }

    #[test]
    fn a_windows_host_boots_its_linux() {
        let mut disk = windows_dual_boot(0, shut_down());
        disk.partitions[2]
            .in_use
            .push(Usage::Mounted { at: r"C:\".into() });
        let report = diagnose(windows_host(), host_scan(vec![disk], DRIVE0, 3));

        assert_eq!(report.verdict, Verdict::Ready);
        let windows = report
            .systems
            .iter()
            .find(|s| s.kind == SystemKind::Windows)
            .unwrap();
        assert!(windows.running_here);
        let linux = report
            .systems
            .iter()
            .find(|s| s.kind == SystemKind::Linux)
            .unwrap();
        assert!(!linux.running_here);
        let codes = codes(&report);
        // C: is the host's own, not a guest's partition in use.
        assert!(!codes.contains(&"guest-in-use"));
        // Windows is the host: nothing about booting it.
        assert!(!codes.contains(&"windows-shut-down"));
        assert!(!codes.contains(&"no-guest"));
        assert!(codes.contains(&"shared-disk"));
        // Windows keeps a volume on its EFI partition, with no drive letter.
        assert_eq!(
            get(&report, "shared-esp").message,
            r"The EFI partition \\.\PhysicalDrive0 partition 1 is in use by Windows. The VM will get its own copy of the boot files instead of sharing it."
        );
    }

    #[test]
    fn a_second_windows_is_not_the_running_one() {
        let mut running = windows_dual_boot(0, shut_down());
        running.partitions[2]
            .in_use
            .push(Usage::Mounted { at: r"C:\".into() });
        let mut other = windows_dual_boot(1, shut_down());
        other.partitions[2]
            .in_use
            .push(Usage::Mounted { at: r"D:\".into() });
        let report = diagnose(windows_host(), host_scan(vec![running, other], DRIVE0, 3));

        let windows: Vec<(&str, bool)> = report
            .systems
            .iter()
            .filter(|s| s.kind == SystemKind::Windows)
            .map(|s| (s.disk.as_str(), s.running_here))
            .collect();
        assert_eq!(
            windows,
            [
                (r"\\.\PhysicalDrive0", true),
                (r"\\.\PhysicalDrive1", false)
            ]
        );
        // On a Windows host only Linux is a guest, so the other Windows'
        // D: does not block.
        assert_eq!(report.verdict, Verdict::Ready);
        assert!(!codes(&report).contains(&"guest-in-use"));
    }

    #[test]
    fn the_running_windows_counts_without_a_system_partition_beside_it() {
        // Windows on a disk of its own, with its EFI partition on another
        // disk: without the host's word it would look like a data drive.
        let image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(shut_down())
            .build();
        let path = r"\\.\PhysicalDrive1";
        let disk = scan_disk(&mut Cursor::new(image), path.into(), &COMMON_SECTOR_SIZES);
        let report = diagnose(windows_host(), host_scan(vec![disk], path, 1));
        assert_eq!(report.systems.len(), 1);
        assert_eq!(report.systems[0].kind, SystemKind::Windows);
        assert!(report.systems[0].running_here);
        assert_eq!(report.verdict, Verdict::NothingToBoot);
    }

    #[test]
    fn the_running_system_is_never_a_guest() {
        // Should the host's partition ever look like the guest's kind, it is
        // still not offered as a guest.
        let disk = windows_dual_boot(0, shut_down());
        let report = diagnose(windows_host(), host_scan(vec![disk], DRIVE0, 4));
        assert_eq!(report.verdict, Verdict::NothingToBoot);
        assert!(codes(&report).contains(&"no-guest"));
    }

    #[test]
    fn images_have_no_running_system() {
        let scan = Scan {
            disks: vec![scan_dual_boot(shut_down(), "dual.img", |_| String::new())],
            source: Source::Images,
        };
        let report = diagnose(windows_host(), scan);
        assert!(report.systems.iter().all(|s| !s.running_here));
        assert_eq!(report.verdict, Verdict::Ready);
    }

    #[test]
    fn a_root_over_two_disks_runs_from_both() {
        // A RAID1 or LVM root with one member on each disk.
        let image = DiskImage::new(64 * 1024 * 1024, 512)
            .partition(
                Part::new(types::LINUX_FILESYSTEM, 2048, 100000, "raid")
                    .with_fs(Filesystem::LinuxRaid),
            )
            .build();
        let sdb = scan_disk(
            &mut Cursor::new(image),
            "/dev/sdb".into(),
            &COMMON_SECTOR_SIZES,
        );
        let at = |disk: &str, number| PartitionRef {
            disk: disk.into(),
            number,
        };
        let scan = Scan {
            disks: vec![dual_boot(shut_down()), sdb],
            source: Source::Host {
                running_system: vec![at("/dev/sda", 4), at("/dev/sdb", 1)],
                root: None,
            },
        };
        let report = diagnose(linux_host(true), scan);
        let linux: Vec<(&str, bool)> = report
            .systems
            .iter()
            .filter(|s| s.kind == SystemKind::Linux)
            .map(|s| (s.disk.as_str(), s.running_here))
            .collect();
        assert_eq!(linux, [("/dev/sda", true), ("/dev/sdb", true)]);
        assert_eq!(report.verdict, Verdict::Ready);
    }

    /// A Windows host whose Linux partition Windows has mounted at `at`.
    fn linux_mounted_by_windows(at: &str) -> Report {
        let mut disk = windows_dual_boot(0, shut_down());
        disk.partitions[2]
            .in_use
            .push(Usage::Mounted { at: r"C:\".into() });
        disk.partitions[3]
            .in_use
            .push(Usage::Mounted { at: at.into() });
        let report = diagnose(windows_host(), host_scan(vec![disk], DRIVE0, 3));
        assert_eq!(report.verdict, Verdict::Blocked);
        assert_eq!(report.findings[0].code, "guest-in-use");
        let hint = hint(&report, "guest-in-use");
        for linux_only in ["sudo", "umount", "fstab"] {
            assert!(!hint.contains(linux_only), "{hint}");
        }
        report
    }

    #[test]
    fn a_linux_partition_with_a_drive_letter_blocks_on_windows() {
        let report = linux_mounted_by_windows(r"E:\");
        let found = get(&report, "guest-in-use");
        assert!(
            found
                .message
                .starts_with(r"\\.\PhysicalDrive0 partition 4 (Linux) has the drive letter E:.")
        );
        let hint = found.hint.as_deref().unwrap();
        assert!(hint.contains("Disk Management"));
        assert!(hint.contains("Change Drive Letter and Paths"));
        assert!(hint.ends_with("run: mountvol E: /D"));
    }

    #[test]
    fn a_linux_partition_in_a_folder_blocks_on_windows() {
        let report = linux_mounted_by_windows(r"D:\Linux disks\arch\");
        assert!(
            hint(&report, "guest-in-use").ends_with(r#"run: mountvol "D:\Linux disks\arch" /D"#)
        );
    }

    #[test]
    fn a_linux_volume_without_a_letter_blocks_on_windows() {
        let report = linux_mounted_by_windows(r"\\?\Volume{1234}\");
        let found = get(&report, "guest-in-use");
        assert!(
            found
                .message
                .contains(r"is a volume Windows is using (\\?\Volume{1234}\)")
        );
        assert!(
            found
                .hint
                .as_deref()
                .unwrap()
                .ends_with(r"run: wsl --unmount \\.\PhysicalDrive0")
        );
    }

    fn unreadable_hint(host: HostInfo, source: Source, error: io::ErrorKind) -> Option<String> {
        let disk = DiskScan::open_failed("disk".into(), &io::Error::from(error));
        let report = diagnose(
            host,
            Scan {
                disks: vec![disk],
                source,
            },
        );
        get(&report, "disk-unreadable").hint.clone()
    }

    #[test]
    fn an_unreadable_disk_hint_fits_the_host() {
        let host = || Source::Host {
            running_system: Vec::new(),
            root: None,
        };
        let denied = io::ErrorKind::PermissionDenied;
        assert_eq!(
            unreadable_hint(linux_host(true), host(), denied).as_deref(),
            Some("Run it with sudo. Wada only reads the disks.")
        );
        let windows = unreadable_hint(windows_host(), host(), denied).unwrap();
        assert!(windows.contains("terminal opened as administrator"));
        assert!(!windows.contains("sudo"));
        for os in [linux_host(true), windows_host()] {
            let image = unreadable_hint(os, Source::Images, denied).unwrap();
            assert!(image.contains("image file"), "{image}");
            assert!(!image.contains("sudo") && !image.contains("administrator"));
        }
        assert_eq!(
            unreadable_hint(windows_host(), host(), io::ErrorKind::NotFound),
            None
        );
    }

    #[test]
    fn reads_windows_mount_paths() {
        assert_eq!(windows_mount(r"e:\"), WindowsMount::Letter('E'));
        assert_eq!(windows_mount("E:"), WindowsMount::Letter('E'));
        assert_eq!(windows_mount(r"D:\mnt\"), WindowsMount::Folder(r"D:\mnt"));
        assert_eq!(windows_mount(r"\\?\Volume{x}\"), WindowsMount::Volume);
    }
}
