//! Hyper-V as the engine for a Linux guest on a Windows host: the VM's
//! settings and the environment Wada's PowerShell script reads.
//! Pure text, so every platform tests it. See
//! docs/design/windows-host-hyperv.md.

use thiserror::Error;

pub mod shared;

/// Run by Windows PowerShell with `WADA_HV_ACTION` set to one of
/// [`Action`]. Values reach it only through the environment.
pub const SCRIPT: &str = include_str!("hyperv/wada-hyperv.ps1");
pub const SCRIPT_NAME: &str = "wada-hyperv.ps1";

/// Files in the VM folder that Wada writes before every start.
pub const BOOT_VHDX: &str = "boot.vhdx";
pub const TRANSFER_VHDX: &str = "transfer.vhdx";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Hyper-V's Default Switch: NAT to the internet and LAN. The guest
    /// reaches the host's services that listen on its switch address, not
    /// those bound to localhost.
    DefaultSwitch,
    /// No network adapter.
    Off,
}

#[derive(Debug, Clone)]
pub struct Settings<'a> {
    /// The enrollment id: eight hex digits.
    pub id: &'a str,
    pub memory_mib: u32,
    pub cpus: u8,
    pub network: Network,
    /// Give the VM a partition of the host's GPU.
    pub gpu: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SettingsError {
    #[error("the enrollment id must be eight hex digits")]
    Id,
    #[error("the VM's memory must be a multiple of 4 MiB between 1 GiB and 128 GiB")]
    Memory,
    #[error("the VM needs 1 to 64 virtual CPUs")]
    Cpus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Prints `gpu=<name>` for each GPU Hyper-V can partition. Fails when
    /// Hyper-V is off.
    Check,
    /// Writes the GPU transfer disk when the host's driver files changed.
    Transfer,
    /// Creates or updates the VM and attaches its disks; prints `id=<VM id>`.
    Configure,
    /// Starts the configured VM.
    Boot,
    /// Configure, then Boot.
    Start,
    /// Waits until the VM is off, then detaches the physical disk.
    Wait,
    /// Prints the VM's state: `Off`, `Running`, ... or `Missing`.
    State,
    /// Detaches the physical disk from a VM that is off.
    Detach,
    /// Deletes the VM, not its folder. It must be off.
    Remove,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Check => "check",
            Action::Transfer => "transfer",
            Action::Configure => "configure",
            Action::Boot => "boot",
            Action::Start => "start",
            Action::Wait => "wait",
            Action::State => "state",
            Action::Detach => "detach",
            Action::Remove => "remove",
        }
    }
}

/// The VM's name in Hyper-V Manager.
pub fn vm_name(id: &str) -> String {
    format!("Wada Linux {id}")
}

/// Kept in the VM's notes. The script changes or deletes a VM only when
/// they match, never one the person made with the same name.
pub fn vm_notes(id: &str) -> String {
    format!("Made by Wada for enrollment {id}. Wada rewrites its settings before every start.")
}

/// Enough of the environment for [`Action::Check`], [`Action::State`],
/// [`Action::Detach`] and [`Action::Remove`].
pub fn vm_env(id: &str) -> Vec<(&'static str, String)> {
    vec![
        ("WADA_HV_NAME", vm_name(id)),
        ("WADA_HV_NOTES", vm_notes(id)),
        (
            "WADA_HV_SERVICE",
            shared::port(id)
                .map(|p| shared::service_id(p).to_string().to_ascii_lowercase())
                .unwrap_or_default(),
        ),
    ]
}

/// The disk Hyper-V gets, as `wada start` found it just before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub number: u32,
    pub bytes: u64,
}

/// The environment for [`SCRIPT`]. `disk` is the physical disk the VM
/// gets whole (mode A); without one, Wada serves the disk itself (mode B).
/// `folder` is the VM's folder, a Windows path. `boot` says whether Wada
/// wrote [`BOOT_VHDX`] there; without it the VM boots from the physical
/// disk's own fallback loader.
pub fn script_env(
    s: &Settings,
    disk: Option<&Disk>,
    folder: &str,
    boot: bool,
) -> Result<Vec<(&'static str, String)>, SettingsError> {
    if s.id.len() != 8 || !s.id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SettingsError::Id);
    }
    if !s.memory_mib.is_multiple_of(4) || !(1024..=131_072).contains(&s.memory_mib) {
        return Err(SettingsError::Memory);
    }
    if !(1..=64).contains(&s.cpus) {
        return Err(SettingsError::Cpus);
    }
    let folder = folder.trim_end_matches('\\');
    let file = |name: &str| format!(r"{folder}\{name}");
    let mut env = vm_env(s.id);
    env.extend([
        ("WADA_HV_FOLDER", folder.to_owned()),
        (
            "WADA_HV_MEMORY_BYTES",
            (u64::from(s.memory_mib) << 20).to_string(),
        ),
        ("WADA_HV_CPUS", s.cpus.to_string()),
        (
            "WADA_HV_NETWORK",
            match s.network {
                Network::DefaultSwitch => "default",
                Network::Off => "none",
            }
            .to_owned(),
        ),
        (
            "WADA_HV_DISK",
            disk.map(|d| d.number.to_string()).unwrap_or_default(),
        ),
        (
            "WADA_HV_DISK_BYTES",
            disk.map(|d| d.bytes.to_string()).unwrap_or_default(),
        ),
        (
            "WADA_HV_BOOT",
            if boot { file(BOOT_VHDX) } else { String::new() },
        ),
        (
            "WADA_HV_TRANSFER",
            if s.gpu {
                file(TRANSFER_VHDX)
            } else {
                String::new()
            },
        ),
        // Set by `wada start --display`.
        ("WADA_HV_DISPLAY", String::new()),
    ]);
    Ok(env)
}

/// The service key a Linux guest's display connection needs.
pub fn display_service() -> String {
    shared::service_id(crate::display::PORT)
        .to_string()
        .to_ascii_lowercase()
}

/// The VM's state from the output of [`Action::State`].
pub fn parse_state(out: &str) -> Option<&str> {
    out.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .filter(|l| l.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The GPUs from the output of [`Action::Check`].
pub fn parse_gpus(out: &str) -> Vec<&str> {
    out.lines()
        .filter_map(|l| l.trim().strip_prefix("gpu="))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings<'static> {
        Settings {
            id: "e1353b85",
            memory_mib: 8192,
            cpus: 4,
            network: Network::DefaultSwitch,
            gpu: true,
        }
    }

    const DISK: Disk = Disk {
        number: 2,
        bytes: 512 << 30,
    };

    fn get<'a>(env: &'a [(&str, String)], key: &str) -> &'a str {
        &env.iter().find(|(k, _)| *k == key).unwrap().1
    }

    #[test]
    fn the_script_gets_every_value_from_the_environment() {
        let env = script_env(
            &settings(),
            Some(&DISK),
            r"C:\ProgramData\Wada\hyperv\e1353b85\",
            true,
        )
        .unwrap();
        assert_eq!(get(&env, "WADA_HV_NAME"), "Wada Linux e1353b85");
        assert_eq!(
            get(&env, "WADA_HV_SERVICE"),
            "e1353b85-facb-11e6-bd58-64006a7986d3"
        );
        assert!(get(&env, "WADA_HV_NOTES").contains("e1353b85"));
        assert_eq!(
            get(&env, "WADA_HV_FOLDER"),
            r"C:\ProgramData\Wada\hyperv\e1353b85"
        );
        assert_eq!(get(&env, "WADA_HV_MEMORY_BYTES"), "8589934592");
        assert_eq!(get(&env, "WADA_HV_CPUS"), "4");
        assert_eq!(get(&env, "WADA_HV_NETWORK"), "default");
        assert_eq!(get(&env, "WADA_HV_DISK"), "2");
        assert_eq!(get(&env, "WADA_HV_DISK_BYTES"), "549755813888");
        assert_eq!(
            get(&env, "WADA_HV_BOOT"),
            r"C:\ProgramData\Wada\hyperv\e1353b85\boot.vhdx"
        );
        assert_eq!(
            get(&env, "WADA_HV_TRANSFER"),
            r"C:\ProgramData\Wada\hyperv\e1353b85\transfer.vhdx"
        );
        assert_eq!(get(&env, "WADA_HV_DISPLAY"), "");
        assert_eq!(display_service(), "57414441-facb-11e6-bd58-64006a7986d3");
        // Every variable the script reads is set, and nothing else.
        let mut read: Vec<&str> = SCRIPT
            .match_indices("$env:WADA_HV_")
            .map(|(at, _)| {
                let rest = &SCRIPT[at + 5..];
                &rest[..rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap()]
            })
            .collect();
        read.sort_unstable();
        read.dedup();
        read.retain(|k| *k != "WADA_HV_ACTION");
        let mut set: Vec<&str> = env.iter().map(|(k, _)| *k).collect();
        set.sort_unstable();
        assert_eq!(read, set);
    }

    #[test]
    fn no_boot_disk_and_no_gpu_leave_their_paths_empty() {
        let s = Settings {
            gpu: false,
            network: Network::Off,
            ..settings()
        };
        let env = script_env(&s, None, r"C:\W", false).unwrap();
        assert_eq!(get(&env, "WADA_HV_DISK"), "");
        assert_eq!(get(&env, "WADA_HV_DISK_BYTES"), "");
        assert_eq!(get(&env, "WADA_HV_BOOT"), "");
        assert_eq!(get(&env, "WADA_HV_TRANSFER"), "");
        assert_eq!(get(&env, "WADA_HV_NETWORK"), "none");
    }

    #[test]
    fn refuses_bad_settings() {
        let env = |s: Settings| script_env(&s, Some(&DISK), r"C:\W", true).map(|_| ());
        assert_eq!(
            env(Settings {
                id: "e1353b8",
                ..settings()
            }),
            Err(SettingsError::Id)
        );
        assert_eq!(
            env(Settings {
                id: "e1353b8'",
                ..settings()
            }),
            Err(SettingsError::Id)
        );
        assert_eq!(
            env(Settings {
                memory_mib: 1022,
                ..settings()
            }),
            Err(SettingsError::Memory)
        );
        assert_eq!(
            env(Settings {
                memory_mib: 512,
                ..settings()
            }),
            Err(SettingsError::Memory)
        );
        assert_eq!(
            env(Settings {
                cpus: 0,
                ..settings()
            }),
            Err(SettingsError::Cpus)
        );
    }

    #[test]
    fn reads_the_scripts_answers() {
        assert_eq!(parse_state("Off\r\n"), Some("Off"));
        assert_eq!(parse_state("warning: x\nRunning\n\n"), Some("Running"));
        assert_eq!(parse_state(""), None);
        assert_eq!(parse_state("not a state"), None);
        assert_eq!(
            parse_gpus("hyperv=on\r\ngpu=\\\\?\\PCI#VEN_10DE&DEV_1F82\r\n"),
            ["\\\\?\\PCI#VEN_10DE&DEV_1F82"]
        );
        assert!(parse_gpus("hyperv=on\n").is_empty());
    }

    #[test]
    fn every_action_is_handled_by_the_script() {
        for action in [
            Action::Check,
            Action::Transfer,
            Action::Configure,
            Action::Boot,
            Action::Start,
            Action::Wait,
            Action::State,
            Action::Detach,
            Action::Remove,
        ] {
            assert!(
                SCRIPT.contains(&format!("'{}' {{", action.as_str())),
                "{action:?}"
            );
        }
    }
}
