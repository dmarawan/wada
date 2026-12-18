//! `wada enroll --hyperv` and its `wada start` (mode A): Linux on a
//! disk of its own runs in Hyper-V, with a share of the GPU. Hyper-V takes
//! a physical disk only whole and only while Windows has it offline, so
//! Wada takes the disk offline for the session and gives it back after.
//! See docs/design/windows-host-hyperv.md.

use std::sync::OnceLock;

use wada_core::guid::types;
use wada_core::host::hyperv::{self, Action, BOOT_VHDX};
use wada_core::vhdx;

use super::*;

/// The VM's folder: its boot and transfer disks and Hyper-V's own files.
fn dir(id: &str) -> PathBuf {
    root().join("hyperv").join(id)
}

/// Exists while Windows has the enrolled disk offline for a session, from
/// just before Wada takes it offline until it is back online. A session
/// that ended without Wada is repaired from it at the next start.
fn offline_record(id: &str) -> PathBuf {
    enrolled_dir().join(format!("{id}.offline"))
}

fn testing() -> bool {
    cfg!(debug_assertions) && std::env::var_os("WADA_TEST_HYPERV").is_some()
}

/// Writes the script where only administrators can change it, once per run.
fn script_path() -> Result<&'static Path> {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    if let Some(path) = PATH.get() {
        return Ok(path);
    }
    let bin = root().join("bin");
    protect(&bin)?;
    let path = bin.join(hyperv::SCRIPT_NAME);
    write_checked(&path, hyperv::SCRIPT.as_bytes())?;
    Ok(PATH.get_or_init(|| path))
}

fn command(action: Action, env: &[(&str, String)]) -> Result<Command> {
    // CI has no Hyper-V: scripts/test-windows-hyperv.ps1 runs a debug build
    // with a stand-in. Release builds never read this.
    #[cfg(debug_assertions)]
    if let Some(fake) = std::env::var_os("WADA_TEST_HYPERV") {
        let mut c = Command::new(fake);
        c.arg(action.as_str());
        c.env("WADA_HV_ACTION", action.as_str());
        c.envs(env.iter().map(|(k, v)| (k, v)));
        return Ok(c);
    }
    let system = std::env::var_os("SystemRoot").context("SystemRoot is not set")?;
    let mut c =
        Command::new(PathBuf::from(system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
    c.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ]);
    c.arg(script_path()?);
    c.env("WADA_HV_ACTION", action.as_str());
    c.envs(env.iter().map(|(k, v)| (k, v)));
    Ok(c)
}

/// Runs an action and returns what it printed.
fn script(action: Action, env: &[(&str, String)]) -> Result<String> {
    let out = command(action, env)?
        .output()
        .context("running PowerShell")?;
    ensure!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Runs an action with its output on this console.
fn script_live(action: Action, env: &[(&str, String)]) -> Result<()> {
    let status = command(action, env)?
        .status()
        .context("running PowerShell")?;
    ensure!(
        status.success(),
        "the Hyper-V step \"{}\" failed; PowerShell's message is above",
        action.as_str()
    );
    Ok(())
}

/// Fails unless Hyper-V is on. Returns the GPUs it can partition.
pub(super) fn check() -> Result<Vec<String>> {
    let out = script(Action::Check, &[])?;
    Ok(hyperv::parse_gpus(&out)
        .into_iter()
        .map(str::to_owned)
        .collect())
}

fn state(id: &str) -> Result<String> {
    let out = script(Action::State, &hyperv::vm_env(id))?;
    hyperv::parse_state(&out)
        .map(str::to_owned)
        .with_context(|| format!("Hyper-V gave no state for the VM: {}", out.trim()))
}

fn settings<'a>(id: &'a str, e: &Enrollment) -> Result<hyperv::Settings<'a>> {
    Ok(hyperv::Settings {
        id,
        memory_mib: e.memory_mib,
        cpus: e.cpus,
        gpu: e.gpu,
        network: match e.network.as_str() {
            "internet" => hyperv::Network::DefaultSwitch,
            "none" => hyperv::Network::Off,
            other => bail!("the enrollment has an unknown network {other:?}"),
        },
    })
}

fn network_text(network: &str) -> &'static str {
    if network == "none" {
        "none (no network adapter)"
    } else {
        "internet and LAN through Hyper-V's Default Switch, not this computer's \
         localhost-only services"
    }
}

fn partition_kind(p: &GptPartition) -> String {
    if LINUX_TYPES.contains(&p.type_guid) {
        kind(p).to_owned()
    } else if p.type_guid == types::MICROSOFT_BASIC_DATA {
        "Windows data".to_owned()
    } else if p.name.is_empty() {
        "not Linux".to_owned()
    } else {
        format!("not Linux ({})", p.name)
    }
}

/// `enrolled` is empty while enrolling.
fn describe(disk: &FoundDisk, enrolled: &[Guid], volumes: &[String]) {
    let sector = disk.table.sector_size;
    println!(
        "Disk: \\\\.\\PhysicalDrive{} ({}, serial {})",
        disk.number,
        gib(disk.geometry.bytes),
        disk.serial.as_deref().unwrap_or("none")
    );
    println!("Hyper-V gets the whole disk: Linux may read and write every partition on it.");
    for p in &disk.table.partitions {
        let new = if !enrolled.is_empty() && !enrolled.contains(&p.unique_guid) {
            " (new since you enrolled)"
        } else {
            ""
        };
        println!(
            "  partition {}: {}, {}{new}",
            p.number,
            partition_kind(p),
            gib((p.last_lba - p.first_lba + 1) * sector)
        );
    }
    for p in &disk.table.partitions {
        if !LINUX_TYPES.contains(&p.type_guid) {
            println!(
                "  Partition {} is not Linux's, and Linux can change it too. Enroll with \
                 VMware instead (without --hyperv) to keep it out of the VM's reach.",
                p.number
            );
        }
    }
    if volumes.is_empty() {
        println!("Windows has no volume on this disk.");
    } else {
        println!(
            "Windows has {} volume(s) on this disk, mounted nowhere.",
            volumes.len()
        );
    }
    println!(
        "While Linux runs, Windows has the disk offline and cannot use it. Wada brings it \
         back online when Linux shuts down."
    );
}

pub(super) fn enroll(o: &EnrollOptions, disk: FoundDisk, id: &str, network: &str) -> Result<()> {
    let gpus = check()?;
    let identity = DiskIdentity {
        disk_guid: disk.table.disk_guid,
        bytes: disk.geometry.bytes,
        serial: disk.serial.clone(),
    };
    let (disk, volumes) = win::check_whole_disk(&identity)?;
    let gpu = !o.no_gpu && !gpus.is_empty();
    let e = Enrollment {
        disk_guid: identity.disk_guid,
        bytes: identity.bytes,
        serial: identity.serial,
        partitions: disk
            .table
            .partitions
            .iter()
            .map(|p| p.unique_guid)
            .collect(),
        memory_mib: o
            .memory
            .unwrap_or_else(|| default_memory(host_memory_mib()))
            / 4
            * 4,
        cpus: o.cpus.unwrap_or_else(default_cpus),
        network: network.to_owned(),
        backend: Backend::Hyperv,
        gpu,
    };
    let probe = hyperv::Disk {
        number: disk.number,
        bytes: disk.geometry.bytes,
    };
    hyperv::script_env(&settings(id, &e)?, &probe, r"C:\", false)?;
    describe(&disk, &[], &volumes);
    println!(
        "Memory: {} MiB, CPUs: {}, network: {}",
        e.memory_mib,
        e.cpus,
        network_text(network)
    );
    println!(
        "GPU: {}",
        match (o.no_gpu, gpus.is_empty()) {
            (true, _) => "none (--no-gpu)",
            (false, true) => "none: Windows reports no GPU that Hyper-V can partition",
            (false, false) =>
                "a partition of this PC's GPU. Linux needs the dxgkrnl driver for it; without \
                 it Linux runs on the CPU",
        }
    );
    println!("While Hyper-V is on, VMware runs somewhat slower.");
    if !o.yes {
        confirm("Enroll this disk for wada start in Hyper-V? [y/N]")?;
    }
    let folder = dir(id);
    if fs::symlink_metadata(&folder).is_ok() {
        fs::remove_dir_all(&folder)
            .with_context(|| format!("removing an old {}", folder.display()))?;
    }
    protect(&folder)?;
    save(id, &e)
}

pub(super) fn remove(id: &str) -> Result<()> {
    ensure!(
        !offline_record(id).exists(),
        "a session of {id} still has its disk offline; run wada start {id} once Linux is shut \
         down, so Wada can end it"
    );
    script(Action::Remove, &hyperv::vm_env(id)).context("removing the Hyper-V VM")?;
    let folder = dir(id);
    if fs::symlink_metadata(&folder).is_ok() {
        fs::remove_dir_all(&folder)?;
    }
    Ok(())
}

/// Ends a session that Wada did not see end: Wada was closed, or Windows
/// restarted, while Linux ran. Only once the VM is off.
fn repair(id: &str, e: &Enrollment) -> Result<()> {
    if !offline_record(id).exists() {
        return Ok(());
    }
    let state = state(id)?;
    ensure!(
        state == "Off" || state == "Missing",
        "the VM is {state}: Linux still has the disk. Shut Linux down from inside, then run \
         wada start again."
    );
    script(Action::Detach, &hyperv::vm_env(id))?;
    let disk = win::find_disk(&e.identity()).context(
        "finding the disk that an earlier session left offline; if Linux is shut down, bring \
         the disk online in Disk Management",
    )?;
    bring_online(id, disk.number)?;
    println!(
        "An earlier session ended without Wada. The VM is off, so Wada gave disk {} back to \
         Windows.",
        disk.number
    );
    Ok(())
}

/// Locks every volume on the disk, which fails while anything has one open,
/// then takes the disk offline.
fn take_offline(id: &str, disk: &FoundDisk, volumes: &[String]) -> Result<()> {
    let locks = volumes
        .iter()
        .map(|v| win::lock_volume(v))
        .collect::<io::Result<Vec<_>>>()
        .context("a volume on the disk is in use; close what uses it and try again")?;
    ensure!(
        win::unchanged(disk)?,
        "the disk changed while Wada was locking its volumes; nothing was started"
    );
    // Recorded first: whatever happens next, the next start sees it.
    fs::write(offline_record(id), format!("{}\n", disk.number))?;
    let offline = win::set_disk_offline(disk.number, true)
        .context("taking the disk offline")
        .and_then(|()| {
            ensure!(
                win::disk_offline(disk.number)?,
                "Windows keeps the disk online; nothing was started"
            );
            Ok(())
        });
    drop(locks);
    if let Err(err) = offline {
        bring_online(id, disk.number)?;
        return Err(err);
    }
    println!(
        "Took disk {} offline: Windows cannot use it while Linux runs.",
        disk.number
    );
    Ok(())
}

/// Brings the disk back online and clears the record.
fn bring_online(id: &str, number: u32) -> Result<()> {
    if win::disk_offline(number)? {
        win::set_disk_offline(number, false).context("bringing the disk back online")?;
    }
    ensure!(
        !win::disk_offline(number)?,
        "Windows keeps disk {number} offline; bring it online in Disk Management"
    );
    match fs::remove_file(offline_record(id)) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

fn open_window(id: &str) {
    if testing() {
        return;
    }
    let ui = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join(r"System32\vmconnect.exe"))
        .filter(|ui| ui.is_file());
    let opened = ui.is_some_and(|ui| {
        Command::new(ui)
            .args(["localhost", &hyperv::vm_name(id)])
            .spawn()
            .is_ok()
    });
    if !opened {
        println!(
            "Could not open the VM's window; open \"{}\" in Hyper-V Manager.",
            hyperv::vm_name(id)
        );
    }
}

pub(super) fn run(id: &str, e: &Enrollment, o: &StartOptions) -> Result<Outcome> {
    if o.full_screen {
        println!(
            "--full-screen is for VMware; Hyper-V's window goes full screen with \
             Ctrl+Alt+Break."
        );
    }
    repair(id, e)?;
    check()?;
    let identity = e.identity();
    let (disk, volumes) = win::check_whole_disk(&identity)?;
    describe(&disk, &e.partitions, &volumes);
    let all: Vec<Guid> = disk
        .table
        .partitions
        .iter()
        .map(|p| p.unique_guid)
        .collect();
    let raw = boot_image(&disk, &all);
    if raw.is_none() {
        println!("The VM boots the disk's own fallback loader (\\EFI\\BOOT\\BOOTX64.EFI).");
    }
    let boot = raw
        .as_deref()
        .map(|raw| -> Result<Vec<u8>> {
            let mut out = Vec::with_capacity(raw.len() + (4 << 20));
            let seed = fingerprint(&[raw]);
            vhdx::write_fixed(&mut io::Cursor::new(raw), &mut out, seed.as_bytes())?;
            Ok(out)
        })
        .transpose()?;
    let folder = dir(id);
    let env = hyperv::script_env(
        &settings(id, e)?,
        &hyperv::Disk {
            number: disk.number,
            bytes: disk.geometry.bytes,
        },
        folder
            .to_str()
            .context("the VM folder's path is not Unicode")?,
        boot.is_some(),
    )?;
    println!(
        "Memory: {} MiB, CPUs: {}, network: {}, GPU: {}",
        e.memory_mib,
        e.cpus,
        network_text(&e.network),
        if e.gpu {
            "a partition of this PC's GPU"
        } else {
            "none"
        }
    );
    let fingerprint = fingerprint(&[
        format!("{identity:?}").as_bytes(),
        format!("{:?}", disk.table).as_bytes(),
        format!("{env:?}").as_bytes(),
        raw.as_deref().unwrap_or(b"no boot disk"),
    ]);
    let confirmed = enrolled_dir().join(format!("{id}.confirmed"));
    let same = confirm_plan(
        &confirmed,
        &fingerprint,
        o.quick,
        "Start Linux in Hyper-V? [y/N]",
    )?;

    ignore_ctrl_c();
    protect(&folder)?;
    if e.gpu {
        script_live(Action::Transfer, &env).context("writing the GPU transfer disk")?;
    }
    if let Some(boot) = &boot {
        write_checked(&folder.join(BOOT_VHDX), boot)?;
    }
    let (again, volumes_again) = win::check_whole_disk(&identity)?;
    ensure!(
        again == disk && volumes_again == volumes,
        "the disk changed after the plan was shown; nothing was started"
    );
    if !same {
        fs::write(&confirmed, &fingerprint)?;
    }
    take_offline(id, &disk, &volumes)?;
    if let Err(err) = script_live(Action::Start, &env) {
        let back =
            script(Action::Detach, &hyperv::vm_env(id)).and_then(|_| bring_online(id, disk.number));
        return Err(match back {
            Ok(()) => err.context("Hyper-V did not start Linux; the disk is back online"),
            Err(again) => err.context(format!(
                "Hyper-V did not start Linux, and Wada could not give the disk back: \
                 {again:#}. Run wada start again."
            )),
        });
    }
    open_window(id);
    println!(
        "Linux is running in Hyper-V. Keep this window open, and shut Linux down from \
         inside to end the session."
    );
    if o.quick {
        minimize_console();
    }
    script_live(Action::Wait, &hyperv::vm_env(id)).context(
        "Wada lost track of the VM. The disk stays offline, so Windows cannot touch it; run \
         wada start again once Linux is shut down",
    )?;
    bring_online(id, disk.number)?;
    println!("The VM has stopped. The disk is back online for Windows.");
    if !win::unchanged(&disk)? {
        return Ok(Outcome::Warned(anyhow::anyhow!(
            "note: Linux changed its disk's partition table during the session; the next \
             wada start shows the new layout and asks again"
        )));
    }
    Ok(Outcome::Clean)
}
