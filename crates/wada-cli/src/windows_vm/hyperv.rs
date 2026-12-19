//! `wada enroll --hyperv` and its `wada start`: Linux in Hyper-V, with a
//! share of the GPU. Hyper-V takes a physical disk only whole and only while
//! Windows has it offline, so a disk of Linux's own goes offline for the
//! session (mode A); on a disk Windows also uses, Wada serves Linux's
//! partitions itself (mode B). See docs/design/windows-host-hyperv.md.

use std::sync::OnceLock;

use wada_core::guid::types;
use wada_core::host::hyperv::{self, Action, BOOT_VHDX, shared};
use wada_core::host::windows::hvsock;
use wada_core::limine::{self, NativeEntry};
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
    // The transfer step calls back into wada.exe to build the FAT32 image.
    c.env(
        "WADA_EXE",
        std::env::current_exe().context("finding wada.exe")?,
    );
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
    // Mode A when Windows does not use the disk at all; otherwise Wada
    // serves Linux's partitions itself (mode B).
    let whole = win::check_whole_disk(&identity);
    let shared = whole.is_err();
    let mut e = Enrollment {
        disk_guid: identity.disk_guid,
        bytes: identity.bytes,
        serial: identity.serial.clone(),
        partitions: Vec::new(),
        memory_mib: o
            .memory
            .unwrap_or_else(|| default_memory(host_memory_mib()))
            / 4
            * 4,
        cpus: o.cpus.unwrap_or_else(default_cpus),
        network: network.to_owned(),
        backend: Backend::Hyperv,
        gpu: !o.no_gpu && !gpus.is_empty(),
        shared,
    };
    match whole {
        Ok((disk, volumes)) => {
            e.partitions = disk
                .table
                .partitions
                .iter()
                .map(|p| p.unique_guid)
                .collect();
            describe(&disk, &[], &volumes);
        }
        Err(whole) => {
            let approved: Vec<Guid> = linux_partitions(&disk)
                .iter()
                .map(|p| p.unique_guid)
                .collect();
            let (disk, locks) = win::check_disk(&identity, &approved).map_err(|err| {
                anyhow::anyhow!(
                    "Hyper-V cannot have this disk whole ({whole}), and Wada cannot serve \
                     Linux's partitions on it either: {err}"
                )
            })?;
            let plan = shared_plan(&disk, &approved)?;
            println!(
                "Windows uses this disk too ({whole}), so Wada serves Linux's partitions to \
                 the VM itself."
            );
            super::describe(&disk, &approved, &plan, &locks, "Wada");
            let port = shared::port(id).context("this enrollment's id cannot be a vsock port")?;
            let (entry, files) = native_kernel(&disk, &approved)?;
            let cmdline = shared::cmdline(&entry, &files, port)?;
            println!(
                "Boot: the PC's default Limine entry \"{}\", copied from the ESP before every \
                 start, with the command line: {cmdline}",
                entry.name
            );
            println!(
                "Linux must have Wada's initramfs hook (wada prepare inside Linux) to reach \
                 its disk; without it, it stops before it finds its root."
            );
            e.partitions = approved;
        }
    }
    let probe = hyperv::Disk {
        number: disk.number,
        bytes: disk.geometry.bytes,
    };
    hyperv::script_env(&settings(id, &e)?, Some(&probe), r"C:\", false)?;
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

/// The VMware plan of the approved partitions, which mode B serves.
fn shared_plan(disk: &FoundDisk, approved: &[Guid]) -> Result<VmdkPlan> {
    ensure!(
        disk.geometry.logical == 512,
        "the disk has {}-byte sectors; Wada serves only 512-byte-sector disks to Hyper-V",
        disk.geometry.logical
    );
    let (head, tail) = win::read_metadata(disk)?;
    Ok(vmdk::plan(
        &disk.table,
        disk.geometry,
        approved,
        head,
        tail,
    )?)
}

/// The PC's default Limine entry and its files, read from the shared ESP.
fn native_kernel(disk: &FoundDisk, approved: &[Guid]) -> Result<(NativeEntry, Vec<Vec<u8>>)> {
    let esp = disk
        .table
        .partitions
        .iter()
        .find(|p| p.type_guid == types::EFI_SYSTEM && approved.contains(&p.unique_guid))
        .context("no EFI system partition is shared with the VM, so Wada has no kernel to boot")?;
    let mut fat = win::open_fat(disk, esp.number).context("reading the shared ESP")?;
    let mut search: Vec<String> = Vec::new();
    // Limine looks next to its own executable first.
    if let Ok(Some(options)) = win::firmware::boot_options()
        && let Some(path) =
            efi_boot::native_loader(&options, esp.unique_guid).and_then(|entry| entry.path.clone())
        && let Some((dir, _)) = path.rsplit_once('/')
    {
        search.push(format!("{dir}/limine.conf"));
    }
    search.extend(limine::SEARCH.iter().map(|p| p.to_string()));
    let (path, conf) = search
        .iter()
        .find_map(|path| {
            let entry = fat.find(path).ok()?;
            let text = String::from_utf8(fat.read_file(&entry).ok()?).ok()?;
            Some((path, text))
        })
        .context(
            "the shared ESP has no limine.conf; Hyper-V's mode B boots Linux only from Limine",
        )?;
    let entry = limine::native_entry(&conf, esp.unique_guid).with_context(|| path.clone())?;
    let files = shared::boot_files(&entry)
        .into_iter()
        .map(|p| {
            let found = fat
                .find(p)
                .with_context(|| format!("{p} on the shared ESP"))?;
            Ok(fat.read_file(&found)?)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((entry, files))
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

// The viewer is its own process: closing it leaves Linux and its disk
// running, and it can be opened again while the VM runs.
fn open_display(vm: Guid) {
    if testing() {
        return;
    }
    let viewer = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("wada-display.exe")))
        .filter(|v| v.is_file());
    let opened = viewer
        .as_ref()
        .is_some_and(|v| Command::new(v).arg(vm.to_string()).spawn().is_ok());
    if opened {
        println!(
            "The Wada display window waits for Linux. In Linux run `wada-display session`, \
             or enable it once with `systemctl --user enable --now wada-display`."
        );
    } else {
        println!(
            "Could not open the Wada display window: wada-display.exe should sit next to wada.exe."
        );
    }
}

fn to_vhdx(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len() + (4 << 20));
    let seed = fingerprint(&[raw]);
    vhdx::write_fixed(&mut io::Cursor::new(raw), &mut out, seed.as_bytes())?;
    Ok(out)
}

pub(super) fn run(id: &str, e: &Enrollment, o: &StartOptions) -> Result<Outcome> {
    // Mode B's disk server can still own its port. Explain the existing
    // session before checking volumes, replacing boot files or binding.
    // The PowerShell start path still verifies state at configuration time.
    let current = state(id)?;
    match current.as_str() {
        "Missing" | "Off" => (),
        "Running" => bail!(
            "A Wada session is already running for {id}. Use the existing window or shut down Linux from inside it before starting again."
        ),
        _ => bail!("The Wada VM for {id} is {current}. Wada can start it only when it is off."),
    }
    if o.full_screen {
        println!(
            "--full-screen is for VMware; Hyper-V's window goes full screen with \
             Ctrl+Alt+Break."
        );
    }
    if e.shared {
        return run_shared(id, e, o);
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
    let boot = raw.as_deref().map(to_vhdx).transpose()?;
    let folder = dir(id);
    let env = hyperv::script_env(
        &settings(id, e)?,
        Some(&hyperv::Disk {
            number: disk.number,
            bytes: disk.geometry.bytes,
        }),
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

/// Mode B: Wada serves the approved partitions to the VM over a Hyper-V
/// socket for as long as it runs, from the same plan as VMware's.
fn run_shared(id: &str, e: &Enrollment, o: &StartOptions) -> Result<Outcome> {
    check()?;
    let port = shared::port(id).context("this enrollment's id cannot be a vsock port")?;
    ensure!(
        !o.display || port != wada_core::display::PORT,
        "this enrollment's disk port is the display's port; re-enroll to use --display"
    );
    let identity = e.identity();
    let (disk, locks) = win::check_disk(&identity, &e.partitions)?;
    let plan = shared_plan(&disk, &e.partitions)?;
    super::describe(&disk, &e.partitions, &plan, &locks, "Wada");
    let (entry, files) = native_kernel(&disk, &e.partitions)?;
    let cmdline = shared::cmdline(&entry, &files, port)?;
    println!(
        "Boot: the PC's default Limine entry \"{}\", with the command line: {cmdline}",
        entry.name
    );
    let raw = shared::boot_disk(&entry, &files, &cmdline)?;
    drop(files);
    let boot = to_vhdx(&raw)?;
    drop(raw);
    let folder = dir(id);
    let mut env = hyperv::script_env(
        &settings(id, e)?,
        None,
        folder
            .to_str()
            .context("the VM folder's path is not Unicode")?,
        true,
    )?;
    if o.display
        && let Some((_, v)) = env.iter_mut().find(|(k, _)| *k == "WADA_HV_DISPLAY")
    {
        *v = hyperv::display_service();
    }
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
    // A kernel update changes the boot disk, not what the VM may reach: the
    // fingerprint covers the disk's plan and the boot entry, not the files.
    let fingerprint = fingerprint(&[
        format!("{identity:?}").as_bytes(),
        plan.head(),
        plan.tail(),
        format!("{:?}", plan.rows()).as_bytes(),
        format!("{env:?}").as_bytes(),
        format!("{entry:?}").as_bytes(),
        cmdline.as_bytes(),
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
    write_checked(&folder.join(BOOT_VHDX), &boot)?;
    drop(boot);
    // Windows fails every write to an offline volume's sectors, even under
    // Wada's lock, and Linux would see I/O errors on its EFI partition.
    for v in super::offline_volumes(&locks)? {
        win::bring_online(&v)?;
        ensure!(
            !win::volume_offline(&v)?,
            "Windows keeps {v} offline; nothing was started"
        );
        println!("Brought {v} back online.");
    }
    // Held until the VM is off: Windows cannot mount Linux's volumes, and
    // Wada's writes reach them.
    let admission = win::admit_disk(&identity, &e.partitions)?;
    ensure!(
        admission.disk == disk,
        "the disk changed after the plan was shown; nothing was started"
    );
    let (head, tail) = win::read_metadata(&disk)?;
    ensure!(
        head == plan.head() && tail == plan.tail(),
        "the disk's partition table changed after the plan was shown; nothing was started"
    );
    if !same {
        fs::write(&confirmed, &fingerprint)?;
    }
    let mut export = shared::export(&plan)?;
    let mut guest_disk = win::open_guest_disk(&disk)?;
    let out = script(Action::Configure, &env).context("setting up the Hyper-V VM")?;
    let vm: Guid = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("id="))
        .and_then(|g| g.parse().ok())
        .with_context(|| format!("Hyper-V gave no VM id: {}", out.trim()))?;
    if testing() {
        println!("(test) not serving the disk: no Hyper-V sockets here");
    } else {
        let listener = hvsock::Listener::bind(vm, shared::service_id(port))
            .map_err(|err| {
                // Another launch may have bound the service since the state check.
                if err.kind() == io::ErrorKind::AddrInUse {
                    anyhow::anyhow!("The Hyper-V socket for {id} is in use. Another Wada session may already be running.")
                } else {
                    anyhow::Error::new(err).context("listening for the VM on a Hyper-V socket")
                }
            })?;
        // A reboot inside Linux connects again: serve one connection after
        // another until the process ends.
        thread::spawn(move || {
            loop {
                match listener.accept() {
                    Ok(mut stream) => {
                        println!("Linux connected to its disk.");
                        if let Err(err) = export.serve(&mut stream, &mut guest_disk) {
                            eprintln!("note: Linux's disk connection ended: {err}");
                        }
                    }
                    Err(err) => {
                        eprintln!("warning: Wada stopped taking disk connections: {err}");
                        return;
                    }
                }
            }
        });
    }
    script_live(Action::Boot, &env).context("Hyper-V did not start Linux")?;
    open_window(id);
    if o.display {
        open_display(vm);
    }
    println!(
        "Linux is running in Hyper-V, and Wada serves its disk. Keep this window open: if it \
         closes, Linux loses its disk. Shut Linux down from inside to end the session."
    );
    if o.quick {
        minimize_console();
    }
    // Linux needs Wada until the VM is off, so never give up waiting.
    while let Err(err) = script_live(Action::Wait, &hyperv::vm_env(id)) {
        eprintln!("warning: cannot ask Hyper-V whether the VM runs ({err:#}); asking again");
        thread::sleep(Duration::from_secs(10));
    }
    ensure!(
        win::unchanged(&disk)?,
        "the disk's partition table changed during the session; check it before you boot \
         either system"
    );
    drop(admission);
    println!("The VM has stopped. Windows may mount the Linux partitions' volumes again.");
    Ok(Outcome::Clean)
}
