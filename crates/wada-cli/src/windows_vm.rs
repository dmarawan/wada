//! `wada enroll` and `wada start` on a Windows host: boot the Linux of
//! this dual boot in VMware Workstation, from its own partitions on the disk
//! Windows shares with it. Everything else on that disk stays out of the
//! VM's reach. See docs/design/windows-host-vmware.md. With `--hyperv`,
//! Hyper-V instead: see [`hyperv`].

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use wada_core::efi_boot;
use wada_core::firewall::vmdk::{self, LINUX_TYPES, Names, VmdkPlan};
use wada_core::gpt::GptPartition;
use wada_core::guid::{Guid, types};
use wada_core::host::vmware::boot_disk::{self, BootTarget};
use wada_core::host::vmware::{self, Network, Settings};
use wada_core::host::windows::{self as win, DiskIdentity, FoundDisk};

use crate::vm::{EnrollOptions, StartOptions};

mod hyperv;

const ELEVATED: &str = "run from an elevated administrator terminal";
/// The folder ACL: owned by Administrators, full control for SYSTEM and
/// Administrators, read for everyone else, nothing inherited from above.
const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";
/// Each file Wada writes for VMware: the same, without inheritance, so no
/// folder ACE and no creator-owner rule can make it writable to the user.
const FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)";

/// What `wada enroll` records. The disk is found again by identity before
/// every start; its drive number is never stored.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Enrollment {
    disk_guid: Guid,
    bytes: u64,
    serial: Option<String>,
    /// Unique GUIDs of the partitions the VM may use.
    partitions: Vec<Guid>,
    memory_mib: u32,
    cpus: u8,
    /// "internet" or "none".
    network: String,
    #[serde(default)]
    backend: Backend,
    /// Hyper-V only: give the VM a partition of the GPU.
    #[serde(default)]
    gpu: bool,
    /// Hyper-V only: Windows uses the disk too, so Wada serves the approved
    /// partitions to the VM (mode B) instead of handing it the disk.
    #[serde(default)]
    shared: bool,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Backend {
    /// Enrollments from before Hyper-V support have no backend: they are VMware's.
    #[default]
    Vmware,
    Hyperv,
}

impl Enrollment {
    fn identity(&self) -> DiskIdentity {
        DiskIdentity {
            disk_guid: self.disk_guid,
            bytes: self.bytes,
            serial: self.serial.clone(),
        }
    }

    fn settings(&self, boot_disk: bool) -> Result<Settings<'static>> {
        Ok(Settings {
            name: "Wada: Linux",
            memory_mib: self.memory_mib,
            cpus: self.cpus,
            boot_disk,
            network: match self.network.as_str() {
                "internet" => Network::Nat,
                "none" => Network::Off,
                other => bail!("the enrollment has an unknown network {other:?}"),
            },
        })
    }
}

fn root() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Wada")
}

fn enrolled_dir() -> PathBuf {
    root().join("enrolled")
}

fn vm_dir(id: &str) -> PathBuf {
    root().join("vmware").join(id)
}

/// Creates `dir` if needed and gives it [`SDDL`]. Refuses a link or junction,
/// before and after, so nothing is written through one.
fn protect(dir: &Path) -> Result<()> {
    secure(dir, SDDL, true)
}

/// The VM folder: as [`protect`], and the user Wada runs as may also add
/// files and folders, never change or remove Wada's. VMware's VM process
/// writes its log, UEFI variables and lock files there as that user, and
/// owns what it creates.
fn protect_vm(dir: &Path) -> Result<()> {
    let user = user_sid()?;
    let sddl = format!(
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)\
         (A;;0x100006;;;{user})(A;OICIIO;FA;;;CO)"
    );
    secure(dir, &sddl, true)
}

/// The string SID of the user this process runs as.
fn user_sid() -> Result<String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the current-process pseudo handle is always valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut buf = vec![0u64; 128];
    let mut len = 0u32;
    // SAFETY: `buf` is valid and aligned for `buf.len() * 8` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut len,
        )
    };
    let err = io::Error::last_os_error();
    // SAFETY: `token` was opened above and is closed once.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(err.into());
    }
    // SAFETY: GetTokenInformation filled `buf` with a TOKEN_USER.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` points into `buf`; `text` receives a LocalAlloc'd string.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: `text` is NUL-terminated and freed once, after copying.
    let sid = unsafe {
        let n = (0..).take_while(|&i| *text.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        s
    };
    ensure!(
        sid.starts_with("S-1-")
            && sid
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S'),
        "unexpected user SID {sid}"
    );
    Ok(sid)
}

/// Gives `path` the owner and DACL in `sddl`. A folder is created if
/// missing; a link or junction is refused, before and after.
fn secure(dir: &Path, sddl: &str, folder: bool) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID,
    };
    use windows_sys::core::BOOL;

    let plain = |dir: &Path| -> Result<bool> {
        match fs::symlink_metadata(dir) {
            Ok(m) => {
                ensure!(
                    m.is_dir() == folder && !m.file_type().is_symlink(),
                    "{} is not a plain {}; remove it and try again",
                    dir.display(),
                    if folder { "folder" } else { "file" }
                );
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| dir.display().to_string()),
        }
    };
    if !plain(dir)? {
        ensure!(folder, "{} is missing", dir.display());
        fs::create_dir(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; `sd` receives a LocalAlloc'd
    // descriptor that is freed below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let (mut present, mut defaulted): (BOOL, BOOL) = (0, 0);
    // SAFETY: `sd` is the valid descriptor made above; the pointers it
    // returns point into it and are used before it is freed.
    let status = unsafe {
        if GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) == 0
            || GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                ptr::null_mut(),
                dacl,
                ptr::null(),
            ))
        }
    };
    // SAFETY: `sd` came from LocalAlloc and is not used after this.
    unsafe { LocalFree(sd) };
    match status? {
        0 => {}
        err => {
            return Err(io::Error::from_raw_os_error(err as i32))
                .with_context(|| format!("securing {}", dir.display()));
        }
    }
    ensure!(plain(dir)?, "{} disappeared", dir.display());
    Ok(())
}

fn protect_tree() -> Result<()> {
    protect(&root()).context(ELEVATED)?;
    protect(&enrolled_dir())?;
    protect(&root().join("vmware"))?;
    protect(&root().join("hyperv"))
}

fn ask(question: &str) -> Result<String> {
    print!("{question} ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn confirm(question: &str) -> Result<()> {
    if !matches!(ask(question)?.as_str(), "y" | "Y" | "yes") {
        bail!("cancelled; nothing was changed");
    }
    Ok(())
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / f64::from(1u32 << 30))
}

fn kind(p: &GptPartition) -> &'static str {
    match p.type_guid {
        t if t == types::EFI_SYSTEM => "EFI system",
        t if t == types::LINUX_SWAP => "Linux swap",
        t if t == types::LINUX_LUKS => "Linux (encrypted)",
        _ => "Linux",
    }
}

fn network_text(network: &str) -> &'static str {
    if network == "none" {
        "none (no network adapter)"
    } else {
        "internet and LAN through VMware NAT, not this computer's local-only services"
    }
}

fn host_memory_mib() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        // SAFETY: an all-zero MEMORYSTATUSEX is valid.
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: `status` is valid for writes and its length is set.
    (unsafe { GlobalMemoryStatusEx(&mut status) } != 0).then_some(status.ullTotalPhys >> 20)
}

/// Half the host's memory in 512 MiB steps, at least 2 GiB, at most 16 GiB.
fn default_memory(host_mib: Option<u64>) -> u32 {
    let half = host_mib.map_or(4096, |m| m / 2 / 512 * 512);
    half.clamp(2048, 16384) as u32
}

fn default_cpus() -> u8 {
    let n = thread::available_parallelism().map_or(2, |n| n.get());
    (n / 2).clamp(1, 8) as u8
}

/// The partitions a Linux guest may have.
fn linux_partitions(disk: &FoundDisk) -> Vec<&GptPartition> {
    disk.table
        .partitions
        .iter()
        .filter(|p| LINUX_TYPES.contains(&p.type_guid))
        .collect()
}

/// `engine` locks the volumes: VMware itself, or Wada for Hyper-V.
fn describe(disk: &FoundDisk, approved: &[Guid], plan: &VmdkPlan, locks: &[String], engine: &str) {
    let sector = disk.table.sector_size;
    println!(
        "Disk: \\\\.\\PhysicalDrive{} ({}, serial {})",
        disk.number,
        gib(disk.geometry.bytes),
        disk.serial.as_deref().unwrap_or("none")
    );
    println!("The VM may read and write:");
    for p in disk.table.partitions.iter() {
        if approved.contains(&p.unique_guid) {
            println!(
                "  partition {}: {}, {}",
                p.number,
                kind(p),
                gib((p.last_lba - p.first_lba + 1) * sector)
            );
        }
    }
    println!("Everything else on the disk is not there for the VM:");
    for p in disk.table.partitions.iter() {
        if !approved.contains(&p.unique_guid) {
            println!(
                "  partition {}: {} ({}), no access",
                p.number,
                p.name,
                gib((p.last_lba - p.first_lba + 1) * sector)
            );
        }
    }
    let rows = plan.rows().len();
    println!(
        "  The VM sees the disk's partition table, but these partitions read as zeros and \
         nothing it writes there reaches the disk ({rows} pieces, checked before every start)."
    );
    if locks.is_empty() {
        println!("Windows has no volume on these partitions.");
    } else {
        println!(
            "Windows has {} volume(s) on these partitions, mounted nowhere; {engine} locks \
             and dismounts them while the VM runs.",
            locks.len()
        );
    }
}

pub fn enroll(o: EnrollOptions) -> Result<()> {
    ensure!(
        o.system.is_none() && o.esp.is_none() && o.dedicated.is_empty() && o.user.is_none(),
        "--system, --esp, --dedicated and --user are for a Linux host; \
         on Windows, wada enroll finds the disk that holds your Linux"
    );
    protect_tree()?;
    if let Some(id) = o.remove {
        return remove(&id);
    }
    let network = match o.network.as_deref() {
        None | Some("internet") => "internet",
        Some("none") => "none",
        _ => bail!(
            "the VM cannot reach services that listen only on this computer's localhost; \
             use --network internet or none"
        ),
    };
    if o.hyperv {
        // Hyper-V must be on before anything is asked.
        hyperv::check()?;
    }
    let disks: Vec<FoundDisk> = win::list_disks()
        .into_iter()
        .filter(|d| {
            linux_partitions(d)
                .iter()
                .any(|p| p.type_guid != types::EFI_SYSTEM)
        })
        .collect();
    let disk = match (o.disk, disks.len()) {
        (Some(n), _) => disks.into_iter().find(|d| d.number == n).with_context(|| {
            format!("disk {n} has no Linux partition or no partition table Wada can read")
        })?,
        (None, 0) => bail!("no disk has a Linux partition and a partition table Wada can read"),
        (None, 1) => disks.into_iter().next().unwrap(),
        (None, _) => {
            println!("Disks with a Linux partition:");
            for d in &disks {
                println!("  {}: {}", d.number, gib(d.geometry.bytes));
            }
            let n: u32 = ask("Which disk number?")?
                .parse()
                .context("not a disk number")?;
            disks
                .into_iter()
                .find(|d| d.number == n)
                .context("not one of those disks")?
        }
    };
    let id = disk.table.disk_guid.to_string()[..8].to_ascii_lowercase();
    let record = enrolled_dir().join(format!("{id}.json"));
    ensure!(
        !record.exists(),
        "this disk is already enrolled as {id}; remove it first with wada enroll --remove {id}"
    );
    if o.hyperv {
        return hyperv::enroll(&o, disk, &id, network);
    }
    let approved: Vec<Guid> = linux_partitions(&disk)
        .iter()
        .map(|p| p.unique_guid)
        .collect();
    let mut e = Enrollment {
        disk_guid: disk.table.disk_guid,
        bytes: disk.geometry.bytes,
        serial: disk.serial.clone(),
        partitions: approved.clone(),
        memory_mib: o
            .memory
            .unwrap_or_else(|| default_memory(host_memory_mib())),
        cpus: o.cpus.unwrap_or_else(default_cpus),
        network: network.to_owned(),
        backend: Backend::Vmware,
        gpu: false,
        shared: false,
    };
    e.memory_mib = e.memory_mib / 4 * 4;
    vmware::vmx(&e.settings(false)?)?;
    let (disk, locks) = win::check_disk(&e.identity(), &approved)?;
    let (head, tail) = win::read_metadata(&disk)?;
    let plan = vmdk::plan(&disk.table, disk.geometry, &approved, head, tail)?;
    describe(&disk, &approved, &plan, &locks, "VMware");
    println!(
        "Memory: {} MiB, CPUs: {}, network: {}",
        e.memory_mib,
        e.cpus,
        network_text(network)
    );
    if !o.yes {
        confirm("Enroll this disk for wada start? [y/N]")?;
    }
    let vm = vm_dir(&id);
    if fs::symlink_metadata(&vm).is_ok() {
        fs::remove_dir_all(&vm).with_context(|| format!("removing an old {}", vm.display()))?;
    }
    protect_vm(&vm)?;
    save(&id, &e)
}

fn save(id: &str, e: &Enrollment) -> Result<()> {
    let record = enrolled_dir().join(format!("{id}.json"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&record)?;
    file.write_all(serde_json::to_string_pretty(e)?.as_bytes())?;
    file.sync_all()?;
    println!("Enrolled as {id}. Start it with: wada start");
    Ok(())
}

fn remove(id: &str) -> Result<()> {
    ensure!(
        id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "no enrollment {id}"
    );
    let record = enrolled_dir().join(format!("{id}.json"));
    ensure!(record.exists(), "no enrollment {id}");
    let (_, e) = load(Some(id.to_owned()))?;
    if e.backend == Backend::Hyperv {
        hyperv::remove(id)?;
    }
    let vm = vm_dir(id);
    if fs::symlink_metadata(&vm).is_ok() {
        fs::remove_dir_all(&vm)?;
    }
    fs::remove_file(&record)?;
    let confirmed = enrolled_dir().join(format!("{id}.confirmed"));
    if confirmed.exists() {
        fs::remove_file(&confirmed)?;
    }
    println!("Removed enrollment {id} and its VM folder. The disk was not touched.");
    Ok(())
}

fn load(id: Option<String>) -> Result<(String, Enrollment)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(enrolled_dir())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(stem) = name.strip_suffix(".json") {
            found.push(stem.to_owned());
        }
    }
    let id = choose(id, &found)?;
    let text = fs::read_to_string(enrolled_dir().join(format!("{id}.json")))?;
    Ok((id, serde_json::from_str(&text)?))
}

/// The enrollment to start: the one named, or the only one there is.
fn choose(id: Option<String>, found: &[String]) -> Result<String> {
    let id = match (id, found) {
        (Some(id), _) => id,
        (None, [only]) => only.clone(),
        (None, []) => bail!("nothing is enrolled; run wada enroll first"),
        (None, _) => bail!("more than one enrollment ({}); name one", found.join(", ")),
    };
    ensure!(found.contains(&id), "no enrollment {id}");
    Ok(id)
}

fn find_vmrun() -> Result<PathBuf> {
    // CI has no VMware: scripts/test-windows-disk-access.ps1 runs a debug
    // build with a stand-in. Release builds never read this.
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("WADA_TEST_VMRUN") {
        return Ok(PathBuf::from(path));
    }
    let mut dirs = Vec::new();
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    for key in [
        r"SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation",
        r"SOFTWARE\VMware, Inc.\VMware Workstation",
    ] {
        if let Ok(path) = hklm
            .open_subkey(key)
            .and_then(|k| k.get_value::<String, _>("InstallPath"))
        {
            dirs.push(PathBuf::from(path));
        }
    }
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(base) = std::env::var_os(var) {
            dirs.push(PathBuf::from(base).join(r"VMware\VMware Workstation"));
        }
    }
    dirs.into_iter()
        .map(|d| d.join("vmrun.exe"))
        .find(|p| p.is_file())
        .context("VMware Workstation is not installed (no vmrun.exe found)")
}

fn vmrun(exe: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new(exe).args(["-T", "ws"]).args(args).output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    ensure!(
        out.status.success(),
        "vmrun {} failed: {}{}",
        args[0],
        text.trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(text)
}

/// Ctrl+C would end Wada before it checks the partition table after the VM
/// stops; ignore it and say how to end the session instead. VMware holds
/// the volume locks, so even closing the window leaves the disk guarded.
fn ignore_ctrl_c() {
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler,
    };
    use windows_sys::core::BOOL;
    unsafe extern "system" fn handler(ctrl: u32) -> BOOL {
        if ctrl == CTRL_C_EVENT || ctrl == CTRL_BREAK_EVENT {
            eprintln!("\nShut Linux down from inside the VM to end the session.");
            1
        } else {
            0
        }
    }
    // SAFETY: `handler` is a valid handler for the life of the process.
    unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
}

/// The VM's boot disk, which starts the loader the PC's firmware starts
/// from the shared ESP, or `None` when there is none to start: VMware's own
/// firmware finds no loader on the shared disk. Says which, either way.
fn boot_image(disk: &FoundDisk, approved: &[Guid]) -> Option<Vec<u8>> {
    let fallback = "The VM may stop at VMware's boot manager; pick the shared disk's loader there.";
    let Some(esp) = disk
        .table
        .partitions
        .iter()
        .find(|p| p.type_guid == types::EFI_SYSTEM && approved.contains(&p.unique_guid))
    else {
        println!("No EFI system partition is shared with the VM. {fallback}");
        return None;
    };
    let options = match win::firmware::boot_options() {
        Ok(Some(options)) => options,
        Ok(None) => {
            println!("This PC's firmware has no UEFI boot order. {fallback}");
            return None;
        }
        Err(err) => {
            println!("Could not read this PC's boot entries: {err}. {fallback}");
            return None;
        }
    };
    let Some(entry) = efi_boot::native_loader(&options, esp.unique_guid) else {
        println!(
            "This PC's firmware has no boot entry on partition {}. {fallback}",
            esp.number
        );
        return None;
    };
    let path = entry.path.clone()?;
    let target = BootTarget {
        esp: esp.unique_guid,
        path: path.clone(),
    };
    match boot_disk::image(&target) {
        Ok(image) => {
            println!(
                "Boot: {path} on partition {}, as this PC's boot entry \"{}\" does, through \
                 Wada's small boot disk (Limine {}). The VM's writes to that disk are thrown \
                 away when it stops.",
                esp.number,
                entry.description,
                boot_disk::LIMINE_VERSION
            );
            Some(image)
        }
        Err(err) => {
            println!("{err}. {fallback}");
            None
        }
    }
}

/// Writes one of Wada's files into the VM folder. The user may add files
/// there, so the file is written in a staging folder only administrators
/// can write, given [`FILE_SDDL`], and only then moved in: no handle the
/// user opened can outlive the change of ACL.
fn write_checked(path: &Path, bytes: &[u8]) -> Result<()> {
    let staging = root().join("staging");
    protect(&staging)?;
    let staged = staging.join(path.file_name().context("no file name")?);
    if fs::symlink_metadata(&staged).is_ok() {
        fs::remove_file(&staged)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    secure(&staged, FILE_SDDL, false)?;
    fs::rename(&staged, path).with_context(|| format!("moving {} into place", path.display()))?;
    secure(path, FILE_SDDL, false)?;
    ensure!(
        fs::read(path)? == bytes,
        "{} did not read back as written",
        path.display()
    );
    Ok(())
}

pub fn start(id: Option<String>, o: StartOptions) -> Result<()> {
    let result = run(id, &o);
    // From the shortcut, the console closes when Wada ends: keep it open on
    // anything the person must read.
    if o.quick
        && let Err(err) | Ok(Outcome::Warned(err)) = &result
    {
        show_console();
        eprintln!("{err:#}");
        eprintln!("Press Enter to close this window.");
        let _ = io::stdin().lock().read_line(&mut String::new());
    }
    match result {
        Ok(Outcome::Warned(err)) if !o.quick => {
            eprintln!("{err:#}");
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(err) => Err(err),
    }
}

enum Outcome {
    Clean,
    Warned(anyhow::Error),
}

fn run(id: Option<String>, o: &StartOptions) -> Result<Outcome> {
    protect_tree()?;
    let (id, e) = load(id)?;
    if e.backend == Backend::Hyperv {
        return hyperv::run(&id, &e, o);
    }
    let exe = find_vmrun()?;
    let identity = e.identity();
    let (disk, locks) = win::check_disk(&identity, &e.partitions)?;
    let (head, tail) = win::read_metadata(&disk)?;
    let plan = vmdk::plan(&disk.table, disk.geometry, &e.partitions, head, tail)?;
    describe(&disk, &e.partitions, &plan, &locks, "VMware");
    let boot_image = boot_image(&disk, &e.partitions);
    let vmx = vmware::vmx(&e.settings(boot_image.is_some())?)?;
    let names = Names {
        drive: disk.number,
        head: vmware::HEAD,
        tail: vmware::TAIL,
    };
    let descriptor = plan.descriptor(&names)?;
    let fingerprint = fingerprint(&[
        format!("{identity:?}").as_bytes(),
        plan.head(),
        plan.tail(),
        descriptor.as_bytes(),
        vmx.as_bytes(),
        boot_image.as_deref().unwrap_or(b"no boot disk"),
    ]);
    let confirmed = enrolled_dir().join(format!("{id}.confirmed"));
    let offline = offline_volumes(&locks)?;
    for v in &offline {
        println!(
            "Windows has {v} offline: VMware could read it but not write to it. Wada brings it \
             back online before starting, which changes nothing on the disk."
        );
    }
    println!(
        "Memory: {} MiB, CPUs: {}, network: {}",
        e.memory_mib,
        e.cpus,
        network_text(&e.network)
    );
    let same = confirm_plan(
        &confirmed,
        &fingerprint,
        o.quick,
        "Start Linux in VMware? [y/N]",
    )?;

    ignore_ctrl_c();
    // VMware locks and dismounts the exposed partitions' volumes itself
    // when it opens the disk, and fails if anyone else holds them: Wada
    // checks again and leaves the locking to it.
    let (again, _) = win::check_disk(&identity, &e.partitions)?;
    ensure!(
        again == disk,
        "the disk changed after the plan was shown; nothing was started"
    );
    let (head, tail) = win::read_metadata(&disk)?;
    ensure!(
        head == plan.head() && tail == plan.tail(),
        "the disk's partition table changed after the plan was shown; nothing was started"
    );
    for v in offline_volumes(&locks)? {
        win::bring_online(&v)?;
        ensure!(
            !win::volume_offline(&v)?,
            "Windows keeps {v} offline; nothing was started"
        );
        println!("Brought {v} back online.");
    }
    if !same {
        fs::write(&confirmed, &fingerprint)?;
    }
    let dir = vm_dir(&id);
    protect_vm(&dir)?;
    for entry in fs::read_dir(&dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        ensure!(
            !vmware::leftover_state(&name),
            "{} holds {name}, a suspended or snapshotted VM's state; Wada will not resume it. \
             Remove the enrollment and enroll again.",
            dir.display()
        );
    }
    vmdk::verify(&descriptor, &plan, &names)?;
    write_checked(&dir.join(vmware::HEAD), plan.head())?;
    write_checked(&dir.join(vmware::TAIL), plan.tail())?;
    write_checked(&dir.join(vmware::DESCRIPTOR), descriptor.as_bytes())?;
    if let Some(image) = &boot_image {
        write_checked(&dir.join(boot_disk::BOOT_IMAGE), image)?;
        write_checked(
            &dir.join(boot_disk::BOOT_DESCRIPTOR),
            boot_disk::descriptor().as_bytes(),
        )?;
    }
    write_checked(&dir.join(vmware::VMX), vmx.as_bytes())?;
    vmdk::verify(
        &fs::read_to_string(dir.join(vmware::DESCRIPTOR))?,
        &plan,
        &names,
    )?;

    let vmx_path = dir.join(vmware::VMX);
    let vmx_text = vmx_path
        .to_str()
        .context("the VM folder's path is not Unicode")?;
    if o.full_screen {
        // vmrun has no full screen; Workstation's own command line does.
        let ui = exe.with_file_name("vmware.exe");
        ensure!(
            ui.is_file(),
            "{} is missing, so Wada cannot open VMware full screen",
            ui.display()
        );
        Command::new(&ui)
            .args(["-X", "-q", vmx_text])
            .spawn()
            .context("starting VMware")?;
        wait_until_running(&exe, vmx_text)?;
    } else {
        vmrun(&exe, &["start", vmx_text, "gui"])?;
    }
    println!(
        "Linux is running in VMware. Keep this window open, and shut Linux down from \
         inside to end the session."
    );
    if o.quick {
        minimize_console();
    }
    let mut failures = 0;
    loop {
        thread::sleep(Duration::from_secs(3));
        match vmrun(&exe, &["list"]) {
            Ok(list) if !vmware::is_running(&list, vmx_text) => break,
            Ok(_) => failures = 0,
            // Not knowing is not the same as stopped: keep waiting.
            Err(err) => {
                failures += 1;
                if failures == 3 {
                    eprintln!("warning: cannot ask VMware whether the VM runs: {err:#}");
                }
            }
        }
    }
    let same = win::unchanged(&disk)?;
    ensure!(
        same,
        "the disk's partition table changed during the session; check it before you boot \
         either system"
    );
    println!("The VM has stopped. Windows may mount the Linux partitions' volumes again.");
    if let Some(v) = offline_volumes(&locks)?.first() {
        return Ok(Outcome::Warned(anyhow::anyhow!(
            "warning: Windows took {v} offline during the session; the next wada start brings it \
             back online"
        )));
    }
    Ok(Outcome::Clean)
}

/// Asks before a start, unless `quick` and the person confirmed this very
/// plan before. Returns whether they had.
fn confirm_plan(confirmed: &Path, fingerprint: &str, quick: bool, question: &str) -> Result<bool> {
    let same = fs::read_to_string(confirmed).is_ok_and(|t| t.trim() == fingerprint);
    if quick && same {
        println!("This is the plan you confirmed before: starting without asking.");
    } else {
        if quick {
            println!(
                "Wada asks because this plan is not one you confirmed before: something \
                 changed, or this is the first start."
            );
        }
        confirm(question)?;
    }
    Ok(same)
}

/// What the person confirmed: everything Wada writes for the VM and the
/// disk it is for. Equal fingerprints mean the same plan.
fn fingerprint(parts: &[&[u8]]) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Waits for VMware to power the VM on, when Workstation's own window
/// started it and so reports no failure back.
fn wait_until_running(exe: &Path, vmx: &str) -> Result<()> {
    for _ in 0..60 {
        thread::sleep(Duration::from_secs(2));
        if vmrun(exe, &["list"]).is_ok_and(|list| vmware::is_running(&list, vmx)) {
            return Ok(());
        }
    }
    bail!("VMware did not power the VM on within two minutes; its window says why")
}

fn minimize_console() {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_MINIMIZE, ShowWindow};
    // SAFETY: no arguments; a null result means no console window.
    let window = unsafe { GetConsoleWindow() };
    if !window.is_null() {
        // SAFETY: `window` is this process's console window.
        unsafe { ShowWindow(window, SW_MINIMIZE) };
    }
}

fn show_console() {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_RESTORE, ShowWindow};
    // SAFETY: as in minimize_console.
    let window = unsafe { GetConsoleWindow() };
    if !window.is_null() {
        // SAFETY: as in minimize_console.
        unsafe { ShowWindow(window, SW_RESTORE) };
    }
}

const SHORTCUT_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$path = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Linux (Wada).lnk'
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
$s.TargetPath = $env:WADA_LNK_TARGET
$s.Arguments = $env:WADA_LNK_ARGS
$s.WorkingDirectory = Split-Path -Parent $env:WADA_LNK_TARGET
$s.Description = 'Start Linux with Wada'
if ($env:WADA_LNK_ICON) { $s.IconLocation = "$env:WADA_LNK_ICON,0" }
$s.Save()
$path
"#;

/// Puts a desktop shortcut that runs `wada start <id> --quick`.
pub fn shortcut(id: Option<String>, full_screen: bool) -> Result<()> {
    protect_tree()?;
    let (id, _) = load(id)?;
    // The shortcut runs Wada as administrator on every click, so it runs a
    // copy only administrators can change, not the one in Downloads.
    let bin = root().join("bin");
    protect(&bin)?;
    let target = bin.join("wada.exe");
    let current = std::env::current_exe()?;
    if fs::canonicalize(&current).ok() != fs::canonicalize(&target).ok() {
        let staged = bin.join("wada.exe.new");
        fs::copy(&current, &staged)?;
        fs::rename(&staged, &target).with_context(|| {
            format!(
                "replacing {}; is Wada running from it? End that session first",
                target.display()
            )
        })?;
    }
    let mut args = format!("start {id} --quick");
    if full_screen {
        args.push_str(" --full-screen");
    }
    let (_, e) = load(Some(id.clone()))?;
    let icon = if e.backend == Backend::Hyperv {
        std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join(r"System32\vmconnect.exe"))
            .filter(|ui| ui.is_file())
    } else {
        find_vmrun()
            .map(|vmrun| vmrun.with_file_name("vmware.exe"))
            .ok()
            .filter(|ui| ui.is_file())
    };
    let system = std::env::var_os("SystemRoot").context("SystemRoot is not set")?;
    let powershell = PathBuf::from(system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut command = Command::new(powershell);
    command
        .args(["-NoProfile", "-NonInteractive", "-Command", SHORTCUT_SCRIPT])
        .env("WADA_LNK_TARGET", &target)
        .env("WADA_LNK_ARGS", &args);
    if let Some(icon) = &icon {
        command.env("WADA_LNK_ICON", icon);
    } else {
        command.env_remove("WADA_LNK_ICON");
    }
    let out = command.output().context("running PowerShell")?;
    ensure!(
        out.status.success(),
        "PowerShell could not make the shortcut: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let mut link = fs::read(&path)?;
    run_as_administrator(&mut link)?;
    fs::write(&path, &link)?;
    println!(
        "Put {} on your desktop. Each click asks Windows for administrator rights, runs \
         Wada's checks and starts Linux, without asking when the plan is the one you last \
         confirmed. After you update Wada, run wada shortcut again from the new copy.",
        path.display()
    );
    Ok(())
}

/// Sets the shell link's RunAsUser flag, the "Run as administrator" box in
/// its properties, which WScript.Shell cannot set (MS-SHLLINK 2.1.1).
fn run_as_administrator(link: &mut [u8]) -> Result<()> {
    const HEADER_SIZE: u32 = 0x4C;
    const RUN_AS_USER: u32 = 0x2000;
    ensure!(
        link.len() >= HEADER_SIZE as usize && link[..4] == HEADER_SIZE.to_le_bytes(),
        "the shortcut is not a shell link"
    );
    let flags = u32::from_le_bytes(link[20..24].try_into()?) | RUN_AS_USER;
    link[20..24].copy_from_slice(&flags.to_le_bytes());
    Ok(())
}

/// The volumes VMware will lock that Windows has offline.
fn offline_volumes(volumes: &[String]) -> Result<Vec<String>> {
    let mut offline = Vec::new();
    for v in volumes {
        if win::volume_offline(v)? {
            offline.push(v.clone());
        }
    }
    Ok(offline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fingerprint_changes_with_any_part_and_where_parts_split() {
        let base = fingerprint(&[b"ab", b"c"]);
        assert_eq!(base, fingerprint(&[b"ab", b"c"]));
        assert_eq!(base.len(), 64);
        assert_ne!(base, fingerprint(&[b"a", b"bc"]));
        assert_ne!(base, fingerprint(&[b"ab", b"d"]));
        assert_ne!(base, fingerprint(&[b"ab", b"c", b""]));
    }

    #[test]
    fn the_shortcut_gets_run_as_administrator_and_nothing_else() {
        let mut link = vec![0u8; 0x60];
        link[..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        link[20..24].copy_from_slice(&0x0000_0083u32.to_le_bytes());
        let before = link.clone();
        run_as_administrator(&mut link).unwrap();
        assert_eq!(u32::from_le_bytes(link[20..24].try_into().unwrap()), 0x2083);
        assert_eq!(link[..20], before[..20]);
        assert_eq!(link[24..], before[24..]);
        assert!(run_as_administrator(&mut [0u8; 8]).is_err());
        assert!(run_as_administrator(&mut [0u8; 0x60]).is_err());
    }

    #[test]
    fn default_sizes_stay_in_range() {
        assert_eq!(default_memory(None), 4096);
        assert_eq!(default_memory(Some(16 * 1024)), 8192);
        assert_eq!(default_memory(Some(64 * 1024)), 16384);
        assert_eq!(default_memory(Some(3 * 1024)), 2048);
        assert_eq!(default_memory(Some(10_003)), 4608);
        assert_eq!(default_memory(Some(8183)), 3584);
        assert!((1..=8).contains(&default_cpus()));
    }

    #[test]
    fn starts_the_only_enrollment_or_the_one_named() {
        let one = vec!["e1353b85".to_owned()];
        assert_eq!(choose(None, &one).unwrap(), "e1353b85");
        assert_eq!(choose(Some("e1353b85".into()), &one).unwrap(), "e1353b85");
        assert!(choose(Some("00000000".into()), &one).is_err());
        assert!(choose(None, &[]).is_err());
        let two = vec!["e1353b85".to_owned(), "087a7bf0".to_owned()];
        assert!(choose(None, &two).is_err());
        assert_eq!(choose(Some("087a7bf0".into()), &two).unwrap(), "087a7bf0");
    }

    #[test]
    fn enrollment_round_trips() {
        let e = Enrollment {
            disk_guid: types::LINUX_HOME,
            bytes: 2_000_398_934_016,
            serial: Some("WD-X".into()),
            partitions: vec![types::EFI_SYSTEM],
            memory_mib: 8192,
            cpus: 4,
            network: "internet".into(),
            backend: Backend::Hyperv,
            gpu: true,
            shared: true,
        };
        let text = serde_json::to_string(&e).unwrap();
        assert!(text.contains(r#""backend":"hyperv""#));
        assert_eq!(serde_json::from_str::<Enrollment>(&text).unwrap(), e);
        assert_eq!(e.settings(false).unwrap().network, Network::Nat);
    }

    #[test]
    fn enrollments_from_before_hyper_v_are_vmware() {
        let old = r#"{"disk_guid":"0fc63daf-8483-4772-8e79-3d69d8477de4","bytes":1,
            "serial":null,"partitions":[],"memory_mib":2048,"cpus":1,"network":"none"}"#;
        let e: Enrollment = serde_json::from_str(old).unwrap();
        assert_eq!(e.backend, Backend::Vmware);
        assert!(!e.gpu && !e.shared);
    }
}
