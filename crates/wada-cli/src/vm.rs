//! `wada enroll`, `wada start`, `wada status` and `wada stop`: the only
//! way a person reaches the Linux firewall service. Enrollment runs the
//! service binary as root; starting talks to the service's socket, shows the
//! whole plan and asks before anything is staged.
#![cfg_attr(
    not(target_os = "linux"),
    allow(
        dead_code,
        reason = "the plan helpers serve the Linux commands and their tests"
    )
)]
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::Args;
use serde_json::Value;

#[derive(Args, Default)]
pub struct StartOptions {
    /// Start without asking when the plan is exactly the one you last confirmed; ask as
    /// usual when anything changed. For the desktop shortcut. Windows host only.
    #[arg(long)]
    pub quick: bool,
    /// Open VMware full screen (Hyper-V's window has its own button). Windows host only.
    #[arg(long)]
    pub full_screen: bool,
    /// Also open the Wada display window for Hyprland, beside Hyper-V's own window. Linux
    /// serves it with `wada-display session`. Hyper-V with a shared disk only.
    #[arg(long)]
    pub display: bool,
}

#[derive(Args)]
pub struct EnrollOptions {
    /// The Windows system partition, such as /dev/nvme0n1p3. Asked for when left out.
    #[arg(long, value_name = "PARTITION")]
    pub system: Option<PathBuf>,
    /// Windows' EFI system partition, when its disk has more than one.
    #[arg(long, value_name = "PARTITION")]
    pub esp: Option<PathBuf>,
    /// Another partition the VM may write, such as Windows' recovery partition. Repeatable.
    #[arg(long = "dedicated", value_name = "PARTITION")]
    pub dedicated: Vec<PathBuf>,
    /// On a Windows host: the number of the disk that holds Linux, as Disk
    /// Management shows it. Asked for when several disks hold Linux.
    #[arg(long, value_name = "NUMBER", conflicts_with_all = ["system", "esp", "dedicated"])]
    pub disk: Option<u32>,
    /// The desktop user who will start the VM. Defaults to the user who ran sudo.
    #[arg(long, value_name = "NAME")]
    pub user: Option<String>,
    /// Remove this enrollment instead (its record and private ESP).
    #[arg(long, value_name = "ID", conflicts_with_all = ["system", "esp", "dedicated", "disk"])]
    pub remove: Option<String>,
    /// The VM's memory, such as 8G or 6144M. Defaults to half the host's, at most 16G.
    #[arg(long, value_parser = parse_memory, conflicts_with = "remove")]
    pub memory: Option<u32>,
    /// The VM's virtual CPUs. Defaults to half the host's, at most 8.
    #[arg(long, conflicts_with = "remove")]
    pub cpus: Option<u8>,
    /// What the VM can reach. internet: the internet and LAN, not services that
    /// listen only on this computer's localhost (the default). internet-and-host:
    /// those too. none: no network adapter.
    #[arg(long, value_parser = ["internet", "internet-and-host", "none"], conflicts_with = "remove")]
    pub network: Option<String>,
    /// On a Windows host: run Linux in Hyper-V instead of VMware, with a share
    /// of the GPU. On a disk of its own Linux gets the whole disk; on one it
    /// shares with Windows, Wada serves only Linux's partitions, which needs
    /// the wada package installed in Linux.
    #[arg(long, conflicts_with_all = ["system", "esp", "dedicated", "remove"])]
    pub hyperv: bool,
    /// With --hyperv: no share of the GPU.
    #[arg(long, requires = "hyperv")]
    pub no_gpu: bool,
    /// Do not ask for confirmation.
    #[arg(long)]
    pub yes: bool,
}

/// MiB from "8G", "8g", "6144M" or a plain number of MiB.
/// The service's network name, as the plan shows it.
fn network(name: &Value) -> &'static str {
    match name.as_str() {
        Some("internet") => "internet and LAN, not this computer's local-only services",
        Some("internet-and-host") => "internet, LAN and this computer's local-only services",
        Some("none") => "none (no network adapter)",
        _ => "unknown",
    }
}

pub fn parse_memory(text: &str) -> Result<u32, String> {
    let lower = text.trim().to_ascii_lowercase();
    let lower = lower.strip_suffix("ib").unwrap_or(&lower);
    let (number, scale) = if let Some(n) = lower.strip_suffix('g') {
        (n, 1024)
    } else {
        (lower.strip_suffix('m').unwrap_or(lower), 1)
    };
    let n: u32 = number
        .parse()
        .map_err(|_| format!("{text} is not a size such as 8G or 6144M"))?;
    n.checked_mul(scale)
        .filter(|m| *m >= 1024)
        .ok_or_else(|| format!("{text}: at least 1G"))
}

/// A row of the service's plan, as `wada start` shows it.
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub slot: u64,
    pub device: String,
    pub length: u64,
    pub access: &'static str,
}

/// Turn the service's prepare-plan reply into rows. Refuse a reply that does
/// not have the fields the protocol promises, rather than show half a plan.
pub fn plan_rows(plan: &Value) -> Result<Vec<Row>> {
    let Some(esp) = plan["private_esp_slot"].as_u64() else {
        bail!("the service's plan has no private ESP slot")
    };
    let Some(parts) = plan["partitions"].as_array() else {
        bail!("the service's plan has no partitions")
    };
    let mut rows = Vec::new();
    for p in parts {
        let (Some(slot), Some(device), Some(length), Some(writable)) = (
            p["slot"].as_u64(),
            p["device"].as_str(),
            p["length"].as_u64(),
            p["writable"].as_bool(),
        ) else {
            bail!("malformed partition in the service's plan")
        };
        let access = if slot == esp {
            "replaced by Wada's private copy"
        } else if writable {
            "the VM can read and write it"
        } else {
            "hidden from the VM"
        };
        rows.push(Row {
            slot,
            device: device.to_owned(),
            length,
            access,
        });
    }
    if !rows.iter().any(|r| r.slot == esp) {
        bail!("the service's plan does not list the ESP");
    }
    Ok(rows)
}

/// Read the enrollment index entries that belong to `uid`.
pub fn enrollments(dir: &Path, uid: u32) -> Vec<(String, Value)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<_> = entries
        .filter_map(|e| {
            let e = e.ok()?;
            let id = e.file_name().into_string().ok()?;
            let text = std::fs::read_to_string(e.path()).ok()?;
            let value: Value = serde_json::from_str(&text).ok()?;
            (value["uid"].as_u64() == Some(u64::from(uid))).then_some((id, value))
        })
        .filter(|(id, _)| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

#[cfg(target_os = "linux")]
pub use linux::{enroll, start, status, stop, view};

#[cfg(not(target_os = "linux"))]
mod other {
    use super::*;
    #[cfg(windows)]
    const MESSAGE: &str = "on a Windows host the VM runs in VMware's window: \
        view it and shut Linux down there";
    #[cfg(not(windows))]
    const MESSAGE: &str = "starting the other system needs a Linux or Windows host";
    pub fn enroll(_: EnrollOptions) -> Result<()> {
        bail!(MESSAGE)
    }
    pub fn start(_: Option<String>, _: StartOptions) -> Result<()> {
        bail!(MESSAGE)
    }
    #[cfg(not(windows))]
    pub fn shortcut(_: Option<String>, _: bool) -> Result<()> {
        bail!("the desktop shortcut is for a Windows host")
    }
    pub fn status(_: Option<String>) -> Result<()> {
        bail!(MESSAGE)
    }
    pub fn stop(_: Option<String>) -> Result<()> {
        bail!(MESSAGE)
    }
    pub fn view(_: Option<String>, _: bool) -> Result<()> {
        bail!(MESSAGE)
    }
}
#[cfg(windows)]
pub use crate::windows_vm::{enroll, shortcut, start};
#[cfg(not(any(target_os = "linux", windows)))]
pub use other::{enroll, shortcut, start, status, stop, view};
#[cfg(target_os = "linux")]
pub fn shortcut(_: Option<String>, _: bool) -> Result<()> {
    bail!("the desktop shortcut is for a Windows host")
}
#[cfg(windows)]
pub use other::{status, stop, view};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::io::{self, BufRead, Read, Write};
    use std::net::Shutdown;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};

    use anyhow::{Context, ensure};
    use serde_json::json;
    use wada_core::classify::Role;
    use wada_core::host;
    use wada_core::ntfs::WindowsState;
    use wada_core::probe::Filesystem;

    const SERVICE: &str = "/usr/libexec/wada-service";
    const SOCKET: &str = "/run/wada.sock";
    const ENROLLED: &str = "/etc/wada/enrolled";

    fn ask(question: &str) -> Result<String> {
        print!("{question} ");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }

    fn uid() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    fn user_id(name: &str) -> Result<u32> {
        let out = Command::new("/usr/bin/id").args(["-u", name]).output()?;
        ensure!(out.status.success(), "no user named {name}");
        Ok(String::from_utf8(out.stdout)?.trim().parse()?)
    }

    /// The Windows system volumes that `doctor` would offer: clean, not in
    /// use, with a device node. Returns (volume, its disk, other partitions
    /// of that disk the VM will not see unless named).
    fn candidates() -> Result<Vec<(String, String, Vec<String>)>> {
        let scan = host::scan_host().map_err(|e| anyhow::anyhow!(e))?;
        let mut found = Vec::new();
        for disk in &scan.disks {
            for p in &disk.partitions {
                let clean = matches!(
                    p.windows_state,
                    Some(WindowsState::Clean {
                        system_volume: true
                    })
                );
                if let (true, Some(path), Filesystem::Ntfs, true) =
                    (clean, &p.path, p.filesystem, p.in_use.is_empty())
                {
                    let extra = disk
                        .partitions
                        .iter()
                        .filter(|q| {
                            q.number != p.number
                                && (matches!(q.role, Role::MicrosoftReserved)
                                    || q.type_guid == wada_core::guid::types::WINDOWS_RECOVERY)
                        })
                        .filter_map(|q| q.path.clone())
                        .collect();
                    found.push((path.clone(), disk.path.clone(), extra));
                }
            }
        }
        Ok(found)
    }

    pub fn enroll(o: EnrollOptions) -> Result<()> {
        ensure!(
            uid() == 0,
            "enrollment writes root-owned files: run it as sudo wada enroll"
        );
        ensure!(
            o.disk.is_none(),
            "--disk is for a Windows host; on Linux, name the Windows partition with --system"
        );
        ensure!(!o.hyperv, "--hyperv is for a Windows host");
        let mut command = Command::new(SERVICE);
        if let Some(id) = &o.remove {
            command.args(["--unenroll", id]);
            ensure!(command.status()?.success(), "removal refused");
            println!("Removed enrollment {id}.");
            return Ok(());
        }
        let owner = match (&o.user, std::env::var("SUDO_UID")) {
            (Some(name), _) => user_id(name)?,
            (None, Ok(id)) => id.parse()?,
            (None, Err(_)) => bail!("say which desktop user starts the VM with --user NAME"),
        };
        ensure!(owner != 0, "enroll for your desktop user, not root");
        let (system, extra) = match &o.system {
            Some(path) => (path.clone(), Vec::new()),
            None => {
                let found = candidates()?;
                let pick = match found.as_slice() {
                    [] => bail!(
                        "found no Windows that can be enrolled. Run wada doctor to see why \
                         (Windows must be shut down fully, not hibernated, and not mounted)"
                    ),
                    [one] => one,
                    many => {
                        println!("Windows installations found:");
                        for (i, (path, disk, _)) in many.iter().enumerate() {
                            println!("  {}. {path} on {disk}", i + 1);
                        }
                        let n: usize = ask("Which one?")?.parse().context("a number")?;
                        many.get(n.wrapping_sub(1)).context("no such entry")?
                    }
                };
                (PathBuf::from(&pick.0), pick.2.clone())
            }
        };
        println!("Wada will enroll Windows on {}.", system.display());
        println!("  - The VM can write that partition{}.", {
            if o.dedicated.is_empty() {
                String::new()
            } else {
                let names: Vec<_> = o
                    .dedicated
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                format!(" and {}", names.join(", "))
            }
        });
        println!(
            "  - Windows' EFI partition is copied; the VM boots from the copy, never the original."
        );
        println!("  - Every other partition of that disk is hidden from the VM.");
        let hidden: Vec<_> = extra
            .iter()
            .filter(|p| !o.dedicated.iter().any(|d| d == Path::new(p)))
            .collect();
        if !hidden.is_empty() {
            println!(
                "  - Hidden too: {}. Add one with --dedicated if Windows should reach it.",
                hidden
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if !o.yes && !ask("Enroll it? [y/N]")?.eq_ignore_ascii_case("y") {
            bail!("nothing was enrolled");
        }
        command
            .arg("--enroll")
            .args(["--uid", &owner.to_string()])
            .arg("--system")
            .arg(&system);
        if let Some(esp) = &o.esp {
            command.arg("--esp").arg(esp);
        }
        for d in &o.dedicated {
            command.arg("--dedicated").arg(d);
        }
        if let Some(m) = o.memory {
            command.args(["--memory-mib", &m.to_string()]);
        }
        if let Some(c) = o.cpus {
            command.args(["--vcpus", &c.to_string()]);
        }
        if let Some(n) = &o.network {
            command.args(["--network", n]);
        }
        let out = command.stderr(Stdio::inherit()).output()?;
        ensure!(out.status.success(), "enrollment refused; nothing was kept");
        let result: Value = serde_json::from_slice(&out.stdout)?;
        let id = result["id"].as_str().context("enrollment ID")?;
        println!(
            "Enrolled as {id}, with {} MiB of memory, {} CPUs and network: {}. Start it with: wada start",
            result["memory_mib"],
            result["vcpus"],
            network(&result["network"])
        );
        Ok(())
    }

    fn request(body: Value, wait: bool) -> Result<Value> {
        let mut socket = UnixStream::connect(SOCKET).with_context(|| {
            format!(
                "cannot reach the Wada service at {SOCKET}. Is wada.socket enabled, \
                 and is your user in the wada group?"
            )
        })?;
        let bytes = serde_json::to_vec(&body)?;
        ensure!(bytes.len() <= 256);
        socket.write_all(&bytes)?;
        socket.shutdown(Shutdown::Write)?;
        // Starting waits for the administrator prompt and the boot checks.
        if !wait {
            socket.set_read_timeout(Some(std::time::Duration::from_secs(60)))?;
        }
        let mut reply = Vec::new();
        socket.take(1 << 20).read_to_end(&mut reply)?;
        let value: Value = serde_json::from_slice(&reply).context("unreadable reply")?;
        if value.get("error").is_some() {
            bail!("the service refused. Its reason is in: journalctl -u wada");
        }
        Ok(value)
    }

    fn session_file() -> Result<PathBuf> {
        let base = std::env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
        Ok(Path::new(&base).join("wada").join("session"))
    }

    fn session(given: Option<String>) -> Result<String> {
        if let Some(id) = given {
            return Ok(id);
        }
        let path = session_file()?;
        let id = std::fs::read_to_string(&path)
            .with_context(|| format!("no session given and none recorded in {}", path.display()))?;
        Ok(id.trim().to_owned())
    }

    fn human(bytes: u64) -> String {
        let gib = bytes as f64 / (1u64 << 30) as f64;
        if gib >= 1.0 {
            format!("{gib:.1} GiB")
        } else {
            format!("{} MiB", bytes >> 20)
        }
    }

    pub fn start(id: Option<String>, o: StartOptions) -> Result<()> {
        if o.quick || o.full_screen {
            bail!(
                "--quick and --full-screen are for a Windows host; here, use wada view \
                 --full-screen"
            );
        }
        let id = match id {
            Some(id) => id,
            None => match enrollments(Path::new(ENROLLED), uid()).as_slice() {
                [] => bail!("you have no enrollment. Run sudo wada enroll first"),
                [(id, _)] => id.clone(),
                many => {
                    let list: Vec<_> = many
                        .iter()
                        .map(|(id, v)| format!("{id} ({})", v["system"].as_str().unwrap_or("?")))
                        .collect();
                    bail!(
                        "you have several enrollments; name one: {}",
                        list.join(", ")
                    )
                }
            },
        };
        let plan = request(json!({"op":"prepare-plan","id":id}), false)?;
        let rows = plan_rows(&plan)?;
        let session = plan["id"].as_str().context("session ID")?.to_owned();
        let digest = plan["digest"].as_str().context("plan digest")?.to_owned();
        println!(
            "Disk {} ({})",
            plan["disk"].as_str().unwrap_or("?"),
            plan["wwid"].as_str().unwrap_or("?")
        );
        for r in &rows {
            println!(
                "  #{:<2} {:<8} {:>10}  {}",
                r.slot,
                r.device,
                human(r.length),
                r.access
            );
        }
        println!(
            "VM size: {} MiB of memory, {} CPUs",
            plan["memory_mib"], plan["vcpus"]
        );
        println!("Network: {}", network(&plan["network"]));
        if let Some(warning) = plan["warning"].as_str() {
            println!("{warning}");
        }
        println!("This plan expires in 90 seconds.");
        if ask("Start the VM? Type yes:")? != "yes" {
            request(json!({"op":"stop","id":session}), false)?;
            bail!("not started");
        }
        let started = request(
            json!({"op":"confirm-start","id":session,"digest":digest}),
            true,
        )?;
        let path = session_file()?;
        if let Some(dir) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?
            .write_all(session.as_bytes())?;
        println!(
            "The VM is {}. See it with: wada view. Shut Windows down from inside, or run: wada stop",
            started["phase"].as_str().unwrap_or("starting")
        );
        Ok(())
    }

    /// Ask the service for one display connection of the session.
    fn display(session: &str) -> Result<UnixStream> {
        let mut socket = UnixStream::connect(SOCKET)?;
        socket.write_all(&serde_json::to_vec(&json!({"op":"display","id":session}))?)?;
        socket.shutdown(Shutdown::Write)?;
        socket.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
        let mut buf = [0; 256];
        let (n, fd) = wada_core::host::fdpass::recv(&socket, &mut buf)?;
        let mut reply = buf[..n].to_vec();
        socket.take(4096).read_to_end(&mut reply)?;
        let value: Value = serde_json::from_slice(&reply).context("unreadable reply")?;
        ensure!(
            value["display"] == "spice",
            "the service refused the display. Its reason is in: journalctl -u wada"
        );
        Ok(UnixStream::from(fd.context("no display descriptor")?))
    }

    /// Copy both ways until either side closes.
    fn splice(viewer: UnixStream, vm: UnixStream) -> Result<()> {
        let (mut v_in, mut vm_out) = (viewer.try_clone()?, vm.try_clone()?);
        let up = std::thread::spawn(move || {
            let _ = io::copy(&mut v_in, &mut vm_out);
            let _ = vm_out.shutdown(Shutdown::Write);
        });
        let (mut vm_in, mut v_out) = (vm, viewer);
        let _ = io::copy(&mut vm_in, &mut v_out);
        let _ = v_out.shutdown(Shutdown::Both);
        let _ = up.join();
        Ok(())
    }

    /// Show the VM in a window. A private socket in the user's runtime
    /// directory stands in for the VM's display: each SPICE channel the
    /// viewer opens there is joined to a fresh connection from the service.
    /// Sound plays and USB devices are redirected from this session.
    pub fn view(id: Option<String>, full_screen: bool) -> Result<()> {
        use std::os::unix::net::UnixListener;
        let session = session(id)?;
        ensure!(
            session.len() == 32 && session.bytes().all(|b| b.is_ascii_hexdigit()),
            "a session ID is 32 hex digits"
        );
        // Fail early, with the service's reason, if this login cannot view it.
        let first = display(&session)?;
        let dir = session_file()?.parent().context("runtime dir")?.to_owned();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let path = dir.join(format!("{session}.spice"));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        let uri = format!("spice+unix://{}", path.display());
        let mut pending = Some(first);
        let s = session.clone();
        std::thread::spawn(move || {
            for viewer in listener.incoming() {
                let Ok(viewer) = viewer else { continue };
                let vm = match pending.take() {
                    Some(vm) => Ok(vm),
                    None => display(&s),
                };
                match vm {
                    Ok(vm) => {
                        std::thread::spawn(move || splice(viewer, vm));
                    }
                    Err(e) => eprintln!("wada: display channel refused: {e:#}"),
                }
            }
        });
        let mut viewer = Command::new("remote-viewer");
        viewer.args(["--title", "Wada"]);
        if full_screen {
            viewer.arg("--full-screen");
        }
        let result = match viewer.arg(&uri).status() {
            Ok(status) => {
                ensure!(status.success(), "the viewer exited with {status}");
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                println!(
                    "remote-viewer was not found. Install virt-viewer, or open {uri} \
                     in another SPICE client. Press Ctrl+C to stop."
                );
                loop {
                    std::thread::park();
                }
            }
            Err(e) => Err(e.into()),
        };
        let _ = std::fs::remove_file(&path);
        result
    }

    pub fn status(id: Option<String>) -> Result<()> {
        let id = session(id)?;
        let reply = request(json!({"op":"status","id":id}), false)?;
        println!("{id}: {}", reply["phase"].as_str().unwrap_or("unknown"));
        Ok(())
    }

    pub fn stop(id: Option<String>) -> Result<()> {
        let id = session(id)?;
        let reply = request(json!({"op":"stop","id":id}), false)?;
        println!(
            "{id}: {}. Windows is asked to shut down; Wada releases the disk after it does.",
            reply["phase"].as_str().unwrap_or("unknown")
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn plan() -> Value {
        json!({
            "id": "0123456789abcdef0123456789abcdef",
            "digest": "ab".repeat(32),
            "private_esp_slot": 1,
            "partitions": [
                {"slot":1,"guid":"E","device":"259:1","offset":1048576,"length":104857600,"writable":false},
                {"slot":2,"guid":"M","device":"259:2","offset":105906176,"length":16777216,"writable":false},
                {"slot":3,"guid":"W","device":"259:3","offset":122683392,"length":107374182400u64,"writable":true}
            ]
        })
    }

    #[test]
    fn shows_every_partition_and_what_the_vm_may_do() {
        let rows = plan_rows(&plan()).unwrap();
        let access: Vec<_> = rows.iter().map(|r| (r.slot, r.access)).collect();
        assert_eq!(
            access,
            [
                (1, "replaced by Wada's private copy"),
                (2, "hidden from the VM"),
                (3, "the VM can read and write it"),
            ]
        );
    }

    #[test]
    fn refuses_half_a_plan() {
        let mut p = plan();
        p["partitions"][2]["writable"] = Value::Null;
        assert!(plan_rows(&p).is_err());
        let mut p = plan();
        p["private_esp_slot"] = json!(9);
        assert!(plan_rows(&p).is_err());
        assert!(plan_rows(&json!({"error":"refused"})).is_err());
    }

    #[test]
    fn reads_memory_sizes() {
        assert_eq!(parse_memory("8G"), Ok(8192));
        assert_eq!(parse_memory("8g"), Ok(8192));
        assert_eq!(parse_memory("6144M"), Ok(6144));
        assert_eq!(parse_memory("6144"), Ok(6144));
        assert_eq!(parse_memory("16GiB"), Ok(16384));
        for bad in ["", "G", "512M", "eight", "8T", "-1G", "99999999G"] {
            assert!(parse_memory(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn lists_only_the_callers_enrollments() {
        let dir = tempfile::tempdir().unwrap();
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        std::fs::write(dir.path().join(&a), r#"{"uid":1000,"system":"/dev/sda3"}"#).unwrap();
        std::fs::write(dir.path().join(&b), r#"{"uid":1001,"system":"/dev/sdb3"}"#).unwrap();
        std::fs::write(dir.path().join("junk"), r#"{"uid":1000}"#).unwrap();
        std::fs::write(dir.path().join("c".repeat(32)), "not json").unwrap();
        let mine = enrollments(dir.path(), 1000);
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].0, a);
        assert!(enrollments(&dir.path().join("missing"), 1000).is_empty());
    }
}
