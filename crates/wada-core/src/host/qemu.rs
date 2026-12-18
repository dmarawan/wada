//! Linux x86-64 boot backend. The supervisor owns disk admission, exclusive
//! claims and final revalidation. No disk path or arbitrary command-line
//! fragments cross this boundary. There is deliberately no CLI entry point.

pub(crate) mod firmware;
#[cfg(test)]
mod net_tests;
mod ovmf;
#[cfg(test)]
mod tests;

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::firewall::private::{PrivateDir, PrivateFile};
use crate::gpt::strict::Geometry;
use crate::guid::Guid;

const QEMU: &str = "/usr/bin/qemu-system-x86_64";
const SWTPM: &str = "/usr/bin/swtpm";
const PASST: &str = "/usr/bin/passt";
/// The resolver address the guest is given when the host's own resolver is on
/// loopback (systemd-resolved). passt maps only DNS (ports 53 and 853) sent
/// there to the host's resolver; the same address as Podman uses.
const DNS_FORWARD: &str = "169.254.1.1";
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Error)]
pub enum Error {
    #[error("the VM backend refuses root and setuid callers")]
    Privileged,
    #[error("unsupported VM resources, disk geometry or private ESP bounds")]
    Configuration,
    #[error("expected a read/write direct I/O descriptor for the approved disk")]
    Descriptor,
    #[error("expected a new private VM state directory")]
    State,
    #[error("expected a blank OVMF 4M variable template")]
    Firmware,
    #[error("expected one non-Secure-Boot x86_64 q35 4M OVMF pair, found {0}")]
    Discovery(String),
    #[error("QEMU reported unexpected disk settings")]
    DiskGraph,
    #[error("unexpected QMP response or VM state")]
    Monitor,
    #[error("swtpm exited unexpectedly")]
    Tpm,
    #[error("the guest network (passt) did not start")]
    Network,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// The private ESP, in the guest's logical blocks.
#[derive(Debug, Clone, Copy)]
pub struct BootTarget {
    pub slot: u32,
    pub first_lba: u64,
    pub blocks: u64,
    pub guid: Guid,
}

/// What the guest can reach, chosen at enrollment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Network {
    /// The internet and the LAN through passt, run as the VM account. The
    /// guest cannot reach services that listen only on the host's loopback.
    #[default]
    Internet,
    /// QEMU user networking. The guest also reaches the host's loopback
    /// services at 10.0.2.2.
    InternetAndHost,
    /// No network adapter.
    #[serde(rename = "none")]
    Off,
}

impl Network {
    pub const NAMES: [&str; 3] = ["internet", "internet-and-host", "none"];

    pub fn from_name(name: &str) -> Option<Self> {
        serde_json::from_value(Value::String(name.to_owned())).ok()
    }

    pub fn describe(self) -> &'static str {
        match self {
            Network::Internet => "internet and LAN, not the host's local-only services (passt)",
            Network::InternetAndHost => {
                "internet, LAN and the host's local-only services (QEMU user networking)"
            }
            Network::Off => "none: the VM has no network adapter",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub memory_mib: u32,
    pub vcpus: u8,
    pub geometry: Geometry,
    pub esp: BootTarget,
    pub network: Network,
}

#[derive(Clone, Copy)]
enum Backend {
    Kvm,
    #[cfg(feature = "claimed-fixture")]
    ClaimedFixture,
    // No software fallback or regular-file backend in the installed code.
    #[cfg(test)]
    Fixture,
}

impl Backend {
    fn driver(self) -> &'static str {
        match self {
            Backend::Kvm => "host_device",
            #[cfg(feature = "claimed-fixture")]
            Backend::ClaimedFixture => "host_device",
            #[cfg(test)]
            Backend::Fixture => "file",
        }
    }
}

fn check_uid(real: u32, effective: u32, saved: u32) -> Result<(), Error> {
    if effective == 0 || real != effective || saved != effective {
        return Err(Error::Privileged);
    }
    Ok(())
}

fn unprivileged() -> Result<(), Error> {
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    // SAFETY: all three pointers are valid output parameters.
    if unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    check_uid(real, effective, saved)
}

impl Config {
    fn validate(self) -> Result<(), Error> {
        let Self {
            geometry: g, esp, ..
        } = self;
        g.validate().map_err(|_| Error::Configuration)?;
        let reservation = (1 << 20) / g.logical;
        let blocks = g.bytes / g.logical;
        if !(512..=262144).contains(&self.memory_mib)
            || !(1..=64).contains(&self.vcpus)
            || !(1..=128).contains(&esp.slot)
            || esp.guid.is_zero()
            || esp.blocks == 0
            || esp.first_lba < reservation
            || esp
                .first_lba
                .checked_add(esp.blocks)
                .and_then(|end| end.checked_add(reservation))
                .is_none_or(|end| end > blocks)
            || !esp.first_lba.is_multiple_of(g.physical / g.logical)
            || !esp.blocks.is_multiple_of(g.physical / g.logical)
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    fn check_disk(self, disk: &File, backend: Backend) -> Result<(), Error> {
        self.validate()?;
        let meta = disk.metadata()?;
        let kind = match backend {
            Backend::Kvm => meta.file_type().is_block_device(),
            #[cfg(feature = "claimed-fixture")]
            Backend::ClaimedFixture => meta.file_type().is_block_device(),
            #[cfg(test)]
            Backend::Fixture => meta.is_file() && meta.len() == self.geometry.bytes,
        };
        // SAFETY: F_GETFL only queries the live descriptor's status flags.
        let flags = unsafe { libc::fcntl(disk.as_raw_fd(), libc::F_GETFL) };
        if !kind
            || disk.as_raw_fd() < 3
            || flags < 0
            || flags & (libc::O_ACCMODE | libc::O_DIRECT | libc::O_APPEND)
                != libc::O_RDWR | libc::O_DIRECT
        {
            return Err(Error::Descriptor);
        }
        Ok(())
    }

    fn check_graph(self, nodes: &Value, backend: Backend) -> Result<(), Error> {
        let nodes = nodes.as_array().ok_or(Error::DiskGraph)?;
        for (name, driver) in [("disk", "raw"), ("source", backend.driver())] {
            let node = nodes
                .iter()
                .find(|n| n["node-name"] == name)
                .ok_or(Error::DiskGraph)?;
            if node["drv"] != driver
                || node["ro"] != false
                || node["file"] != "/dev/fdset/1"
                || node["image"]["virtual-size"] != self.geometry.bytes
                || node["backing_file_depth"] != 0
                || node["cache"]["direct"] != true
                || node["cache"]["no-flush"] != false
                || node["cache"]["writeback"] != true
            {
                return Err(Error::DiskGraph);
            }
        }
        Ok(())
    }

    fn arguments(
        self,
        backend: Backend,
        disk: RawFd,
        tpm: RawFd,
        qmp: RawFd,
        net: Option<RawFd>,
        code: &str,
    ) -> Vec<String> {
        let driver = backend.driver();
        let (accel, cpu) = match backend {
            Backend::Kvm => ("kvm", "host"),
            #[cfg(feature = "claimed-fixture")]
            Backend::ClaimedFixture => ("tcg", "max"),
            #[cfg(test)]
            Backend::Fixture => ("tcg", "max"),
        };
        // Keep cache=none semantics through both nodes. A raw node prevents
        // the guest's first bytes from selecting a format or backing chain.
        let policy = "read-only=off,auto-read-only=off,cache.direct=on,cache.no-flush=off,discard=ignore,detect-zeroes=off";
        let args = [
            "-nodefaults",
            "-no-user-config",
            "-S",
            // A socket chardev, unlike stdio, accepts descriptors (getfd).
            "-chardev",
            &format!("socket,id=qmp,fd={qmp}"),
            "-mon",
            "chardev=qmp,mode=control",
            "-machine",
            "q35",
            "-accel",
            accel,
            "-cpu",
            cpu,
            "-m",
            &self.memory_mib.to_string(),
            "-smp",
            &self.vcpus.to_string(),
            "-drive",
            &format!("if=pflash,unit=0,format=raw,readonly=on,file={code}"),
            "-drive",
            "if=pflash,unit=1,format=raw,file=vars.fd",
            "-chardev",
            &format!("socket,id=tpm,fd={tpm}"),
            "-tpmdev",
            "emulator,id=tpm0,chardev=tpm",
            "-device",
            "tpm-crb,tpmdev=tpm0",
            "-add-fd",
            &format!("fd={disk},set=1"),
            "-blockdev",
            &format!("driver={driver},node-name=source,filename=/dev/fdset/1,aio=native,{policy}"),
            "-blockdev",
            &format!("driver=raw,node-name=disk,file=source,{policy}"),
            "-device",
            &format!(
                "virtio-blk-pci,drive=disk,logical_block_size={},physical_block_size={},write-cache=on,discard=off,write-zeroes=off,werror=stop,rerror=report",
                self.geometry.logical, self.geometry.physical
            ),
            // Display, sound, pointer and agent go over SPICE. Its socket is
            // reachable only by this account; the desktop user gets each
            // channel as a descriptor the service passes (add_display_client).
            "-spice",
            "unix=on,addr=spice.sock,disable-ticketing=on,seamless-migration=off",
            "-device",
            "qxl-vga,vgamem_mb=64",
            "-device",
            "qemu-xhci,id=xhci",
            "-device",
            "usb-tablet,bus=xhci.0",
            "-audiodev",
            "spice,id=audio",
            "-device",
            "ich9-intel-hda",
            "-device",
            "hda-duplex,audiodev=audio",
            "-device",
            "virtio-serial-pci",
            "-chardev",
            "spicevmc,id=vdagent,name=vdagent",
            "-device",
            "virtserialport,chardev=vdagent,name=com.redhat.spice.0",
            // USB devices the person picks in the viewer, one per slot.
            "-chardev",
            "spicevmc,id=usb1,name=usbredir",
            "-device",
            "usb-redir,chardev=usb1,bus=xhci.0",
            "-chardev",
            "spicevmc,id=usb2,name=usbredir",
            "-device",
            "usb-redir,chardev=usb2,bus=xhci.0",
        ];
        let mut args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        // The adapter goes last, so the other devices keep their PCI slots
        // whichever network the enrollment chose.
        let netdev = match (self.network, net) {
            (Network::Internet, Some(fd)) => Some(format!(
                "stream,id=net,server=off,addr.type=fd,addr.str={fd}"
            )),
            (Network::InternetAndHost, None) => Some("user,id=net".to_owned()),
            _ => None,
        };
        if let Some(netdev) = netdev {
            args.extend([
                "-netdev".to_owned(),
                netdev,
                "-device".to_owned(),
                "virtio-net-pci,netdev=net,romfile=".to_owned(),
            ]);
        }
        args
    }

    /// Provision a new private VM in an empty directory and start it paused.
    /// Only the unprivileged supervisor may call this after confirmation,
    /// with a duplicate of a claimed firewall descriptor. The caller retains
    /// the claim. Restart and recovery of guest-modified state are the supervisor's job.
    pub fn reopen_paused(self, dir: &PrivateDir, disk: &File, tpm_dir: &File) -> Result<Vm, Error> {
        unprivileged()?;
        #[cfg(feature = "claimed-fixture")]
        let backend = Backend::ClaimedFixture;
        #[cfg(not(feature = "claimed-fixture"))]
        let backend = Backend::Kvm;
        self.check_disk(disk, backend)?;
        let vars = dir.reopen_vars()?;
        let mut raw = vec![0; 0x84000];
        vars.file().read_exact_at(&mut raw, 0)?;
        ovmf::check(&raw, self.esp)?;
        let cwd = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir.path())?;
        let id = dir.identity()?;
        let m = cwd.metadata()?;
        if (id.device, id.inode) != (m.dev(), m.ino()) {
            return Err(Error::State);
        }
        self.spawn(
            cwd,
            vars,
            disk,
            backend,
            &firmware::discover()?.code,
            tpm_dir,
        )
    }

    pub fn start_paused(self, dir: &PrivateDir, disk: &File, tpm_dir: &File) -> Result<Vm, Error> {
        self.start(dir, disk, Backend::Kvm, tpm_dir)
    }

    #[cfg(feature = "claimed-fixture")]
    pub fn start_claimed_fixture(
        self,
        dir: &PrivateDir,
        disk: &File,
        tpm_dir: &File,
    ) -> Result<Vm, Error> {
        self.start(dir, disk, Backend::ClaimedFixture, tpm_dir)
    }

    fn start(
        self,
        dir: &PrivateDir,
        disk: &File,
        backend: Backend,
        tpm_dir: &File,
    ) -> Result<Vm, Error> {
        unprivileged()?;
        self.check_disk(disk, backend)?;
        // Pin the same directory as PrivateDir for the children's cwd. Paths
        // inside QEMU and swtpm are constants, even if the directory is renamed.
        let cwd = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir.path())?;
        let meta = cwd.metadata()?;
        let identity = dir.identity()?;
        if (meta.dev(), meta.ino()) != (identity.device, identity.inode)
            || meta.mode() & 0o077 != 0
            || fs::read_dir(dir.path())?.next().is_some()
        {
            return Err(Error::State);
        }
        // Keep TPM state in the distro's swtpm hierarchy. Only the
        // supervisor selects this empty, worker-owned directory.
        let tm = tpm_dir.metadata()?;
        if !tm.is_dir()
            || tm.uid() != meta.uid()
            || tm.mode() & 0o7777 != 0o700
            || (tm.dev(), tm.ino()) == (meta.dev(), meta.ino())
        {
            return Err(Error::State);
        }
        let firmware = firmware::discover()?;
        let mut template = fs::read(&firmware.template)?;
        ovmf::seed(&mut template, self.esp)?;
        let vars = dir.create_writable("vars.fd", &template)?;
        self.spawn(cwd, vars, disk, backend, &firmware.code, tpm_dir)
    }

    fn spawn(
        self,
        cwd: File,
        vars: PrivateFile,
        disk: &File,
        backend: Backend,
        code: &str,
        tpm_dir: &File,
    ) -> Result<Vm, Error> {
        // A connected socketpair has no discoverable name and no window in
        // which another process can connect before QEMU.
        let (control, emulator) = UnixStream::pair()?;
        let fd = emulator.as_raw_fd();
        let mut swtpm = Command::new(SWTPM);
        swtpm
            .args([
                "socket",
                "--tpm2",
                "--terminate",
                "--ctrl",
                &format!("type=unixio,clientfd={fd}"),
                "--tpmstate",
                "dir=.,mode=0600",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        let tpm = ChildGuard::spawn(swtpm, tpm_dir, &[fd])?;
        drop(emulator);

        // passt gets its end of a connected socketpair, like swtpm. --fd
        // implies one client: it creates no socket path and exits with QEMU.
        let (net, net_peer) = match self.network {
            Network::Internet => {
                let (guest_side, passt_side) = UnixStream::pair()?;
                let fd = passt_side.as_raw_fd();
                let mut passt = Command::new(PASST);
                passt
                    .args(passt_args(fd))
                    .stdin(Stdio::null())
                    .stdout(Stdio::null());
                let guard = ChildGuard::spawn(passt, &cwd, &[fd])?;
                (Some(guard), Some(guest_side))
            }
            Network::InternetAndHost | Network::Off => (None, None),
        };
        let net_fd = net_peer.as_ref().map(AsRawFd::as_raw_fd);

        let (monitor, guest) = UnixStream::pair()?;
        monitor.set_read_timeout(Some(TIMEOUT))?;
        monitor.set_write_timeout(Some(TIMEOUT))?;
        let (disk_fd, tpm_fd, qmp_fd) = (disk.as_raw_fd(), control.as_raw_fd(), guest.as_raw_fd());
        let mut command = Command::new(QEMU);
        command
            .args(self.arguments(backend, disk_fd, tpm_fd, qmp_fd, net_fd, code))
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        #[cfg(test)]
        if matches!(backend, Backend::Fixture) {
            command.args(["-debugcon", "file:proof"]);
        }
        #[cfg(feature = "claimed-fixture")]
        if matches!(backend, Backend::ClaimedFixture) {
            command.args(["-debugcon", "file:proof"]);
        }
        let mut keep = vec![disk_fd, tpm_fd, qmp_fd];
        keep.extend(net_fd);
        let qemu = ChildGuard::spawn(command, &cwd, &keep)?;
        drop(control);
        drop(guest);
        drop(net_peer);
        let mut vm = Vm {
            qemu,
            tpm,
            net,
            monitor: BufReader::new(monitor),
            cwd,
            vars,
            paused: true,
            guest_shutdown: false,
            io_error: false,
        };
        if vm.message()?.get("QMP").is_none() {
            return Err(Error::Monitor);
        }
        vm.execute("qmp_capabilities")?;
        if vm.execute("query-status")?["running"] != false {
            return Err(Error::Monitor);
        }
        let graph = vm.execute("query-named-block-nodes")?;
        #[cfg(feature = "claimed-fixture")]
        if matches!(backend, Backend::ClaimedFixture) {
            eprintln!("paused block graph {graph}");
        }
        self.check_graph(&graph, backend)?;
        // passt refuses a bad host setup at startup, well before QEMU's
        // monitor is ready. Do not boot a guest whose chosen network is gone.
        if let Some(net) = &mut vm.net
            && net.0.try_wait()?.is_some()
        {
            return Err(Error::Network);
        }
        Ok(vm)
    }
}

/// passt on a connected socket: no ports forwarded into the guest, and no
/// mapping of the guest's gateway address to the host's loopback.
fn passt_args(fd: RawFd) -> Vec<String> {
    [
        "--foreground",
        "--quiet",
        "--fd",
        &fd.to_string(),
        "--no-map-gw",
        "--dns-forward",
        DNS_FORWARD,
        "--tcp-ports",
        "none",
        "--udp-ports",
        "none",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

struct ChildGuard(Child);

impl ChildGuard {
    fn spawn(mut command: Command, cwd: &File, keep: &[RawFd]) -> Result<Self, Error> {
        let dir = cwd.as_raw_fd();
        let parent = std::process::id() as libc::pid_t;
        if keep.iter().any(|&fd| fd < 3) {
            return Err(Error::Descriptor);
        }
        command.env_clear();
        // Copied before fork: the child only reads it.
        let keep = keep.to_vec();
        // SAFETY: only async-signal-safe calls and raw Linux syscalls after
        // fork. The source fds stay alive through spawn. Change CLOEXEC only
        // in the child, never in the supervisor or its other threads.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                    || libc::getppid() != parent
                    || libc::fchdir(dir) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                for &fd in &keep {
                    if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Ok(Self(command.spawn()?))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        // Failed startup or lost supervision is not a clean guest shutdown.
        // Always reap both owned children, never signal by name or PID file.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Vm {
    qemu: ChildGuard,
    tpm: ChildGuard,
    /// passt, for Network::Internet. It exits on its own once QEMU has.
    net: Option<ChildGuard>,
    monitor: BufReader<UnixStream>,
    cwd: File,
    vars: PrivateFile,
    paused: bool,
    guest_shutdown: bool,
    io_error: bool,
}

impl Vm {
    #[cfg(feature = "claimed-fixture")]
    pub fn probe_claimed(&mut self) -> Result<(), Error> {
        self.resume()?;
        loop {
            let event = self.message()?;
            eprintln!("fixture event {event}");
            match event["event"].as_str() {
                Some("BLOCK_IO_ERROR")
                    if event["data"]["operation"] == "write"
                        && event["data"]["action"] == "stop" =>
                {
                    break;
                }
                Some("BLOCK_IO_ERROR" | "SHUTDOWN") | None => return Err(Error::Monitor),
                _ => (),
            }
        }
        let status = self.execute("query-status")?;
        let stats = self.execute("query-blockstats")?;
        eprintln!("after protected write {status} {stats}");
        let disk = stats
            .as_array()
            .and_then(|a| a.iter().find(|n| n["node-name"] == "disk"))
            .ok_or(Error::DiskGraph)?;
        if status["running"] != false || disk["stats"]["flush_operations"].as_u64().unwrap_or(0) < 3
        {
            return Err(Error::Monitor);
        }
        Ok(())
    }

    pub fn pid(&self) -> u32 {
        self.qemu.0.id()
    }

    fn message(&mut self) -> Result<Value, Error> {
        let mut line = String::new();
        self.monitor.read_line(&mut line)?;
        serde_json::from_str(&line).map_err(|_| Error::Monitor)
    }

    fn execute(&mut self, command: &'static str) -> Result<Value, Error> {
        writeln!(self.monitor.get_mut(), "{{\"execute\":\"{command}\"}}")?;
        self.reply()
    }

    fn reply(&mut self) -> Result<Value, Error> {
        loop {
            let mut message = self.message()?;
            if message.get("return").is_some() {
                return Ok(message["return"].take());
            }
            if !self.event(&message) {
                return Err(Error::Monitor);
            }
        }
    }

    /// Record a monitor event. False for a block error or a message that is
    /// not an event, which the caller must treat as a failure.
    fn event(&mut self, message: &Value) -> bool {
        if message["event"] == "BLOCK_IO_ERROR" {
            self.io_error = true;
        }
        if message["event"] == "SHUTDOWN"
            && message["data"]["guest"] == true
            && message["data"]["reason"] == "guest-shutdown"
        {
            self.guest_shutdown = true;
        }
        message.get("event").is_some() && !self.io_error
    }

    /// After QEMU closed its end of the monitor, read every event it sent
    /// before closing, up to end of file. QEMU closes the monitor while it
    /// exits, so this can run before the process is reaped.
    fn drain(&mut self) -> Result<(), Error> {
        loop {
            let mut line = String::new();
            if self.monitor.read_line(&mut line)? == 0 {
                return Ok(());
            }
            let message = serde_json::from_str(&line).map_err(|_| Error::Monitor)?;
            if !self.event(&message) {
                return Err(Error::Monitor);
            }
        }
    }

    /// A clean exit requires QMP evidence of guest shutdown and both
    /// children exiting successfully. Fail closed on ambiguous block errors.
    pub fn supervise(&mut self, power_button: bool) -> Result<bool, Error> {
        if self.paused {
            return Err(Error::Monitor);
        }
        if !self.guest_shutdown {
            let response = self.execute(if power_button {
                "system_powerdown"
            } else {
                "query-status"
            });
            if self.io_error {
                return Err(Error::Monitor);
            }
            match response {
                // The guest may power off between our command and its reply:
                // QEMU then closes the monitor (EPIPE or end of file) while
                // its last events are still unread. Read them all before
                // deciding, whether or not the process has been reaped yet.
                Err(error) => {
                    self.drain()?;
                    if !self.guest_shutdown {
                        return Err(error);
                    }
                }
                Ok(status) if !self.guest_shutdown => {
                    if !power_button && status["running"] != true {
                        return Err(Error::Monitor);
                    }
                    if self.tpm.0.try_wait()?.is_some() {
                        return Err(Error::Tpm);
                    }
                    return Ok(false);
                }
                Ok(_) => (),
            }
        }
        let until = std::time::Instant::now() + TIMEOUT;
        while std::time::Instant::now() < until {
            if let Some(status) = self.try_wait()? {
                return if status.success() {
                    Ok(true)
                } else {
                    Err(Error::Monitor)
                };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(Error::Monitor)
    }

    /// Add one SPICE channel connection for the desktop viewer. The caller
    /// keeps the other end of `client`. Never after the guest shut down.
    pub fn add_display_client(&mut self, client: OwnedFd) -> Result<(), Error> {
        if self.guest_shutdown {
            return Err(Error::Monitor);
        }
        let getfd = b"{\"execute\":\"getfd\",\"arguments\":{\"fdname\":\"viewer\"}}\n";
        super::fdpass::send(self.monitor.get_ref(), getfd, client.as_raw_fd())?;
        drop(client);
        self.reply()?;
        writeln!(
            self.monitor.get_mut(),
            "{{\"execute\":\"add_client\",\"arguments\":{{\"protocol\":\"spice\",\"fdname\":\"viewer\",\"skipauth\":true,\"tls\":false}}}}"
        )?;
        self.reply()?;
        Ok(())
    }

    /// Release the initially parked CPUs once, after the supervisor's final checks.
    pub fn resume(&mut self) -> Result<(), Error> {
        if !self.paused {
            return Err(Error::Monitor);
        }
        self.paused = false;
        self.execute("cont")?;
        Ok(())
    }

    /// Wait for both processes to exit on guest power-off. An abandoned Vm
    /// kills its own children and must be treated as an interrupted session.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, Error> {
        let Some(status) = self.qemu.0.try_wait()? else {
            return Ok(None);
        };
        let Some(tpm_status) = self.tpm.0.try_wait()? else {
            return Ok(None);
        };
        if !tpm_status.success() {
            return Err(Error::Tpm);
        }
        // The guest's network has no state to keep: stop and reap passt
        // whatever its status.
        drop(self.net.take());
        self.vars.file().sync_all()?;
        self.cwd.sync_all()?;
        Ok(Some(status))
    }
}
