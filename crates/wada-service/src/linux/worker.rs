//! Re-exec without privileges before touching firmware, swtpm or QEMU.
//! stdin is a duplicate of the service's claim. stdout is a private socket.
//! No disk paths or arbitrary QEMU options cross this interface.
use super::*;
use std::fs::{DirBuilder, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use wada_core::{
    firewall::{ValidatedLayout, planner::PrivateEsp},
    gpt::strict::Geometry,
    guid::Guid,
    host::qemu::{BootTarget, Config},
};

#[derive(Serialize, Deserialize)]
struct Boot {
    tpm_fd: i32,
    geometry: [u64; 3],
    slot: u32,
    first: u64,
    blocks: u64,
    guid: [u8; 16],
}

impl Boot {
    fn config(self) -> Config {
        let [bytes, logical, physical] = self.geometry;
        Config {
            memory_mib: 2048,
            vcpus: 2,
            geometry: Geometry {
                bytes,
                logical,
                physical,
                alignment_offset: 0,
            },
            esp: BootTarget {
                slot: self.slot,
                first_lba: self.first,
                blocks: self.blocks,
                guid: Guid::from_bytes(self.guid),
            },
        }
    }
}

fn send(socket: &mut UnixStream, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= 512);
    socket.write_all(&(bytes.len() as u16).to_be_bytes())?;
    socket.write_all(&bytes)?;
    Ok(())
}

fn receive<T: serde::de::DeserializeOwned>(socket: &mut UnixStream) -> Result<T> {
    let mut length = [0; 2];
    socket.read_exact(&mut length)?;
    let n = u16::from_be_bytes(length) as usize;
    ensure!(n <= 512);
    let mut buf = [0; 512];
    socket.read_exact(&mut buf[..n])?;
    Ok(serde_json::from_slice(&buf[..n])?)
}

pub(super) fn run() -> Result<()> {
    // SAFETY: no pointer arguments. Refuse a privileged invocation before
    // interpreting even the internal supervisor protocol.
    ensure!(unsafe {
        libc::geteuid() != 0
            && libc::getuid() == libc::geteuid()
            && libc::getgroups(0, std::ptr::null_mut()) == 0
    });
    let disk = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut control = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    let mut peer = libc::ucred {
        uid: u32::MAX,
        gid: u32::MAX,
        pid: 0,
    };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt receives a correctly sized writable ucred.
    ensure!(
        unsafe {
            libc::getsockopt(
                control.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut peer).cast(),
                &mut size,
            )
        } == 0
            && peer.uid == 0
            && peer.pid > 0
    );
    let boot = receive::<Boot>(&mut control)?;
    ensure!(boot.tpm_fd >= 3);
    // SAFETY: no pointer arguments. Even malformed input cannot cause us
    // to take ownership of another Rust object's descriptor.
    let fd = unsafe { libc::fcntl(boot.tpm_fd, libc::F_DUPFD_CLOEXEC, 3) };
    ensure!(fd >= 3);
    // SAFETY: the successful duplication returned a fresh descriptor.
    let tpm = unsafe { File::from_raw_fd(fd) };
    let config = boot.config();
    let dir = PrivateDir::open(Path::new("."))?;
    #[cfg(not(feature = "claimed-fixture"))]
    let vm = config.start_paused(&dir, &disk, &tpm)?;
    #[cfg(feature = "claimed-fixture")]
    let mut vm = config.start_claimed_fixture(&dir, &disk, &tpm)?;
    send(&mut control, &vm.pid())?;
    let request: String = receive(&mut control)?;
    #[cfg(feature = "claimed-fixture")]
    let request = if request == "probe" {
        let result = vm.probe_claimed();
        eprintln!("EFI witness {}", fs::read_to_string("proof")?);
        result?;
        send(&mut control, &true)?;
        receive::<String>(&mut control)?
    } else {
        request
    };
    ensure!(request == "stop-paused");
    drop(vm);
    send(&mut control, &true)
}

fn account(flag: &str) -> Result<u32> {
    let out = Command::new("/usr/bin/id")
        .env_clear()
        .args([flag, "wada-vm"])
        .output()?;
    ensure!(out.status.success(), "missing wada-vm account");
    let id = std::str::from_utf8(&out.stdout)?.trim().parse()?;
    ensure!(id != 0);
    Ok(id)
}

pub(super) struct Worker {
    child: Child,
    control: UnixStream,
    pid: u32,
}

fn state_dir(state: &Path, uid: u32, gid: u32) -> Result<File> {
    let parent = state.parent().context("state parent")?;
    let _private = PrivateDir::open(parent)?;
    DirBuilder::new().mode(0o700).create(state)?;
    let cwd = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(state)?;
    // SAFETY: change ownership of the freshly created leaf only.
    ensure!(unsafe { libc::fchown(cwd.as_raw_fd(), uid, gid) } == 0);
    cwd.sync_all()?;
    registry::sync_dir(state.parent().context("state parent")?)?;
    Ok(cwd)
}

impl Worker {
    pub fn spawn(
        layout: &ValidatedLayout,
        esp: PrivateEsp,
        disk: &File,
        state: &Path,
    ) -> Result<Self> {
        let g = layout.kernel().geometry;
        let slot = layout
            .table()
            .partitions
            .iter()
            .find(|p| p.number == esp.slot && p.unique_guid == layout.installation().esp)
            .context("ESP slot")?;
        let uid = account("-u")?;
        let gid = account("-g")?;
        let cwd = state_dir(state, uid, gid)?;
        let tpm_path =
            Path::new("/var/lib/swtpm/wada").join(state.file_name().context("session id")?);
        let tpm = state_dir(&tpm_path, uid, gid)?;
        let tpm_fd = tpm.as_raw_fd();
        ensure!(tpm_fd >= 3);
        let boot = Boot {
            tpm_fd,
            geometry: [g.bytes, g.logical, g.physical],
            slot: esp.slot,
            first: slot.first_lba,
            blocks: slot.last_lba - slot.first_lba + 1,
            guid: *esp.guid.as_bytes(),
        };
        let (control, child) = UnixStream::pair()?;
        control.set_read_timeout(Some(Duration::from_secs(45)))?;
        control.set_write_timeout(Some(Duration::from_secs(5)))?;
        #[cfg(not(test))]
        let mut command = Command::new("/proc/self/exe");
        #[cfg(test)]
        let mut command =
            Command::new(std::env::var_os("WADA_FIXTURE_WORKER").context("test worker")?);
        command
            .arg("--vm-worker")
            .env_clear()
            .stdin(Stdio::from(disk.try_clone()?))
            .stdout(Stdio::from(OwnedFd::from(child)));
        let dir = cwd.as_raw_fd();
        // SAFETY: only async-signal-safe syscalls before exec. Drop groups
        // and all three UIDs/GIDs. Only stdio and the TPM directory survive exec.
        unsafe {
            command.pre_exec(move || {
                if libc::fchdir(dir) != 0
                    || libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) != 0
                    || libc::fcntl(tpm_fd, libc::F_SETFD, 0) != 0
                    || libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setresgid(gid, gid, gid) != 0
                    || libc::setresuid(uid, uid, uid) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut worker = Self {
            child: command.spawn()?,
            control,
            pid: 0,
        };
        // Close the parent's extra socket endpoint before waiting for the
        // child, so a failed exec or failed startup produces an immediate EOF.
        drop(command);
        send(&mut worker.control, &boot)?;
        worker.pid = receive(&mut worker.control)?;
        worker.verify(disk)?;
        Ok(worker)
    }

    pub fn verify(&mut self, disk: &File) -> Result<()> {
        ensure!(self.child.try_wait()?.is_none());
        let pid = self.pid;
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        ensure!(status.lines().any(|s| {
            s.strip_prefix("PPid:")
                .is_some_and(|p| p.trim() == self.child.id().to_string())
        }));
        let mut matched = false;
        for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
            let path = entry?.path();
            let meta = fs::metadata(&path)?;
            if !meta.file_type().is_block_device() {
                continue;
            }
            ensure!(meta.rdev() == disk.metadata()?.rdev());
            let fd = path
                .file_name()
                .context("descriptor")?
                .to_string_lossy()
                .parse::<u32>()?;
            // SAFETY: KCMP_FILE compares live descriptor identities without
            // opening the device or changing either process's descriptor.
            let same = unsafe {
                libc::syscall(
                    libc::SYS_kcmp,
                    std::process::id(),
                    pid,
                    0,
                    disk.as_raw_fd(),
                    fd,
                )
            };
            ensure!(
                same == 0,
                "QEMU claim mismatch or unavailable kcmp ({same}, {})",
                io::Error::last_os_error()
            );
            matched = true;
        }
        ensure!(matched, "QEMU lost the claimed descriptor");
        Ok(())
    }

    #[cfg(all(test, feature = "claimed-fixture"))]
    pub fn trace_id(&self) -> u32 {
        self.pid
    }

    #[cfg(all(test, feature = "claimed-fixture"))]
    pub fn probe(&mut self) -> Result<()> {
        send(&mut self.control, &"probe")?;
        ensure!(receive::<bool>(&mut self.control)?);
        Ok(())
    }

    pub fn close(mut self) -> Result<()> {
        send(&mut self.control, &"stop-paused")?;
        ensure!(receive::<bool>(&mut self.control)?);
        ensure!(self.child.wait()?.success());
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.control.shutdown(std::net::Shutdown::Both);
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
