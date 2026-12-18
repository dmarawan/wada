//! Subscribe before allocation. Netlink catches short device changes,
//! proc mount polling complements the periodic all-namespace checks.
use super::*;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Stdio};

pub(super) struct Watch {
    sleep: Child,
    mounts: File,
    changes: File,
    last: std::time::Instant,
}

impl Watch {
    pub fn new() -> Result<Self> {
        // SAFETY: socket takes only integer arguments. The returned fd
        // transfers to File once. The zeroed sockaddr_nl has no pointers.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_KOBJECT_UEVENT,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let changes = unsafe { File::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = 1;
        // SAFETY: the kernel reads one initialized address of this size.
        ensure!(unsafe { libc::bind(fd, (&raw const addr).cast(), size_of_val(&addr) as _) } == 0);
        let mounts = File::open("/proc/self/mounts")?;
        let sleep = Command::new("/usr/bin/systemd-inhibit")
            .env_clear()
            .args([
                "--what=sleep",
                "--mode=block",
                "--who=Wada",
                "--why=Guest disk claimed",
                "/usr/bin/cat",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut guard = Self {
            sleep,
            mounts,
            changes,
            last: std::time::Instant::now(),
        };
        // cat runs only after logind granted the inhibitor.
        guard
            .sleep
            .stdin
            .as_mut()
            .context("inhibitor stdin")?
            .write_all(b"W")?;
        let mut ack = [0];
        guard
            .sleep
            .stdout
            .as_mut()
            .context("inhibitor stdout")?
            .read_exact(&mut ack)?;
        ensure!(ack == *b"W");
        Ok(guard)
    }

    pub fn due(&mut self) -> Result<bool> {
        ensure!(self.sleep.try_wait()?.is_none(), "lost sleep inhibitor");
        let mut mount = libc::pollfd {
            fd: self.mounts.as_raw_fd(),
            events: libc::POLLPRI,
            revents: 0,
        };
        // SAFETY: one live pollfd, no blocking.
        ensure!(unsafe { libc::poll(&mut mount, 1, 0) } >= 0);
        let mut due = mount.revents != 0 || self.last.elapsed() >= Duration::from_secs(2);
        let mut buf = [0; 16384];
        for _ in 0..1024 {
            match self.changes.read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if due {
                        self.last = std::time::Instant::now();
                    }
                    return Ok(due);
                }
                Err(e) => return Err(e.into()),
                Ok(n) => {
                    ensure!(n > 0 && n < buf.len());
                    due |= buf[..n].split(|x| *x == 0).any(|p| p == b"SUBSYSTEM=block");
                }
            }
        }
        anyhow::bail!("lost device event stream")
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.sleep.stdin.take();
        let _ = self.sleep.wait();
    }
}
