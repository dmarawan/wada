use crate::protocol;
use anyhow::{Context, Result, bail};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{self, Command, Stdio},
    thread,
    time::Duration,
};

mod netlink;

fn connect(port: u32) -> io::Result<File> {
    let addr = libc::sockaddr_vm {
        svm_family: libc::AF_VSOCK as _,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: libc::VMADDR_CID_HOST,
        svm_zero: [0; 4],
    };
    // SAFETY: socket creates a fresh descriptor. addr is a fully initialized
    // sockaddr_vm and stays live through the synchronous connect.
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = File::from_raw_fd(fd);
        if libc::connect(fd, (&raw const addr).cast(), size_of_val(&addr) as _) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

// The transport can register asynchronously after modprobe in the initramfs.
fn host(port: u32) -> Result<File> {
    for _ in 0..40 {
        if let Ok(socket) = connect(port) {
            return Ok(socket);
        }
        thread::sleep(Duration::from_millis(100));
    }
    connect(port).context("connecting to the Wada host on vsock CID 2")
}

// The NBD driver restricts sockets to TCP and Unix streams (Linux commit
// 9f7c02e03157). A private socket pair keeps this disk off the IP network.
// Both directions must progress independently even with a full write queue.
fn forward(mut from: File, mut to: File) -> ! {
    let mut buf = vec![0; 128 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) => process::exit(0),
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    process::exit(1)
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => process::exit(1),
        }
    }
}

fn relay() -> Result<()> {
    let host = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let kernel = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let rx = host.try_clone()?;
    let tx = kernel.try_clone()?;
    thread::Builder::new().spawn(move || forward(rx, tx))?;
    forward(kernel, host)
}

pub fn run(port: u32) -> Result<()> {
    if std::env::args_os().nth(1).is_some_and(|s| s == "--relay") {
        return relay();
    }
    let mut socket = host(port)?;
    let export = protocol::negotiate(&mut socket)?;
    let (kernel, local) = UnixStream::pair()?;
    // The relay has no device handles and exits on EOF in either direction.
    // Use a separate process group so the boot hook can return to init.
    let mut child = Command::new("/proc/self/exe")
        .arg("--relay")
        .process_group(0)
        .stdin(Stdio::from(socket))
        .stdout(Stdio::from(OwnedFd::from(local)))
        .spawn()
        .context("starting the NBD relay")?;
    if let Err(err) = netlink::attach(kernel.as_raw_fd(), &export) {
        drop(kernel);
        let _ = child.kill();
        let _ = child.wait();
        bail!("connecting nbd0: {err:#}");
    }
    // First open triggers GD_NEED_PART_SCAN even without an initramfs udev.
    File::open("/dev/nbd0").context("scanning nbd0 partitions")?;
    Ok(())
}
