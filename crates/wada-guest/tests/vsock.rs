//! No host block devices. The only exported storage is an test layout
//! built from a fresh temporary file. QEMU has no emulated disk.
#![cfg(target_os = "linux")]

use anyhow::{Result, ensure};
use std::{
    env,
    fs::{File, OpenOptions},
    io::{self, Read, Seek},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::FileExt,
    },
    path::PathBuf,
    process::Command,
    thread,
    time::Duration,
};
use wada_core::nbd::{Backing, Export, Extent, Source};

const MIB: usize = 1 << 20;
const CID: u32 = 4242;
const PORT: u32 = 10809;
struct Image(File);
impl Backing for Image {
    fn read_at(&mut self, offset: u64, data: &mut [u8]) -> io::Result<()> {
        self.0.read_exact_at(data, offset)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.0.write_all_at(data, offset)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }
}

fn listen() -> io::Result<File> {
    let addr = libc::sockaddr_vm {
        svm_family: libc::AF_VSOCK as _,
        svm_reserved1: 0,
        svm_port: PORT,
        svm_cid: libc::VMADDR_CID_ANY,
        svm_zero: [0; 4],
    };
    // SAFETY: addr matches the socket family and length. The new descriptor
    // is owned by File on all paths after a successful socket call.
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = File::from_raw_fd(fd);
        if libc::bind(fd, (&raw const addr).cast(), size_of_val(&addr) as _) != 0
            || libc::listen(fd, 1) != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

fn serve(listener: File, mut export: Export, mut image: Image) -> Result<()> {
    // SAFETY: accept4 fills at most len bytes and returns a fresh descriptor.
    let (mut stream, peer) = unsafe {
        let mut addr: libc::sockaddr_vm = std::mem::zeroed();
        let mut len = size_of_val(&addr) as libc::socklen_t;
        let fd = libc::accept4(
            listener.as_raw_fd(),
            (&raw mut addr).cast(),
            &mut len,
            libc::SOCK_CLOEXEC,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        (File::from_raw_fd(fd), addr)
    };
    ensure!(peer.svm_cid == CID, "unexpected guest CID");
    if let Err(err) = export.serve(&mut stream, &mut image) {
        // poweroff closes the transport without a graceful NBD disconnect.
        ensure!(
            matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            ),
            "{err}"
        );
    }
    Ok(())
}

fn extent(start: usize, len: usize, source: Source) -> Extent {
    Extent {
        start: (start * MIB) as u64,
        len: (len * MIB) as u64,
        source,
    }
}

#[test]
#[ignore = "dedicated Linux vhost-vsock and Arch initramfs job"]
fn arch_guest() -> Result<()> {
    let dir = PathBuf::from(env::var("WADA_GUEST_FIXTURE")?);
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("fixture.img");
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .open(&path)?;
    file.set_len((16 * MIB) as u64)?;
    ensure!(
        Command::new("sgdisk")
            .args(["-o", "-n1:2048:10239", "-n2:12288:20479"])
            .arg(&path)
            .status()?
            .success()
    );
    file.write_all_at(&vec![0x5a; 14 * MIB], MIB as u64)?;
    let mut expected = Vec::new();
    file.read_to_end(&mut expected)?;
    let export = Export::new(
        expected.len() as u64,
        vec![
            extent(0, 1, Source::Private(expected[..MIB].to_vec())),
            extent(
                1,
                4,
                Source::Disk {
                    offset: MIB as u64,
                    writable: true,
                },
            ),
            extent(5, 1, Source::Zero),
            extent(
                6,
                4,
                Source::Disk {
                    offset: (6 * MIB) as u64,
                    writable: false,
                },
            ),
            extent(10, 5, Source::Zero),
            extent(15, 1, Source::Private(expected[15 * MIB..].to_vec())),
        ],
    )?;
    let listener = listen()?;
    let image = Image(file.try_clone()?);
    let server = thread::spawn(move || serve(listener, export, image));
    let status = Command::new("timeout")
        .args([
            "-k",
            "5",
            "120",
            "qemu-system-x86_64",
            "-nodefaults",
            "-no-reboot",
            "-machine",
            "q35,accel=tcg",
            "-cpu",
            "max",
            "-m",
            "1G",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-device",
            &format!("vhost-vsock-pci,guest-cid={CID}"),
            "-kernel",
        ])
        .arg(dir.join("vmlinuz"))
        .arg("-initrd")
        .arg(dir.join("initramfs"))
        .args(["-append", &format!("console=ttyS0 panic=1 wada.nbd={PORT}")])
        .output()?;
    let log = String::from_utf8_lossy(&status.stdout);
    eprintln!("{log}{}", String::from_utf8_lossy(&status.stderr));
    ensure!(
        status.status.success() && log.contains("WADA_VSOCK_PASS"),
        "guest failed"
    );
    for _ in 0..100 {
        if server.is_finished() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    ensure!(server.is_finished(), "vsock did not close");
    server
        .join()
        .map_err(|_| anyhow::anyhow!("server panicked"))??;
    expected[MIB..MIB + 4096].fill(0);
    let mut actual = Vec::new();
    file.rewind()?;
    file.read_to_end(&mut actual)?;
    ensure!(actual == expected, "unexpected backing image contents");
    Ok(())
}
