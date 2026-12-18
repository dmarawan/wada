//! Dedicated disposable CI runner only. The workflow creates one fresh NBD
//! device. The server can only access the anonymous temporary file below.
#![cfg(target_os = "linux")]

use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Write},
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    process::Command,
    thread,
    time::Duration,
};

use anyhow::{Result, ensure};
use wada_core::nbd::{Backing, Export, Extent, Source};

const DEVICE: &str = "/dev/nbd0";
const BLOCK: usize = 4096;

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

struct Connection;
impl Drop for Connection {
    fn drop(&mut self) {
        let _ = Command::new("nbd-client").args(["-d", DEVICE]).status();
    }
}

fn settle_udev() -> Result<()> {
    // Let udev finish probing the device while the server can still reply.
    ensure!(
        Command::new("udevadm").arg("settle").status()?.success(),
        "udevadm settle failed"
    );
    Ok(())
}

#[repr(align(4096))]
struct Page([u8; BLOCK]);

fn check_view(dev: &File, expected: &[u8]) -> Result<()> {
    let mut page = Page([0; BLOCK]);
    ensure!(dev.metadata()?.file_type().is_block_device());
    for (i, want) in expected.as_chunks::<BLOCK>().0.iter().enumerate() {
        dev.read_exact_at(&mut page.0, (i * BLOCK) as u64)?;
        ensure!(page.0 == *want, "virtual block {i} differs");
    }
    Ok(())
}

fn check_file(file: &File, expected: &[u8]) -> Result<()> {
    ensure!(file.metadata()?.len() == expected.len() as u64);
    let mut actual = vec![0; expected.len()];
    file.read_exact_at(&mut actual, 0)?;
    ensure!(actual == expected, "unexpected backing file changes");
    Ok(())
}

#[test]
#[ignore = "needs a dedicated Linux runner with a fresh nbd module"]
fn kernel_client() -> Result<()> {
    ensure!(env::var("WADA_NBD_TEST").as_deref() == Ok("1"));
    ensure!(fs::read_to_string("/sys/block/nbd0/size")?.trim() == "0");
    ensure!(!std::path::Path::new("/sys/block/nbd0/pid").try_exists()?);
    let node = fs::symlink_metadata(DEVICE)?;
    ensure!(node.file_type().is_block_device());
    let id = format!("{}:{}", libc::major(node.rdev()), libc::minor(node.rdev()));
    ensure!(id == fs::read_to_string("/sys/block/nbd0/dev")?.trim());

    let mut original: Vec<u8> = (0..6).flat_map(|i| [0x40 + i; BLOCK]).collect();
    let mut file = tempfile::tempfile()?;
    file.write_all(&original)?;
    let mut image = Image(file.try_clone()?);
    let mut view = [
        vec![0x11; BLOCK],
        vec![0x43; BLOCK],
        vec![0; BLOCK],
        vec![0x41; BLOCK],
    ]
    .concat();
    let mut export = Export::new(
        view.len() as u64,
        [
            Source::Private(vec![0x11; BLOCK]),
            Source::Disk {
                offset: (3 * BLOCK) as u64,
                writable: true,
            },
            Source::Zero,
            Source::Disk {
                offset: BLOCK as u64,
                writable: false,
            },
        ]
        .into_iter()
        .enumerate()
        .map(|(i, source)| Extent {
            start: (i * BLOCK) as u64,
            len: BLOCK as u64,
            source,
        })
        .collect(),
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port().to_string();
    let server = thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        export.serve(&mut stream, &mut image)
    });
    ensure!(
        Command::new("nbd-client")
            .args(["-b", "4096", "-N", "", "127.0.0.1", &port, DEVICE])
            .status()?
            .success(),
        "attach failed"
    );
    let connection = Connection;
    settle_udev()?;
    ensure!(fs::read_to_string("/sys/block/nbd0/size")?.trim() == (view.len() / 512).to_string());
    // Bypass the host page cache so the caller observes the server's refusal
    // immediately. Use a single verified descriptor for every request.
    let dev = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_DIRECT | libc::O_NOFOLLOW)
        .open(DEVICE)?;
    ensure!(dev.metadata()?.rdev() == node.rdev());
    check_view(&dev, &view)?;
    let page = Page([0x99; BLOCK]);
    for index in [2, 3] {
        let error = dev
            .write_at(&page.0, (index * BLOCK) as u64)
            .expect_err("forbidden write succeeded");
        ensure!(
            matches!(error.raw_os_error(), Some(libc::EIO | libc::EPERM)),
            "unexpected write error {error}"
        );
        check_file(&file, &original)?;
        check_view(&dev, &view)?;
    }
    dev.write_all_at(&page.0, BLOCK as u64)?;
    dev.sync_all()?;
    original[3 * BLOCK..4 * BLOCK].copy_from_slice(&page.0);
    view[BLOCK..2 * BLOCK].copy_from_slice(&page.0);
    check_file(&file, &original)?;
    check_view(&dev, &view)?;
    drop(dev);
    settle_udev()?;
    drop(connection);
    match server
        .join()
        .map_err(|_| anyhow::anyhow!("server panicked"))?
    {
        // The kernel can close the socket with replies still in flight.
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
            ) => {}
        result => result?,
    }
    ensure!(
        fs::read_to_string("/sys/block/nbd0/size")?.trim() == "0",
        "disconnect failed"
    );
    Ok(())
}
