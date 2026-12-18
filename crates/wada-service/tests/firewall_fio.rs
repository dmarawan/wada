//! A small Linux CI comparison, separate from the correctness gate. Three
//! cases use identical preallocated files. Neither fio nor this test ever
//! receives an installation. The VM has no network or host filesystem share.
#![cfg(target_os = "linux")]
#[path = "../../wada-core/tests/dm/mod.rs"]
#[allow(dead_code, reason = "only use the harness's owned loop and map guards")]
mod fixture;
use anyhow::{Context, Result, ensure};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::{
    fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    process::CommandExt,
};
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
#[ignore = "only on a disposable CI runner"]
fn fio_control() -> Result<()> {
    ensure!(std::env::var("WADA_FIO_TEST")? == "1");
    ensure!(fixture::run(Command::new("id").arg("-u"))? == "0");
    let base = Path::new("/run/wada-fio");
    let input = base.join("bench.img");
    ensure!(fs::symlink_metadata(&input)?.is_file());
    for case in ["plain", "linear"] {
        let dir = tempfile::Builder::new()
            .prefix("wada-test-")
            .rand_bytes(16)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let path = dir.path().join("disposable.img");
        let size = fs::copy(&input, &path)?;
        ensure!(size == 256 << 20);
        let mut session = fixture::Session::new(dir.path())?;
        let dev = session.attach(&path, 512, fixture::Role::PrivateEsp)?;
        let disk = if case == "linear" {
            session.load(&format!("0 {} linear {dev} 0", size / 512), size, 512)?
        } else {
            let (_check, sys) = session.source()?;
            let node = Path::new("/dev").join(sys.file_name().context("loop")?);
            let handle = File::options()
                .read(true)
                .write(true)
                .custom_flags(libc::O_DIRECT | libc::O_NOFOLLOW)
                .open(node)?;
            let m = handle.metadata()?;
            ensure!(
                m.file_type().is_block_device()
                    && libc::major(m.rdev()) == dev.major
                    && libc::minor(m.rdev()) == dev.minor
            );
            handle
        };
        let fd = disk.as_raw_fd();
        let mut qemu = Command::new("/usr/bin/qemu-system-x86_64");
        qemu.current_dir(base).env_clear().uid(65534).gid(65534)
            .args(["-nodefaults","-no-user-config","-no-reboot","-display","none","-serial","stdio",
                "-machine","q35,accel=tcg","-cpu","max","-m","1024","-smp","2",
                "-kernel","kernel","-initrd","initrd","-append","console=ttyS0 quiet panic=1",
                "-add-fd",&format!("fd={fd},set=1"),
                "-blockdev","driver=host_device,node-name=source,filename=/dev/fdset/1,aio=native,cache.direct=on,cache.no-flush=off,discard=ignore",
                "-blockdev","driver=raw,node-name=disk,file=source,cache.direct=on,cache.no-flush=off,discard=ignore",
                "-device","virtio-blk-pci,drive=disk,write-cache=on,discard=off,write-zeroes=off,werror=stop,rerror=report"])
            .stdin(Stdio::null()).stdout(File::create_new(base.join(format!("{case}.log")))?);
        // SAFETY: allow only the pinned fixture descriptor through exec.
        unsafe {
            qemu.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        ensure!(qemu.status()?.success());
        disk.sync_all()?;
        drop(disk);
        session.cleanup()?;
    }
    Ok(())
}
