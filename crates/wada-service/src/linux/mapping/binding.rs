//! Bind the very file the supervisor verified, without reopening its name.
//! Linux UAPI linux/loop.h. AUTOCLEAR makes failure before journalling safe:
//! the last close drops our binding, without detaching a reused loop number.
use super::*;
use std::os::fd::AsRawFd;

#[repr(C)]
struct Info {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    limit: u64,
    number: u32,
    encryption: u32,
    key_size: u32,
    flags: u32,
    names_and_key: [u8; 160],
    init: [u64; 2],
}

#[repr(C)]
struct Configure {
    fd: u32,
    block_size: u32,
    info: Info,
    reserved: [u64; 8],
}

const _: () = assert!(size_of::<Info>() == 232 && size_of::<Configure>() == 304);

fn checked(n: i32) -> io::Result<i32> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

pub(super) struct Binding {
    handle: File,
    pub device: Device,
    backing: Identity,
    flags: u32,
    logical: u64,
}

impl Binding {
    pub fn attach(file: &File, backing: &Identity, logical: u64, ro: bool) -> Result<Self> {
        let m = file.metadata()?;
        ensure!(
            m.uid() == 0
                && m.is_file()
                && m.nlink() == 1
                && (m.dev(), m.ino(), m.len()) == (backing.device, backing.inode, backing.length)
                && m.len() > 0
                && m.len().is_multiple_of(logical)
        );
        ensure!(m.mode() & 0o7777 == if ro { 0o400 } else { 0o600 });
        // SAFETY: file is live. SEEK_HOLE does not change file contents.
        ensure!(
            unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_HOLE) } == i64::try_from(m.len())?
        );
        // SAFETY: both calls use live descriptors, no pointer arguments.
        let mode = checked(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) })?;
        ensure!(mode & libc::O_ACCMODE == if ro { libc::O_RDONLY } else { libc::O_RDWR });
        let ctl = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open("/dev/loop-control")?;
        // SAFETY: LOOP_CTL_GET_FREE has no argument. CONFIGURE below is atomic
        // and fails if a concurrent allocator got there first.
        let index = checked(unsafe { libc::ioctl(ctl.as_raw_fd(), 0x4c82) })? as u32;
        let handle = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(format!("/dev/loop{index}"))?;
        let device = Device {
            major: 7,
            minor: index,
        };
        verify_fd(&handle, device)?;
        // SAFETY: only integer and byte array fields. Reserved bytes must be zero.
        let mut config: Configure = unsafe { std::mem::zeroed() };
        config.fd = file.as_raw_fd().try_into()?;
        config.block_size = logical.try_into()?;
        config.info.flags = 4 | u32::from(ro);
        config.info.limit = backing.length;
        // SAFETY: LOOP_CONFIGURE reads exactly one loop_config, both fds pinned.
        checked(unsafe { libc::ioctl(handle.as_raw_fd(), 0x4c0a, &config) })?;
        let binding = Self {
            handle,
            device,
            backing: backing.clone(),
            flags: config.info.flags,
            logical,
        };
        binding.verify()?;
        Ok(binding)
    }

    pub fn verify(&self) -> Result<()> {
        // SAFETY: zero is valid for every field and GET_STATUS64 writes
        // exactly one loop_info64 into the provided output buffer.
        let mut info: Info = unsafe { std::mem::zeroed() };
        checked(unsafe { libc::ioctl(self.handle.as_raw_fd(), 0x4c05, &mut info) })?;
        ensure!(
            info.number == self.device.minor
                && info.device == self.backing.device
                && info.inode == self.backing.inode
                && info.offset == 0
                && info.limit == self.backing.length
                && info.flags == self.flags
                && info.encryption == 0,
            "changed loop binding for {}",
            self.device
        );
        geometry(
            self.device,
            self.backing.length,
            self.logical,
            self.flags & 1 != 0,
        )?;
        let path = PathBuf::from(field(self.device, "loop/backing_file")?);
        let m = fs::symlink_metadata(&path)?;
        ensure!(
            path.starts_with(PRIVATE)
                && m.is_file()
                && m.nlink() == 1
                && m.uid() == 0
                && (m.dev(), m.ino(), m.len())
                    == (self.backing.device, self.backing.inode, self.backing.length)
        );
        Ok(())
    }
}

/// A second loop on the same file would bypass the dm claim. Inspect only
/// sysfs attributes, never open a foreign loop or follow its backing path.
/// The private directory is root-only and each pinned inode has one link.
pub(super) fn unique(bindings: &[Binding]) -> Result<()> {
    let expected = bindings
        .iter()
        .map(|b| Ok((b.device, field(b.device, "loop/backing_file")?)))
        .collect::<Result<Vec<_>>>()?;
    for entry in fs::read_dir("/sys/class/block")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(index) = name
            .to_str()
            .and_then(|s| s.strip_prefix("loop"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let path = entry.path().join("loop/backing_file");
        let backing = match fs::read_to_string(path) {
            Ok(path) => path,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for (device, path) in &expected {
            ensure!(
                index == device.minor || backing.trim() != path,
                "duplicate loop backing"
            );
        }
    }
    Ok(())
}
