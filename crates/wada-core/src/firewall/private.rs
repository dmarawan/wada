//! Private files behind the firewall's loops: the generated GPT copies and the
//! private ESP. These are the only files the firewall writes. They live in a
//! directory that only the supervisor's user can reach, every name is opened
//! relative to that directory without following links, and each file is
//! preallocated, written in full and synced with its directory before a loop
//! may use it. Loops bind to the returned handles, not to paths.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Filesystems trusted to hold private files: local and with real block
/// allocation. Network, FUSE and overlay filesystems are refused.
#[allow(
    clippy::unnecessary_cast,
    reason = "the magic numbers' type differs by architecture"
)]
const TRUSTED: [i64; 4] = [
    libc::EXT4_SUPER_MAGIC as i64,
    libc::XFS_SUPER_MAGIC as i64,
    libc::BTRFS_SUPER_MAGIC as i64,
    libc::TMPFS_MAGIC as i64,
];

fn refuse(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why.to_owned())
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Which file a handle holds: activation compares this with what each loop reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    /// The filesystem's device number (`st_dev`).
    pub device: u64,
    pub inode: u64,
    pub len: u64,
}

impl FileIdentity {
    fn of(file: &File) -> io::Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            len: meta.len(),
        })
    }
}

#[derive(Debug)]
pub struct PrivateDir {
    dir: File,
    path: PathBuf,
}

#[derive(Debug)]
pub struct PrivateFile {
    file: File,
    name: String,
    identity: FileIdentity,
    writable: bool,
}

impl PrivateFile {
    /// The pinned handle. Read-only for GPT copies, read/write for the ESP.
    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn identity(&self) -> FileIdentity {
        self.identity
    }

    pub fn writable(&self) -> bool {
        self.writable
    }
}

impl PrivateDir {
    /// Opens an existing directory. It must be a real directory (not a link),
    /// owned by the effective user, closed to group and others, and on a
    /// trusted local filesystem.
    pub fn open(path: &Path) -> io::Result<Self> {
        let dir = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = dir.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if !meta.is_dir() || meta.uid() != euid || meta.permissions().mode() & 0o077 != 0 {
            return Err(refuse(
                "private directory must belong to this user, with no group or other access",
            ));
        }
        // SAFETY: an all-zero statfs is a valid output buffer.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `dir` is an open descriptor and `fs` is a valid buffer.
        check(unsafe { libc::fstatfs(dir.as_raw_fd(), &mut fs) })?;
        #[allow(
            clippy::unnecessary_cast,
            reason = "f_type's width differs by architecture"
        )]
        if !TRUSTED.contains(&(fs.f_type as i64)) {
            return Err(refuse(
                "private directory is not on ext4, XFS, Btrfs or tmpfs",
            ));
        }
        Ok(Self {
            dir,
            path: path.to_owned(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directory's own identity, for checking where private files live.
    pub fn identity(&self) -> io::Result<FileIdentity> {
        FileIdentity::of(&self.dir)
    }

    /// Reopen only a previously sealed OVMF store, relative to the
    /// private directory. Its contents must be validated before use.
    pub(crate) fn reopen_vars(&self) -> io::Result<PrivateFile> {
        // SAFETY: openat returns a new fd or an error. O_NONBLOCK keeps a
        // replaced FIFO from stalling startup before the type check.
        let fd = check(unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                c"vars.fd".as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        })?;
        let file = unsafe { File::from_raw_fd(fd) };
        let m = file.metadata()?;
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != self.dir.metadata()?.uid()
            || m.mode() & 0o7777 != 0o600
            || m.len() != 0x84000
        {
            return Err(refuse("invalid variable store"));
        }
        Ok(PrivateFile {
            identity: FileIdentity::of(&file)?,
            file,
            name: "vars.fd".into(),
            writable: true,
        })
    }

    /// A generated GPT copy: written once, then readable only, mode 0400.
    pub fn create_read_only(&self, name: &str, bytes: &[u8]) -> io::Result<PrivateFile> {
        self.create(name, bytes, false)
    }

    /// The private ESP: the guest writes it through its loop, mode 0600.
    pub fn create_writable(&self, name: &str, bytes: &[u8]) -> io::Result<PrivateFile> {
        self.create(name, bytes, true)
    }

    fn create(&self, name: &str, bytes: &[u8], writable: bool) -> io::Result<PrivateFile> {
        let valid = !name.is_empty()
            && name.len() <= 64
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !valid || bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "private file names are short plain names and files are not empty",
            ));
        }
        let cname = CString::new(name).expect("checked: no NUL");
        let flags =
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: valid descriptor and NUL-terminated name; the result is checked.
        let fd =
            check(unsafe { libc::openat(self.dir.as_raw_fd(), cname.as_ptr(), flags, 0o600) })?;
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        let file = unsafe { File::from_raw_fd(fd) };
        let created = FileIdentity::of(&file)?;
        let result = self.fill(&file, &cname, bytes, writable, created);
        if result.is_err() {
            // Remove only the file this call created, and only if the name
            // still points to it.
            let _ = self.unlink_if(&cname, created);
        }
        let file = result?;
        Ok(PrivateFile {
            identity: FileIdentity::of(&file)?,
            file,
            name: name.to_owned(),
            writable,
        })
    }

    fn fill(
        &self,
        file: &File,
        cname: &CString,
        bytes: &[u8],
        writable: bool,
        created: FileIdentity,
    ) -> io::Result<File> {
        let len = bytes.len() as libc::off_t;
        // SAFETY: valid descriptor. posix_fallocate returns an error number.
        let error = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, len) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        file.write_all_at(bytes, 0)?;
        file.sync_all()?;
        // SAFETY: valid descriptor; lseek only reads the file's layout.
        let hole = check_off(unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_HOLE) })?;
        if hole != len {
            return Err(refuse("private file has a hole after preallocation"));
        }
        let file = if writable {
            file.try_clone()?
        } else {
            file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: valid descriptor and NUL-terminated name.
            let fd = check(unsafe { libc::openat(self.dir.as_raw_fd(), cname.as_ptr(), flags) })?;
            // SAFETY: `fd` is a new descriptor that nothing else owns.
            unsafe { File::from_raw_fd(fd) }
        };
        let identity = FileIdentity::of(&file)?;
        if (identity.device, identity.inode) != (created.device, created.inode) {
            return Err(refuse("private file was replaced while being written"));
        }
        let mut back = vec![0; bytes.len()];
        file.read_exact_at(&mut back, 0)?;
        if back != bytes {
            return Err(io::Error::other("private file reads back differently"));
        }
        self.dir.sync_all()?;
        Ok(file)
    }

    /// Removes a private file at teardown if its name still holds that file.
    pub fn remove(&self, file: PrivateFile) -> io::Result<()> {
        let cname = CString::new(file.name.as_str()).expect("checked at creation");
        let identity = file.identity;
        drop(file);
        self.unlink_if(&cname, identity)?;
        self.dir.sync_all()
    }

    fn unlink_if(&self, cname: &CString, identity: FileIdentity) -> io::Result<()> {
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: valid descriptor and NUL-terminated name.
        let fd = check(unsafe { libc::openat(self.dir.as_raw_fd(), cname.as_ptr(), flags) })?;
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        let current = FileIdentity::of(&unsafe { File::from_raw_fd(fd) })?;
        if (current.device, current.inode) != (identity.device, identity.inode) {
            return Err(refuse("private file name now holds a different file"));
        }
        // SAFETY: valid descriptor and NUL-terminated name.
        check(unsafe { libc::unlinkat(self.dir.as_raw_fd(), cname.as_ptr(), 0) })?;
        Ok(())
    }
}

fn check_off(result: libc::off_t) -> io::Result<libc::off_t> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    fn private_dir() -> (tempfile::TempDir, PrivateDir) {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let dir = PrivateDir::open(tmp.path()).unwrap();
        (tmp, dir)
    }

    #[test]
    fn writes_pins_and_removes_private_files() {
        let (tmp, dir) = private_dir();
        let gpt = dir.create_read_only("primary", &[7; 1 << 20]).unwrap();
        let esp = dir.create_writable("esp", &[1; 1 << 20]).unwrap();
        assert!(!gpt.writable() && esp.writable());

        let meta = fs::metadata(tmp.path().join("primary")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o400);
        assert_eq!((meta.ino(), meta.len()), (gpt.identity().inode, 1 << 20));
        assert!(
            gpt.file().write_at(b"x", 0).is_err(),
            "GPT handle must be read-only"
        );
        assert_eq!(
            fs::read(tmp.path().join("primary")).unwrap(),
            vec![7; 1 << 20]
        );

        let meta = fs::metadata(tmp.path().join("esp")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        esp.file().write_at(b"guest", 0).unwrap();

        // An existing name is never reused or overwritten.
        assert!(dir.create_read_only("primary", b"other").is_err());
        assert_eq!(fs::read(tmp.path().join("primary")).unwrap()[0], 7);

        dir.remove(gpt).unwrap();
        dir.remove(esp).unwrap();
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn refuses_unsafe_directories_and_names() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("private");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(PrivateDir::open(&path).is_err(), "group access");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let link = tmp.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(PrivateDir::open(&link).is_err(), "symlink");

        let dir = PrivateDir::open(&path).unwrap();
        for name in ["", ".hidden", "a/b", "../escape", "sp ace", &"x".repeat(65)] {
            assert!(dir.create_read_only(name, b"data").is_err(), "{name:?}");
        }
        assert!(dir.create_read_only("empty", b"").is_err());

        // A link planted under the name is not followed.
        let target = tmp.path().join("target");
        fs::write(&target, b"keep").unwrap();
        symlink(&target, path.join("planted")).unwrap();
        assert!(dir.create_writable("planted", b"data").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
    }

    #[test]
    fn removal_checks_the_name_still_holds_the_file() {
        let (tmp, dir) = private_dir();
        let file = dir.create_read_only("backup", b"generated").unwrap();
        let path = tmp.path().join("backup");
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"someone else's").unwrap();
        assert!(dir.remove(file).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"someone else's");
    }
}
