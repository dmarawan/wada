//! The only privileged operations in this test. No discovery by listing
//! disks, free device names, existing mappings or associated backing files.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use wada_core::firewall::Device;

pub mod oracle;

pub fn run(command: &mut Command) -> Result<String> {
    let output = command
        .output()
        .with_context(|| format!("starting {command:?}"))?;
    ensure!(
        output.status.success(),
        "{command:?}: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn field(dir: &Path, name: &str) -> Result<String> {
    let path = dir.join(name);
    Ok(fs::read_to_string(&path)
        .with_context(|| path.display().to_string())?
        .trim()
        .to_owned())
}

fn dev(number: u64) -> Device {
    Device {
        major: libc::major(number),
        minor: libc::minor(number),
    }
}

fn verify_node(node: &Path, sys: &Path) -> Result<Device> {
    let meta = fs::symlink_metadata(node)?;
    ensure!(
        meta.file_type().is_block_device(),
        "not a block node: {node:?}"
    );
    let device = dev(meta.rdev());
    ensure!(
        field(sys, "dev")? == device.to_string(),
        "node and sysfs disagree: {node:?}"
    );
    Ok(device)
}

fn verify_geometry(sys: &Path, bytes: u64, sector: u64, ro: bool) -> Result<()> {
    for (name, expected) in [
        ("size", bytes / 512),
        ("queue/logical_block_size", sector),
        ("ro", u64::from(ro)),
    ] {
        let actual = field(sys, name)?;
        ensure!(
            actual == expected.to_string(),
            "{sys:?}/{name}: expected {expected}, got {actual}"
        );
    }
    Ok(())
}

struct Binding {
    node: PathBuf,
    sys: PathBuf,
    file: PathBuf,
    inode: u64,
    fs: Device,
}

impl Binding {
    fn owned(&self) -> Result<Device> {
        let device = verify_node(&self.node, &self.sys)?;
        ensure!(
            device.major == 7
                && field(&self.sys, "loop/backing_file")? == self.file.to_string_lossy(),
            "unexpected backing for {:?}",
            self.node
        );
        // A path can be replaced. Ask the loop driver for the inode and
        // filesystem of the file it actually holds.
        let identity = run(Command::new("losetup")
            .args([
                "--list",
                "--raw",
                "--noheadings",
                "--output",
                "BACK-INO,BACK-MAJ:MIN",
            ])
            .arg(&self.node))?;
        let expected = format!("{} {}", self.inode, self.fs);
        ensure!(
            identity.split_whitespace().eq(expected.split_whitespace()),
            "loop identity: expected {expected}, got {identity}"
        );
        Ok(device)
    }

    fn detach(&self) -> Result<()> {
        self.owned()?;
        run(Command::new("losetup").arg("--detach").arg(&self.node))?;
        // Lazy detach can leave the binding alive until udev closes its fd.
        wait_gone(&self.sys.join("loop/backing_file"))
    }
}

fn wait_gone(path: &Path) -> Result<()> {
    for _ in 0..100 {
        if !path.try_exists()? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("still present after cleanup: {path:?}")
}

#[derive(PartialEq)]
pub enum Role {
    Source { direct: bool },
    PrivateEsp,
    Metadata,
}

pub struct Session {
    dir: PathBuf,
    name: String,
    loops: Vec<Binding>,
    mapped: bool,
}

impl Session {
    pub fn new(dir: &Path) -> Result<Self> {
        let dir = dir.canonicalize()?;
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .context("session ID")?
            .to_owned();
        ensure!(name.starts_with("wada-test-"));
        Ok(Self {
            dir,
            name,
            loops: vec![],
            mapped: false,
        })
    }

    pub fn attach(&mut self, path: &Path, sector: u64, role: Role) -> Result<Device> {
        let ro = role == Role::Metadata;
        let scan = matches!(role, Role::Source { .. });
        let file = path.canonicalize()?;
        let meta = fs::symlink_metadata(path)?;
        ensure!(file.parent() == Some(self.dir.as_path()) && meta.is_file() && meta.nlink() == 1);
        ensure!(meta.len() > 0 && meta.len().is_multiple_of(sector));
        ensure!(!self.loops.iter().any(|binding| binding.file == file));
        let mut command = Command::new("losetup");
        command.args(["--find", "--show", "--sector-size", &sector.to_string()]);
        if matches!(role, Role::Source { direct: true }) {
            command.arg("--direct-io=on");
        }
        if ro {
            command.arg("--read-only");
        }
        if scan {
            command.arg("--partscan");
        }
        let node = run(command.arg(&file))?;
        let index: u32 = node
            .strip_prefix("/dev/loop")
            .context("unexpected loop path")?
            .parse()?;
        let binding = Binding {
            node: PathBuf::from(format!("/dev/loop{index}")),
            sys: PathBuf::from(format!("/sys/block/loop{index}")),
            file,
            inode: meta.ino(),
            fs: dev(meta.dev()),
        };
        self.loops.push(binding);
        let binding = self.loops.last().context("loop registration")?;
        let device = binding.owned()?;
        verify_geometry(&binding.sys, meta.len(), sector, ro)?;
        ensure!(
            field(&binding.sys, "loop/offset")? == "0"
                && field(&binding.sys, "loop/sizelimit")? == "0"
        );
        ensure!(
            field(&binding.sys, "loop/partscan")? == u8::from(scan).to_string(),
            "unexpected partition scan mode for {node}"
        );
        Ok(device)
    }

    pub fn source(&self) -> Result<(File, PathBuf)> {
        let source = self.loops.first().context("source loop")?;
        let device = source.owned()?;
        let handle = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&source.node)?;
        ensure!(dev(handle.metadata()?.rdev()) == device);
        Ok((handle, source.sys.clone()))
    }

    fn mapping(&self) -> Result<PathBuf> {
        let identity = run(Command::new("dmsetup").args([
            "info",
            "--columns",
            "--noheadings",
            "--separator",
            ":",
            "-o",
            "uuid,major,minor",
            &self.name,
        ]))?;
        let mut fields = identity.split(':').map(str::trim);
        ensure!(
            fields.next() == Some(&self.name),
            "foreign dm UUID: {identity}"
        );
        let major: u32 = fields.next().context("dm major")?.parse()?;
        let minor: u32 = fields.next().context("dm minor")?.parse()?;
        let sys = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
        ensure!(field(&sys, "dm/uuid")? == self.name && field(&sys, "dm/name")? == self.name);
        Ok(sys)
    }

    pub fn load(&mut self, table: &str, bytes: u64, sector: u64) -> Result<File> {
        ensure!(!self.mapped);
        for binding in &self.loops {
            binding.owned()?;
        }
        run(Command::new("dmsetup")
            .args(["create", &self.name, "--uuid", &self.name, "--table", table]))?;
        self.mapped = true;
        let sys = self.mapping()?;
        verify_geometry(&sys, bytes, sector, false)?;
        let name = sys.canonicalize()?;
        let minor: u32 = name
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("dm-"))
            .context("unexpected dm node")?
            .parse()?;
        let node = PathBuf::from(format!("/dev/dm-{minor}"));
        let device = verify_node(&node, &sys)?;
        // Buffered writes could appear successful until writeback. Each
        // write in the oracle must return the kernel's actual I/O result.
        let handle = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_DIRECT | libc::O_NOFOLLOW)
            .open(&node)?;
        ensure!(dev(handle.metadata()?.rdev()) == device);
        Ok(handle)
    }

    pub fn cleanup(&mut self) -> Result<()> {
        if self.mapped {
            let sys = self.mapping()?;
            run(Command::new("dmsetup").args(["remove", "--retry", &self.name]))?;
            self.mapped = false;
            wait_gone(&sys.join("dm/uuid"))?;
        }
        let mut errors = vec![];
        while let Some(binding) = self.loops.pop() {
            if let Err(error) = binding.detach() {
                errors.push(format!("{:?}: {error:#}", binding.node));
            }
        }
        ensure!(errors.is_empty(), "cleanup failures: {errors:?}");
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("cleanup of {} failed: {error:#}", self.name);
        }
    }
}
