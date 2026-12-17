//! Linux host: disks from sysfs, usage from /proc, KVM from /dev/kvm.
//!
//! Disks are opened read-only (`File::open`), never for writing.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::gpt::COMMON_SECTOR_SIZES;
use crate::scan::{DiskScan, Layer, PartitionRef, RootStack, Scan, Source, Usage, scan_disk};

/// Scans every physical disk, read-only, and finds the partitions the running
/// Linux is mounted from.
pub fn scan() -> io::Result<Scan> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let disks = scan_disks(&parse_mountinfo(&mountinfo))?;
    let devnum_of = |path: &Path| fs::metadata(path).ok().and_then(|meta| block_devnum(&meta));
    let running_system = root_partitions(Path::new("/sys"), &mountinfo, devnum_of);
    let root = root_stack(Path::new("/sys"), &mountinfo, devnum_of);
    Ok(Scan {
        disks,
        source: Source::Host {
            running_system,
            root,
        },
    })
}

/// Stacks deeper than this are not followed. Real ones (LVM on LUKS on RAID)
/// are a handful of levels deep.
const MAX_STACK_DEPTH: usize = 16;

/// The partitions under the filesystem mounted at `/`, sorted.
///
/// `/` is often not mounted from a partition: LUKS and LVM put device-mapper
/// devices in between, RAID an md device. Their `slaves` in sysfs lead down
/// to the partitions they are built on. `sys` is the sysfs root (`/sys`), and
/// `devnum_of` gives the "major:minor" of a block device node such as
/// `/dev/mapper/root`. Empty when `/` is on no partition (tmpfs, a loop
/// device, a network filesystem).
pub fn root_partitions(
    sys: &Path,
    mountinfo: &str,
    devnum_of: impl Fn(&Path) -> Option<String>,
) -> Vec<PartitionRef> {
    let Some((node, root)) = root_node(sys, mountinfo, devnum_of) else {
        return Vec::new();
    };

    let mut starts = vec![node];
    if root.fstype == "btrfs"
        && let Some(members) = btrfs_members(sys, &starts[0])
    {
        starts = members;
    }

    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for start in starts {
        partitions_under(&start, 0, &mut seen, &mut found);
    }
    found.sort_by(|a, b| (&a.disk, a.number).cmp(&(&b.disk, b.number)));
    found.dedup();
    found
}

/// The sysfs node of the device mounted at `/`, and the mount itself.
/// Btrfs (and other filesystems that can span devices) report an anonymous
/// device with major 0 that sysfs does not know; the mount source names the
/// real device instead.
fn root_node(
    sys: &Path,
    mountinfo: &str,
    devnum_of: impl Fn(&Path) -> Option<String>,
) -> Option<(PathBuf, RootMount)> {
    let root = root_mount(mountinfo)?;
    let devnum = if root.devnum.starts_with("0:") {
        devnum_of(Path::new(&root.source))?
    } else {
        root.devnum.clone()
    };
    let node = sys.join("dev/block").join(devnum).canonicalize().ok()?;
    Some((node, root))
}

/// How `/` sits on its partition, followed link by link through sysfs:
/// every device must have exactly one slave, and every device below the top
/// exactly one holder, the device above it. Anything that branches (LVM over
/// several partitions, a second mapping on the same partition, a btrfs
/// filesystem with several devices) or does not end at a partition of a
/// plain disk gives `None`. The firewall decides which chains it accepts.
pub fn root_stack(
    sys: &Path,
    mountinfo: &str,
    devnum_of: impl Fn(&Path) -> Option<String>,
) -> Option<RootStack> {
    let (mut node, root) = root_node(sys, mountinfo, devnum_of)?;
    if root.fstype == "btrfs"
        && let Some(members) = btrfs_members(sys, &node)
        && members != [node.clone()]
    {
        return None;
    }
    let mut layers = Vec::new();
    let mut above: Option<String> = None;
    for _ in 0..=MAX_STACK_DEPTH {
        let name = node.file_name()?.to_string_lossy().into_owned();
        // The device above must be this one's only holder.
        let holders: Vec<String> = fs::read_dir(node.join("holders"))
            .ok()?
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()
            .ok()?;
        if holders != above.iter().cloned().collect::<Vec<_>>() {
            return None;
        }
        if let Some(number) = read_trimmed(&node.join("partition")).and_then(|n| n.parse().ok()) {
            let disk = node.parent()?;
            if has_slaves(disk) {
                return None;
            }
            layers.reverse();
            return Some(RootStack {
                partition: PartitionRef {
                    disk: format!("/dev/{}", disk.file_name()?.to_string_lossy()),
                    number,
                },
                disk_device: read_trimmed(&disk.join("dev"))?,
                layers,
                fstype: root.fstype,
            });
        }
        let slaves: Vec<PathBuf> = fs::read_dir(node.join("slaves"))
            .ok()?
            .map(|e| e.ok().and_then(|e| e.path().canonicalize().ok()))
            .collect::<Option<_>>()?;
        let [slave] = slaves.as_slice() else {
            return None;
        };
        let luks = read_trimmed(&node.join("dm/uuid")).is_some_and(|u| u.starts_with("CRYPT-LUKS"));
        layers.push(if luks {
            Layer::Luks {
                device: name.clone(),
            }
        } else {
            Layer::Other {
                device: name.clone(),
            }
        });
        above = Some(name);
        node = slave.clone();
    }
    None
}

/// Collects the partitions `node` is built on, following `slaves` down.
fn partitions_under(
    node: &Path,
    depth: usize,
    seen: &mut HashSet<PathBuf>,
    found: &mut Vec<PartitionRef>,
) {
    if depth > MAX_STACK_DEPTH || !seen.insert(node.to_path_buf()) {
        return;
    }
    if let Some(number) = read_trimmed(&node.join("partition")).and_then(|n| n.parse().ok()) {
        let Some(disk) = node.parent() else {
            return;
        };
        // A partition of an md array or of a device-mapper disk: the disk
        // itself is built on other devices.
        if has_slaves(disk) {
            partitions_under(disk, depth + 1, seen, found);
        } else if let Some(name) = disk.file_name() {
            found.push(PartitionRef {
                disk: format!("/dev/{}", name.to_string_lossy()),
                number,
            });
        }
        return;
    }
    let Ok(entries) = fs::read_dir(node.join("slaves")) else {
        return;
    };
    for entry in entries.flatten() {
        if let Ok(slave) = entry.path().canonicalize() {
            partitions_under(&slave, depth + 1, seen, found);
        }
    }
}

fn has_slaves(node: &Path) -> bool {
    fs::read_dir(node.join("slaves")).is_ok_and(|mut entries| entries.next().is_some())
}

/// Every device of the btrfs filesystem that `node` belongs to. A btrfs
/// filesystem can span several devices, but its mount source names only one.
fn btrfs_members(sys: &Path, node: &Path) -> Option<Vec<PathBuf>> {
    for fs_dir in fs::read_dir(sys.join("fs/btrfs")).ok()?.flatten() {
        let Ok(entries) = fs::read_dir(fs_dir.path().join("devices")) else {
            continue;
        };
        let members: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|entry| entry.path().canonicalize().ok())
            .collect();
        if members.iter().any(|member| member == node) {
            return Some(members);
        }
    }
    None
}

/// The filesystem mounted at `/`, as /proc/self/mountinfo describes it.
#[derive(Debug, PartialEq, Eq)]
struct RootMount {
    /// "major:minor".
    devnum: String,
    fstype: String,
    /// What was mounted, such as `/dev/mapper/root`.
    source: String,
}

/// The last mount at `/`: a later mount there hides the earlier ones.
fn root_mount(mountinfo: &str) -> Option<RootMount> {
    mountinfo.lines().rev().find_map(|line| {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.get(4).map(|point| unescape_octal(point)).as_deref() != Some("/") {
            return None;
        }
        // Optional fields come after the sixth, ended by a lone "-".
        let sep = 6 + fields.get(6..)?.iter().position(|f| *f == "-")?;
        Some(RootMount {
            devnum: fields[2].to_owned(),
            fstype: (*fields.get(sep + 1)?).to_owned(),
            source: unescape_octal(fields.get(sep + 2)?),
        })
    })
}

/// Scans every physical disk listed in /sys/block. `mounts` is what
/// [`parse_mountinfo`] makes of /proc/self/mountinfo.
fn scan_disks(mounts: &HashMap<String, Vec<String>>) -> io::Result<Vec<DiskScan>> {
    let swaps = active_swap_devnums();

    let mut names: Vec<String> = fs::read_dir("/sys/block")?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        // Only real hardware has a `device` link: this skips loop, ram, zram,
        // device-mapper and md devices.
        .filter(|name| Path::new("/sys/block").join(name).join("device").exists())
        .filter(|name| !name.starts_with("sr") && !name.starts_with("fd"))
        .collect();
    names.sort();

    Ok(names
        .iter()
        .map(|name| scan_one(name, mounts, &swaps))
        .collect())
}

fn scan_one(
    name: &str,
    mounts: &HashMap<String, Vec<String>>,
    swaps: &HashSet<String>,
) -> DiskScan {
    let sys = Path::new("/sys/block").join(name);
    let dev_path = format!("/dev/{name}");
    let sector =
        read_trimmed(&sys.join("queue/logical_block_size")).and_then(|s| s.parse::<u64>().ok());
    let size = read_trimmed(&sys.join("size"))
        .and_then(|s| s.parse::<u64>().ok())
        .map(|sectors| sectors * 512); // sysfs always counts 512-byte units
    let model = read_trimmed(&sys.join("device/model")).filter(|m| !m.is_empty());

    let mut scan = match File::open(&dev_path) {
        Ok(mut file) => {
            let sizes: Vec<u64> = match sector {
                Some(s) => vec![s],
                None => COMMON_SECTOR_SIZES.to_vec(),
            };
            scan_disk(&mut file, dev_path.clone(), &sizes)
        }
        Err(err) => DiskScan::open_failed(dev_path.clone(), &err),
    };
    scan.size = size;
    scan.model = model;

    // Match partitions by number to their sysfs entries (`sda3`, `nvme0n1p3`).
    let sys_parts = partitions_in_sysfs(&sys);
    for part in &mut scan.partitions {
        let Some((part_name, devnum)) = sys_parts.get(&part.number) else {
            continue;
        };
        part.path = Some(format!("/dev/{part_name}"));
        if let Some(points) = mounts.get(devnum) {
            for at in points {
                part.in_use.push(Usage::Mounted { at: at.clone() });
            }
        }
        if swaps.contains(devnum) {
            part.in_use.push(Usage::Swap);
        }
        for holder in holders(&sys.join(part_name)) {
            part.in_use.push(Usage::HeldBy { device: holder });
        }
    }
    scan
}

/// Read the direct children of a disk's sysfs directory (for example
/// /sys/block/<name>). Unlike the diagnostic scan, missing data is fatal.
/// The caller passes this snapshot to `firewall::validate`.
pub fn kernel_disk(disk: &Path) -> io::Result<crate::firewall::KernelDisk> {
    use crate::firewall::{Device, KernelDisk, KernelPartition};
    use crate::gpt::strict::Geometry;

    fn invalid() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, "invalid sysfs disk metadata")
    }
    fn number(path: &Path) -> io::Result<u64> {
        fs::read_to_string(path)?
            .trim()
            .parse()
            .map_err(|_| invalid())
    }
    fn bytes(path: &Path) -> io::Result<u64> {
        // sysfs start and size count 512-byte sectors even on 4Kn.
        number(path)?.checked_mul(512).ok_or_else(invalid)
    }
    fn device(path: &Path) -> io::Result<Device> {
        let text = fs::read_to_string(path.join("dev"))?;
        let (major, minor) = text.trim().split_once(':').ok_or_else(invalid)?;
        Ok(Device {
            major: major.parse().map_err(|_| invalid())?,
            minor: minor.parse().map_err(|_| invalid())?,
        })
    }

    let disk = disk.canonicalize()?;
    let name = disk
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    let mut partitions = Vec::new();
    for entry in fs::read_dir(&disk)? {
        let entry = entry?;
        // Follow neither "holders"/"slaves" links nor links to another disk.
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let child = entry.path();
        let slot = child.join("partition");
        if !slot.try_exists()? {
            continue;
        }
        partitions.push(KernelPartition {
            number: number(&slot)?.try_into().map_err(|_| invalid())?,
            device: device(&child)?,
            offset_bytes: bytes(&child.join("start"))?,
            size_bytes: bytes(&child.join("size"))?,
        });
    }
    Ok(KernelDisk {
        path: format!("/dev/{name}"),
        device: device(&disk)?,
        geometry: Geometry {
            bytes: bytes(&disk.join("size"))?,
            logical: number(&disk.join("queue/logical_block_size"))?,
            physical: number(&disk.join("queue/physical_block_size"))?,
            alignment_offset: number(&disk.join("alignment_offset"))?,
        },
        partitions,
    })
}

/// Partition number → (kernel name, "major:minor").
fn partitions_in_sysfs(disk: &Path) -> HashMap<u32, (String, String)> {
    let mut out = HashMap::new();
    let Ok(entries) = fs::read_dir(disk) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(number) = read_trimmed(&path.join("partition")).and_then(|n| n.parse().ok())
        else {
            continue;
        };
        let Some(devnum) = read_trimmed(&path.join("dev")) else {
            continue;
        };
        out.insert(
            number,
            (entry.file_name().to_string_lossy().into_owned(), devnum),
        );
    }
    out
}

/// Devices built on top of a partition, by their friendly name when there is one.
fn holders(part: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(part.join("holders")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| {
            let kernel = entry.file_name().to_string_lossy().into_owned();
            read_trimmed(&entry.path().join("dm/name"))
                .map(|name| format!("/dev/mapper/{name}"))
                .unwrap_or_else(|| format!("/dev/{kernel}"))
        })
        .collect()
}

/// "major:minor" → mount points, from /proc/self/mountinfo.
pub fn parse_mountinfo(text: &str) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for line in text.lines() {
        let mut fields = line.split(' ');
        let (Some(_id), Some(_parent), Some(devnum), Some(_root), Some(point)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        out.entry(devnum.to_owned())
            .or_default()
            .push(unescape_octal(point));
    }
    out
}

/// mountinfo writes spaces and some other bytes as `\040`-style escapes.
fn unescape_octal(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 4 <= bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let digit = |b: u8| u32::from(b - b'0');
            let value = digit(bytes[i + 1]) * 64 + digit(bytes[i + 2]) * 8 + digit(bytes[i + 3]);
            out.push(u8::try_from(value).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// "major:minor" of every block device in /proc/swaps (swap files are skipped).
fn active_swap_devnums() -> HashSet<String> {
    let Ok(text) = fs::read_to_string("/proc/swaps") else {
        return HashSet::new();
    };
    text.lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .filter_map(|path| fs::metadata(path).ok())
        .filter_map(|meta| block_devnum(&meta))
        .collect()
}

/// "major:minor" of a block device node, from its metadata.
fn block_devnum(meta: &fs::Metadata) -> Option<String> {
    if !meta.file_type().is_block_device() {
        return None;
    }
    let rdev = meta.rdev();
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
    let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
    Some(format!("{major}:{minor}"))
}

pub fn virtualization() -> crate::doctor::LinuxVirtualization {
    let cpu_support = fs::read_to_string("/proc/cpuinfo")
        .map(|info| cpu_has_virtualization(&info))
        .unwrap_or(false);
    let kvm_device = Path::new("/dev/kvm").exists();
    // Opening /dev/kvm creates no VM and changes nothing.
    let kvm_accessible = kvm_device
        && OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok();
    crate::doctor::LinuxVirtualization {
        cpu_support,
        kvm_device,
        kvm_accessible,
    }
}

pub fn cpu_has_virtualization(cpuinfo: &str) -> bool {
    cpuinfo
        .lines()
        .filter(|line| line.starts_with("flags"))
        .any(|line| {
            line.split_whitespace()
                .any(|flag| flag == "vmx" || flag == "svm")
        })
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn parses_mountinfo() {
        let text = "\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
30 22 259:1 / /boot rw,relatime shared:2 - vfat /dev/nvme0n1p1 rw
31 22 8:3 / /mnt/my\\040disk rw - ntfs3 /dev/sda3 rw
32 22 8:3 / /also rw - ntfs3 /dev/sda3 rw
";
        let mounts = parse_mountinfo(text);
        assert_eq!(mounts["259:2"], ["/"]);
        assert_eq!(mounts["8:3"], ["/mnt/my disk", "/also"]);
    }

    /// A fake /sys holding just what `root_partitions` reads, laid out like
    /// the real one: device directories under `devices/`, and symlinks to
    /// them from `dev/block/MAJ:MIN`, `slaves/` and `fs/btrfs/*/devices/`.
    struct FakeSys(tempfile::TempDir);

    impl FakeSys {
        fn new() -> FakeSys {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir_all(dir.path().join("dev/block")).unwrap();
            FakeSys(dir)
        }

        fn root(&self) -> &Path {
            self.0.path()
        }

        /// Makes the device directory `rel` and links `dev/block/<devnum>` to it.
        fn node(&self, rel: &str, devnum: &str) -> String {
            let path = self.root().join(rel);
            fs::create_dir_all(path.join("holders")).unwrap();
            fs::write(path.join("dev"), format!("{devnum}\n")).unwrap();
            self.link("dev/block", rel, devnum);
            rel.to_owned()
        }

        /// Makes `from_dir/<name>` a relative symlink to the directory `to`.
        fn link(&self, from_dir: &str, to: &str, name: &str) {
            let up = "../".repeat(from_dir.split('/').count());
            let from = self.root().join(from_dir);
            fs::create_dir_all(&from).unwrap();
            symlink(format!("{up}{to}"), from.join(name)).unwrap();
        }

        fn disk(&self, name: &str, devnum: &str) -> String {
            let rel = self.node(&format!("devices/pci0000:00/block/{name}"), devnum);
            fs::create_dir(self.root().join(&rel).join("slaves")).unwrap();
            rel
        }

        fn part(&self, disk: &str, name: &str, number: u32, devnum: &str) -> String {
            let rel = self.node(&format!("{disk}/{name}"), devnum);
            fs::write(
                self.root().join(&rel).join("partition"),
                format!("{number}\n"),
            )
            .unwrap();
            rel
        }

        /// A device-mapper, md or loop device built on `slaves`.
        fn stacked(&self, name: &str, devnum: &str, slaves: &[&str]) -> String {
            let rel = self.node(&format!("devices/virtual/block/{name}"), devnum);
            fs::create_dir(self.root().join(&rel).join("slaves")).unwrap();
            for slave in slaves {
                self.add_slave(&rel, slave);
            }
            rel
        }

        /// Links `slave` under `node`'s `slaves`, and `node` under the
        /// slave's `holders`, as the kernel does.
        fn add_slave(&self, node: &str, slave: &str) {
            let name = slave.rsplit('/').next().unwrap();
            self.link(&format!("{node}/slaves"), slave, name);
            let holder = node.rsplit('/').next().unwrap();
            self.link(&format!("{slave}/holders"), node, holder);
        }

        /// Marks a device-mapper device with `uuid`, as dm/uuid shows it.
        fn dm_uuid(&self, node: &str, uuid: &str) {
            let dir = self.root().join(node).join("dm");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("uuid"), format!("{uuid}\n")).unwrap();
        }

        /// How `/` sits on its partition when it is mounted from `devnum`.
        fn stack_on(&self, devnum: &str, fstype: &str, source: &str) -> Option<RootStack> {
            let mountinfo = format!("22 1 {devnum} / / rw - {fstype} {source} rw\n");
            root_stack(self.root(), &mountinfo, |path| {
                let devnum = match path.to_str()? {
                    "/dev/nvme0n1p2" => "259:2",
                    "/dev/mapper/cryptroot" => "254:0",
                    _ => return None,
                };
                Some(devnum.to_owned())
            })
        }

        /// The partitions under `/` when it is mounted from `devnum`.
        fn root_on(&self, devnum: &str, fstype: &str, source: &str) -> Vec<(String, u32)> {
            let mountinfo = format!(
                "21 1 0:20 / /run rw - tmpfs tmpfs rw\n\
                 22 1 {devnum} / / rw,relatime shared:1 - {fstype} {source} rw\n"
            );
            self.find(&mountinfo)
        }

        fn find(&self, mountinfo: &str) -> Vec<(String, u32)> {
            // Device nodes this host's /dev would hold.
            let devnum_of = |path: &Path| {
                let devnum = match path.to_str()? {
                    "/dev/nvme0n1p2" => "259:2",
                    "/dev/mapper/cryptroot" => "254:0",
                    "/dev/sda2" => "8:2",
                    _ => return None,
                };
                Some(devnum.to_owned())
            };
            root_partitions(self.root(), mountinfo, devnum_of)
                .into_iter()
                .map(|r| (r.disk, r.number))
                .collect()
        }
    }

    #[test]
    fn admission_reads_sysfs_in_512_byte_units_and_requires_complete_extents() -> io::Result<()> {
        let sys = FakeSys::new();
        let disk = sys.disk("fixture", "259:0");
        let part = sys.part(&disk, "fixture7", 7, "259:9");
        let root = sys.root().join(disk);
        let child = sys.root().join(part);
        fs::create_dir(root.join("queue"))?;
        for (field, value) in [
            ("queue/logical_block_size", "4096"),
            ("queue/physical_block_size", "4096"),
            ("size", "32768"),
            ("alignment_offset", "0"),
        ] {
            fs::write(root.join(field), value)?;
        }
        fs::write(child.join("start"), "2048")?;
        assert!(kernel_disk(&root).is_err());
        fs::write(child.join("size"), "8192")?;
        let snapshot = kernel_disk(&root)?;
        assert_eq!(snapshot.geometry.logical, 4096);
        assert_eq!(snapshot.geometry.bytes, 16 << 20);
        assert_eq!(snapshot.partitions.len(), 1);
        let p = &snapshot.partitions[0];
        assert_eq!(
            (p.number, p.offset_bytes, p.size_bytes),
            (7, 1 << 20, 4 << 20)
        );
        assert_eq!(p.device.to_string(), "259:9");
        for bad in ["bad", "-1", "18446744073709551615"] {
            fs::write(child.join("start"), bad)?;
            assert!(kernel_disk(&root).is_err());
        }
        Ok(())
    }

    fn parts(list: &[(&str, u32)]) -> Vec<(String, u32)> {
        list.iter().map(|(d, n)| ((*d).to_owned(), *n)).collect()
    }

    /// An NVMe disk with an EFI partition, then partitions 2 and 3.
    fn nvme(sys: &FakeSys) -> (String, String) {
        let disk = sys.disk("nvme0n1", "259:0");
        sys.part(&disk, "nvme0n1p1", 1, "259:1");
        let p2 = sys.part(&disk, "nvme0n1p2", 2, "259:2");
        let p3 = sys.part(&disk, "nvme0n1p3", 3, "259:3");
        (p2, p3)
    }

    /// Two SATA disks, each with partitions 1 to 3.
    fn two_disks(sys: &FakeSys) -> [[String; 3]; 2] {
        ["sda", "sdb"].map(|name| {
            let base = if name == "sda" { 0 } else { 16 };
            let disk = sys.disk(name, &format!("8:{base}"));
            [1, 2, 3].map(|n| sys.part(&disk, &format!("{name}{n}"), n, &format!("8:{}", base + n)))
        })
    }

    #[test]
    fn finds_a_plain_root_partition() {
        let sys = FakeSys::new();
        nvme(&sys);
        assert_eq!(
            sys.root_on("259:2", "ext4", "/dev/nvme0n1p2"),
            parts(&[("/dev/nvme0n1", 2)])
        );
    }

    #[test]
    fn finds_the_partition_under_luks() {
        let sys = FakeSys::new();
        let (p2, _) = nvme(&sys);
        sys.stacked("dm-0", "254:0", &[&p2]);
        assert_eq!(
            sys.root_on("254:0", "ext4", "/dev/mapper/cryptroot"),
            parts(&[("/dev/nvme0n1", 2)])
        );
    }

    #[test]
    fn finds_the_partition_under_lvm_on_luks() {
        let sys = FakeSys::new();
        let (_, p3) = nvme(&sys);
        let crypt = sys.stacked("dm-0", "254:0", &[&p3]);
        sys.stacked("dm-1", "254:1", &[&crypt]); // vg-root
        sys.stacked("dm-2", "254:2", &[&crypt]); // vg-swap
        assert_eq!(
            sys.root_on("254:1", "xfs", "/dev/mapper/vg-root"),
            parts(&[("/dev/nvme0n1", 3)])
        );
    }

    #[test]
    fn finds_both_partitions_of_lvm_over_two_disks() {
        let sys = FakeSys::new();
        let [sda, sdb] = two_disks(&sys);
        sys.stacked("dm-0", "254:0", &[&sdb[0], &sda[1]]);
        assert_eq!(
            sys.root_on("254:0", "ext4", "/dev/mapper/vg-root"),
            parts(&[("/dev/sda", 2), ("/dev/sdb", 1)])
        );
    }

    #[test]
    fn finds_the_members_of_a_raid1_root() {
        let sys = FakeSys::new();
        let [sda, sdb] = two_disks(&sys);
        sys.stacked("md127", "9:127", &[&sda[0], &sdb[0]]);
        assert_eq!(
            sys.root_on("9:127", "ext4", "/dev/md127"),
            parts(&[("/dev/sda", 1), ("/dev/sdb", 1)])
        );

        // A partition of an array is a partition of a virtual disk: the
        // array's members are the real partitions.
        let md = sys.stacked("md126", "9:126", &[&sda[2], &sdb[2]]);
        sys.part(&md, "md126p1", 1, "259:7");
        assert_eq!(
            sys.root_on("259:7", "ext4", "/dev/md126p1"),
            parts(&[("/dev/sda", 3), ("/dev/sdb", 3)])
        );
    }

    #[test]
    fn finds_btrfs_from_its_mount_source() {
        let sys = FakeSys::new();
        let (p2, _) = nvme(&sys);
        // Btrfs reports an anonymous device that sysfs does not know.
        assert_eq!(
            sys.root_on("0:31", "btrfs", "/dev/nvme0n1p2"),
            parts(&[("/dev/nvme0n1", 2)])
        );
        sys.stacked("dm-0", "254:0", &[&p2]);
        assert_eq!(
            sys.root_on("0:31", "btrfs", "/dev/mapper/cryptroot"),
            parts(&[("/dev/nvme0n1", 2)])
        );
        // A source that is no device node Wada can find.
        assert_eq!(sys.root_on("0:31", "btrfs", "/dev/root"), parts(&[]));
    }

    #[test]
    fn finds_every_device_of_a_multi_device_btrfs() {
        let sys = FakeSys::new();
        let [sda, sdb] = two_disks(&sys);
        let devices = "fs/btrfs/0b6c3a52-6a11-4d1d-9b3c-1d2f9a0e7c41/devices";
        sys.link(devices, &sda[1], "sda2");
        sys.link(devices, &sdb[1], "sdb2");
        // Another btrfs filesystem, on its own partition.
        sys.link("fs/btrfs/other/devices", &sda[2], "sda3");
        assert_eq!(
            sys.root_on("0:31", "btrfs", "/dev/sda2"),
            parts(&[("/dev/sda", 2), ("/dev/sdb", 2)])
        );
    }

    const LUKS_UUID: &str = "CRYPT-LUKS2-0123456789abcdef0123456789abcdef-cryptroot";

    fn stack(disk_device: &str, number: u32, layers: Vec<Layer>, fstype: &str) -> RootStack {
        RootStack {
            partition: PartitionRef {
                disk: "/dev/nvme0n1".into(),
                number,
            },
            disk_device: disk_device.into(),
            layers,
            fstype: fstype.into(),
        }
    }

    #[test]
    fn follows_a_plain_root_and_a_single_luks_mapping() {
        let sys = FakeSys::new();
        let (_, p3) = nvme(&sys);
        assert_eq!(
            sys.stack_on("259:2", "ext4", "/dev/nvme0n1p2"),
            Some(stack("259:0", 2, vec![], "ext4"))
        );
        let crypt = sys.stacked("dm-0", "254:0", &[&p3]);
        sys.dm_uuid(&crypt, LUKS_UUID);
        // btrfs reports an anonymous device; the mount source leads to dm-0.
        assert_eq!(
            sys.stack_on("0:31", "btrfs", "/dev/mapper/cryptroot"),
            Some(stack(
                "259:0",
                3,
                vec![Layer::Luks {
                    device: "dm-0".into()
                }],
                "btrfs"
            ))
        );
    }

    #[test]
    fn names_a_mapping_that_is_not_luks_as_other() {
        let sys = FakeSys::new();
        let (p2, _) = nvme(&sys);
        let linear = sys.stacked("dm-0", "254:0", &[&p2]);
        sys.dm_uuid(&linear, "LVM-abc");
        assert_eq!(
            sys.stack_on("254:0", "xfs", "/dev/mapper/vg-root"),
            Some(stack(
                "259:0",
                2,
                vec![Layer::Other {
                    device: "dm-0".into()
                }],
                "xfs"
            ))
        );
    }

    #[test]
    fn gives_up_on_any_branch_in_the_chain() {
        // LVM on LUKS with root and swap volumes: dm-0 has two holders.
        let sys = FakeSys::new();
        let (_, p3) = nvme(&sys);
        let crypt = sys.stacked("dm-0", "254:0", &[&p3]);
        sys.dm_uuid(&crypt, LUKS_UUID);
        sys.stacked("dm-1", "254:1", &[&crypt]);
        sys.stacked("dm-2", "254:2", &[&crypt]);
        assert_eq!(sys.stack_on("254:1", "ext4", "/dev/mapper/vg-root"), None);

        // A second mapping of the same partition.
        let sys = FakeSys::new();
        let (p2, _) = nvme(&sys);
        let crypt = sys.stacked("dm-0", "254:0", &[&p2]);
        sys.dm_uuid(&crypt, LUKS_UUID);
        sys.stacked("dm-1", "254:1", &[&p2]);
        assert_eq!(sys.stack_on("254:0", "ext4", "/dev/mapper/cryptroot"), None);

        // Something built on a plain root partition.
        let sys = FakeSys::new();
        let (p2, _) = nvme(&sys);
        sys.stacked("dm-0", "254:0", &[&p2]);
        assert_eq!(sys.stack_on("259:2", "ext4", "/dev/nvme0n1p2"), None);

        // LVM over two disks, and RAID 1.
        let sys = FakeSys::new();
        let [sda, sdb] = two_disks(&sys);
        sys.stacked("dm-0", "254:0", &[&sdb[0], &sda[1]]);
        sys.stacked("md127", "9:127", &[&sda[0], &sdb[0]]);
        assert_eq!(sys.stack_on("254:0", "ext4", "/dev/mapper/vg-root"), None);
        assert_eq!(sys.stack_on("9:127", "ext4", "/dev/md127"), None);
    }

    #[test]
    fn gives_up_on_a_multi_device_btrfs() {
        let sys = FakeSys::new();
        let (p2, p3) = nvme(&sys);
        let fsid = "fs/btrfs/0d3a6c5e-0000-4000-8000-000000000000/devices";
        sys.link(fsid, &p2, "nvme0n1p2");
        assert_eq!(
            sys.stack_on("0:31", "btrfs", "/dev/nvme0n1p2"),
            Some(stack("259:0", 2, vec![], "btrfs"))
        );
        sys.link(fsid, &p3, "nvme0n1p3");
        assert_eq!(sys.stack_on("0:31", "btrfs", "/dev/nvme0n1p2"), None);
    }

    #[test]
    fn a_cycle_or_an_absurd_stack_ends() {
        let sys = FakeSys::new();
        let [sda, _] = two_disks(&sys);
        let dm0 = sys.stacked("dm-0", "254:0", &[&sda[0]]);
        let dm1 = sys.stacked("dm-1", "254:1", &[&dm0]);
        sys.add_slave(&dm0, &dm1);
        assert_eq!(
            sys.root_on("254:1", "ext4", "/dev/dm-1"),
            parts(&[("/dev/sda", 1)])
        );

        let a = sys.stacked("dm-10", "254:10", &[]);
        let b = sys.stacked("dm-11", "254:11", &[&a]);
        sys.add_slave(&a, &b);
        assert_eq!(sys.root_on("254:10", "ext4", "/dev/dm-10"), parts(&[]));

        let mut below = sda[1].clone();
        for n in 0..40 {
            below = sys.stacked(
                &format!("dm-{}", 100 + n),
                &format!("254:{}", 100 + n),
                &[&below],
            );
        }
        assert_eq!(sys.root_on("254:139", "ext4", "/dev/dm-139"), parts(&[]));
    }

    #[test]
    fn a_root_on_no_partition_has_none() {
        let sys = FakeSys::new();
        nvme(&sys);
        sys.stacked("loop0", "7:0", &[]);
        assert_eq!(sys.root_on("7:0", "ext4", "/dev/loop0"), parts(&[]));
        assert_eq!(sys.root_on("0:21", "tmpfs", "tmpfs"), parts(&[]));
        assert_eq!(sys.root_on("0:22", "overlay", "overlay"), parts(&[]));
        // A whole disk with no partition table.
        assert_eq!(sys.root_on("259:0", "ext4", "/dev/nvme0n1"), parts(&[]));
        // A device sysfs does not know.
        assert_eq!(sys.root_on("8:99", "ext4", "/dev/sdz9"), parts(&[]));
        assert_eq!(
            sys.find("30 22 259:1 / /boot rw - vfat /dev/nvme0n1p1 rw\n"),
            parts(&[])
        );
    }

    #[test]
    fn the_last_mount_at_root_wins() {
        let sys = FakeSys::new();
        nvme(&sys);
        let mountinfo = "\
22 1 259:2 / / rw shared:1 - ext4 /dev/nvme0n1p2 rw
30 22 259:1 / /boot rw - vfat /dev/nvme0n1p1 rw
40 22 259:3 / / rw - ext4 /dev/nvme0n1p3 rw
";
        assert_eq!(sys.find(mountinfo), parts(&[("/dev/nvme0n1", 3)]));
    }

    #[test]
    fn reads_the_root_mount() {
        let mountinfo = "\
22 1 0:31 /@ / rw,relatime shared:1 master:2 - btrfs /dev/mapper/my\\040root rw,subvol=/@
31 22 8:3 / /mnt/my\\040disk rw - ntfs3 /dev/sda3 rw
";
        assert_eq!(
            root_mount(mountinfo),
            Some(RootMount {
                devnum: "0:31".into(),
                fstype: "btrfs".into(),
                source: "/dev/mapper/my root".into(),
            })
        );
        assert_eq!(root_mount("22 1 8:1 / / rw\n"), None);
        assert_eq!(root_mount(""), None);
    }

    #[test]
    fn finds_cpu_virtualization_flags() {
        assert!(cpu_has_virtualization("flags\t\t: fpu vme vmx sse"));
        assert!(cpu_has_virtualization("flags\t\t: fpu svm"));
        assert!(!cpu_has_virtualization(
            "flags\t\t: fpu vme sse\nmodel name: vmx-ish"
        ));
    }
}
