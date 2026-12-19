//! The GPU transfer disk as a fixed VHD that Wada writes itself.
//!
//! Format-Volume and diskpart both refused to make FAT32 on one owner's PC
//! ("Invalid Parameter", nothing in the event log), while the same disk
//! formatted on a Windows runner. Building the file system here takes the
//! Windows storage stack out of the step: the script then only converts the
//! file with Convert-VHD. One MBR partition holds the volume, so Windows and
//! Linux both see it, and the guest's udev rule finds it by its label.

use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

/// One thing to put on the disk.
#[derive(Debug, Clone)]
pub enum Item {
    /// The contents of a source directory, merged into `dest`.
    Tree { dest: String, src: PathBuf },
    /// One source file, written as `dest`.
    File { dest: String, src: PathBuf },
}

impl Item {
    /// `dest=src`, as the script passes it.
    pub fn parse(arg: &str, tree: bool) -> Result<Self> {
        let Some((dest, src)) = arg.split_once('=') else {
            bail!("expected DEST=SOURCE, got {arg}");
        };
        let dest = dest.trim_matches(['/', '\\']).replace('\\', "/");
        let src = PathBuf::from(src);
        Ok(if tree {
            Item::Tree { dest, src }
        } else {
            Item::File { dest, src }
        })
    }
}

const MIB: u64 = 1 << 20;
/// FAT32 needs at least 65525 clusters, or readers take it for FAT16.
const MIN_CLUSTERS: u64 = 65525;

/// Windows' default FAT32 cluster sizes.
fn cluster_for(size: u64) -> u64 {
    match size {
        s if s <= 8 << 30 => 4 << 10,
        s if s <= 16 << 30 => 8 << 10,
        s if s <= 32 << 30 => 16 << 10,
        _ => 32 << 10,
    }
}

/// Writes a fixed VHD holding a FAT32 volume with these items.
pub fn write(out: &Path, label: &str, items: &[Item]) -> Result<()> {
    let label = volume_label(label)?;
    let files = collect(items)?;
    let raw: u64 = files.iter().map(|(_, _, len)| len).sum();
    let cluster = cluster_for(raw);
    let data: u64 = files
        .iter()
        .map(|(_, _, len)| len.div_ceil(cluster) * cluster)
        .sum();
    // Room for directories, the FATs and a margin.
    let size = (data + data / 20 + 128 * MIB)
        .max(2 * MIN_CLUSTERS * cluster)
        .div_ceil(MIB)
        * MIB;
    let mut disk = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(out)
        .with_context(|| format!("creating {}", out.display()))?;
    disk.set_len(START + size)?;
    fatfs::format_volume(
        Part::new(&mut disk, size),
        fatfs::FormatVolumeOptions::new()
            .fat_type(fatfs::FatType::Fat32)
            .bytes_per_cluster(cluster as u32)
            .total_sectors((size / 512) as u32)
            .volume_label(label),
    )
    .context("making the FAT32 file system")?;
    // fatfs writes 0 hidden sectors; Windows reads this field as the
    // volume's offset on the disk. In the boot sector and its FAT32 backup.
    for sector in [0, 6] {
        disk.seek(SeekFrom::Start(START + sector * 512 + 0x1C))?;
        disk.write_all(&((START / 512) as u32).to_le_bytes())?;
    }
    {
        let fs = fatfs::FileSystem::new(Part::new(&mut disk, size), fatfs::FsOptions::new())
            .context("opening the new file system")?;
        {
            let root = fs.root_dir();
            for (dest, src, _) in &files {
                let (dir, name) = match dest.rsplit_once('/') {
                    Some((dir, name)) => (Some(dir), name),
                    None => (None, dest.as_str()),
                };
                let parent = match dir {
                    Some(dir) => make_dirs(&root, dir)?,
                    None => root.clone(),
                };
                let mut target = parent
                    .create_file(name)
                    .with_context(|| format!("creating {dest} on the transfer disk"))?;
                target.truncate()?;
                let mut source =
                    File::open(src).with_context(|| format!("reading {}", src.display()))?;
                io::copy(&mut source, &mut target).with_context(|| format!("writing {dest}"))?;
                target.flush()?;
            }
        }
        fs.unmount().context("closing the file system")?;
    }
    disk.seek(SeekFrom::Start(0))?;
    disk.write_all(&mbr(size))?;
    disk.seek(SeekFrom::End(0))?;
    disk.write_all(&footer(START + size, unix_now()))?;
    disk.sync_all()?;
    Ok(())
}

fn volume_label(label: &str) -> Result<[u8; 11]> {
    ensure!(
        label.len() <= 11
            && label
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
        "the volume label must be up to 11 capital letters or digits"
    );
    let mut out = [b' '; 11];
    out[..label.len()].copy_from_slice(label.as_bytes());
    Ok(out)
}

/// Every file to write: its path on the disk, its source and its length.
fn collect(items: &[Item]) -> Result<Vec<(String, PathBuf, u64)>> {
    let mut out = Vec::new();
    for item in items {
        match item {
            Item::File { dest, src } => {
                let len = fs::metadata(src)
                    .with_context(|| format!("reading {}", src.display()))?
                    .len();
                out.push((dest.clone(), src.clone(), len));
            }
            Item::Tree { dest, src } => walk(src, dest, &mut out)?,
        }
    }
    Ok(out)
}

fn walk(dir: &Path, dest: &str, out: &mut Vec<(String, PathBuf, u64)>) -> Result<()> {
    let mut entries = fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = if dest.is_empty() {
            name
        } else {
            format!("{dest}/{name}")
        };
        // Follows links, as Copy-Item did before.
        let meta = fs::metadata(entry.path())?;
        if meta.is_dir() {
            walk(&entry.path(), &path, out)?;
        } else if meta.is_file() {
            out.push((path, entry.path(), meta.len()));
        }
    }
    Ok(())
}

type Dir<'a, 'b> = fatfs::Dir<'a, Part<'b>>;

/// Where the partition starts: 1 MiB, as Windows aligns it.
const START: u64 = MIB;

/// The partition's bytes, seen from its start.
pub struct Part<'a> {
    disk: &'a mut File,
    len: u64,
    pos: u64,
}

impl<'a> Part<'a> {
    fn new(disk: &'a mut File, len: u64) -> Self {
        Part { disk, len, pos: 0 }
    }
}

impl io::Read for Part<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min((self.len - self.pos.min(self.len)) as usize);
        self.disk.seek(SeekFrom::Start(START + self.pos))?;
        let n = self.disk.read(&mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for Part<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min((self.len - self.pos.min(self.len)) as usize);
        if n == 0 && !buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "past the partition's end",
            ));
        }
        self.disk.seek(SeekFrom::Start(START + self.pos))?;
        let n = self.disk.write(&buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }
}

impl Seek for Part<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
        };
        self.pos = pos
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the start"))?;
        Ok(self.pos)
    }
}

/// A master boot record with one FAT32 (LBA) partition at [`START`].
fn mbr(size: u64) -> [u8; 512] {
    let mut m = [0u8; 512];
    // Disk signature: Windows wants one to mount the disk.
    m[440..444].copy_from_slice(&0x5741_4441u32.to_le_bytes());
    let e = &mut m[446..462];
    // CHS fields say "use LBA".
    e[1..4].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    e[4] = 0x0C;
    e[5..8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    e[8..12].copy_from_slice(&((START / 512) as u32).to_le_bytes());
    e[12..16].copy_from_slice(&((size / 512) as u32).to_le_bytes());
    m[510] = 0x55;
    m[511] = 0xAA;
    m
}

fn make_dirs<'a, 'b>(root: &Dir<'a, 'b>, path: &str) -> Result<Dir<'a, 'b>> {
    let mut dir = root.clone();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        dir = dir
            .create_dir(part)
            .with_context(|| format!("creating {path} on the transfer disk"))?;
    }
    Ok(dir)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The 512-byte footer that turns a raw image into a fixed VHD, from the
/// VHD specification.
fn footer(size: u64, unix_time: u64) -> [u8; 512] {
    let mut f = [0u8; 512];
    f[0..8].copy_from_slice(b"conectix");
    f[8..12].copy_from_slice(&2u32.to_be_bytes());
    f[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    f[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    // Seconds since 2000-01-01 UTC.
    let stamp = unix_time.saturating_sub(946_684_800) as u32;
    f[24..28].copy_from_slice(&stamp.to_be_bytes());
    f[28..32].copy_from_slice(b"wada");
    f[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    f[36..40].copy_from_slice(b"Wi2k");
    f[40..48].copy_from_slice(&size.to_be_bytes());
    f[48..56].copy_from_slice(&size.to_be_bytes());
    let (c, h, s) = geometry(size / 512);
    f[56..58].copy_from_slice(&c.to_be_bytes());
    f[58] = h;
    f[59] = s;
    f[60..64].copy_from_slice(&2u32.to_be_bytes());
    // A unique id from the size and time is enough: nothing compares it.
    f[68..76].copy_from_slice(&unix_time.to_be_bytes());
    f[76..84].copy_from_slice(&size.to_be_bytes());
    let sum = f.iter().fold(0u32, |a, &b| a.wrapping_add(u32::from(b)));
    f[64..68].copy_from_slice(&(!sum).to_be_bytes());
    f
}

/// Cylinders, heads and sectors per track, as the VHD specification
/// computes them.
fn geometry(sectors: u64) -> (u16, u8, u8) {
    let total = sectors.min(65535 * 16 * 255);
    let (spt, heads, cth);
    if total >= 65535 * 16 * 63 {
        spt = 255;
        heads = 16;
        cth = total / spt;
    } else {
        let mut s = 17;
        let mut c = total / s;
        let mut h = c.div_ceil(1024).max(4);
        if c >= h * 1024 || h > 16 {
            s = 31;
            h = 16;
            c = total / s;
        }
        if c >= h * 1024 {
            s = 63;
            h = 16;
            c = total / s;
        }
        spt = s;
        heads = h;
        cth = c;
    }
    ((cth / heads) as u16, heads as u8, spt as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn the_disk_holds_the_trees_and_files_under_its_label() {
        let tmp = tempfile::tempdir().unwrap();
        let libs = tmp.path().join("libs");
        fs::create_dir_all(libs.join("sub")).unwrap();
        fs::write(libs.join("libd3d12.so"), vec![7u8; 100_000]).unwrap();
        fs::write(libs.join("sub/nested.txt"), b"nested").unwrap();
        let driver = tmp.path().join("nv_dispig.inf_amd64_x");
        fs::create_dir_all(&driver).unwrap();
        fs::write(driver.join("libcuda.so.1.1"), b"cuda").unwrap();
        let host = tmp.path().join("host.txt");
        fs::write(&host, b"driver=nv_dispig.inf_amd64_x\n").unwrap();

        let out = tmp.path().join("t.vhd");
        let items = [
            Item::parse(&format!("lib={}", libs.display()), true).unwrap(),
            Item::parse(
                &format!("drivers/nv_dispig.inf_amd64_x={}", driver.display()),
                true,
            )
            .unwrap(),
            Item::parse(&format!("wada-host.txt={}", host.display()), false).unwrap(),
        ];
        write(&out, "WADAGPU", &items).unwrap();

        let mut disk = File::options().read(true).write(true).open(&out).unwrap();
        let len = disk.metadata().unwrap().len();
        assert_eq!((len - 512) % MIB, 0);
        let mut tail = [0u8; 512];
        disk.seek(SeekFrom::End(-512)).unwrap();
        disk.read_exact(&mut tail).unwrap();
        assert_eq!(&tail[..8], b"conectix");
        assert_eq!(
            u64::from_be_bytes(tail[48..56].try_into().unwrap()),
            len - 512
        );

        let mut mbr = [0u8; 512];
        disk.seek(SeekFrom::Start(0)).unwrap();
        disk.read_exact(&mut mbr).unwrap();
        assert_eq!((mbr[450], &mbr[510..]), (0x0C, &[0x55, 0xAA][..]));

        let size = len - 512 - START;
        let fs =
            fatfs::FileSystem::new(Part::new(&mut disk, size), fatfs::FsOptions::new()).unwrap();
        assert_eq!(fs.fat_type(), fatfs::FatType::Fat32);
        assert_eq!(fs.volume_label(), "WADAGPU");
        let read = |p: &str| {
            let mut v = Vec::new();
            fs.root_dir()
                .open_file(p)
                .unwrap()
                .read_to_end(&mut v)
                .unwrap();
            v
        };
        assert_eq!(read("lib/libd3d12.so"), vec![7u8; 100_000]);
        assert_eq!(read("lib/sub/nested.txt"), b"nested");
        assert_eq!(
            read("drivers/nv_dispig.inf_amd64_x/libcuda.so.1.1"),
            b"cuda"
        );
        assert_eq!(read("wada-host.txt"), b"driver=nv_dispig.inf_amd64_x\n");
    }

    #[test]
    fn the_footer_checksum_and_geometry_follow_the_specification() {
        let f = footer(4026531840, 1_800_000_000);
        let mut zeroed = f;
        zeroed[64..68].fill(0);
        let sum = zeroed
            .iter()
            .fold(0u32, |a, &b| a.wrapping_add(u32::from(b)));
        assert_eq!(u32::from_be_bytes(f[64..68].try_into().unwrap()), !sum);
        // 7864320 sectors: 16 heads, 63 sectors per track.
        assert_eq!(geometry(7_864_320), (7801, 16, 63));
        assert_eq!(geometry(2048), (30, 4, 17));
    }

    #[test]
    fn labels_must_fit_fat() {
        assert!(volume_label("WADAGPU").is_ok());
        assert!(volume_label("wadagpu").is_err());
        assert!(volume_label("TWELVECHARSX").is_err());
    }
}
