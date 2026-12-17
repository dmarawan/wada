//! Reads a raw disk at any offset and length, through reads that are aligned to
//! whole sectors.
//!
//! Windows only lets a program read `\\.\PhysicalDriveN` in whole sectors, at
//! sector-aligned offsets, into sector-aligned memory. The scanner reads 512
//! bytes here and 64 KiB there at arbitrary offsets, so this adapter turns those
//! reads into aligned ones and keeps the last block it read.
//!
//! It only ever reads.

use std::io::{self, Read, Seek, SeekFrom};

/// How much to read from the disk at once. A filesystem probe is a little over
/// 64 KiB, so one read usually covers it.
const CHUNK: u64 = 128 * 1024;

/// Memory alignment for the read buffer. Covers 512-byte and 4 KiB sectors.
const MIN_ALIGN: u64 = 4096;

pub struct SectorReader<R> {
    inner: R,
    /// Reads from `inner` start at multiples of this and are multiples of it long.
    block: u64,
    /// The disk's size, when known. Reads stop there instead of failing past it.
    len: Option<u64>,
    pos: u64,
    /// Backing memory; the usable buffer starts at `data` and is aligned to `block`.
    mem: Vec<u8>,
    data: usize,
    /// Disk offset and length of what the buffer currently holds.
    cached_at: u64,
    cached_len: usize,
}

impl<R: Read + Seek> SectorReader<R> {
    /// `sector_size` is the disk's logical sector size, if known; `len` its size.
    pub fn new(inner: R, sector_size: Option<u64>, len: Option<u64>) -> SectorReader<R> {
        let block = match sector_size {
            Some(s) if s.is_power_of_two() => s.max(MIN_ALIGN),
            Some(s) if s > 0 => s,
            // Unknown: 4 KiB is a multiple of both common sector sizes.
            _ => MIN_ALIGN,
        };
        // A whole number of blocks, at least one.
        let chunk = CHUNK.div_ceil(block) * block;
        let chunk = usize::try_from(chunk).unwrap_or(usize::MAX / 2);
        let align = usize::try_from(block).unwrap_or(1);
        let mem = vec![0u8; chunk + align];
        let data = mem.as_ptr().align_offset(align).min(align);
        SectorReader {
            inner,
            block,
            len,
            pos: 0,
            mem,
            data,
            cached_at: 0,
            cached_len: 0,
        }
    }

    fn chunk_len(&self) -> usize {
        self.mem.len() - usize::try_from(self.block).unwrap_or(0)
    }

    /// Fills the buffer with the aligned chunk that contains `self.pos`.
    fn fill(&mut self) -> io::Result<()> {
        let start = self.pos - self.pos % self.block;
        let mut want = self.chunk_len() as u64;
        if let Some(len) = self.len {
            // Never ask for bytes past the end of the disk: Windows fails the
            // whole read instead of returning what there is.
            want = want.min(len.saturating_sub(start));
        }
        let want = usize::try_from(want).unwrap_or(0);

        self.cached_at = start;
        self.cached_len = 0;
        if want == 0 {
            return Ok(());
        }
        self.inner.seek(SeekFrom::Start(start))?;
        let buf = &mut self.mem[self.data..self.data + want];
        let mut filled = 0;
        while filled < want {
            match self.inner.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
        self.cached_len = filled;
        Ok(())
    }

    fn cached(&self) -> Option<&[u8]> {
        let end = self.cached_at + self.cached_len as u64;
        if self.pos >= self.cached_at && self.pos < end {
            let skip = usize::try_from(self.pos - self.cached_at).ok()?;
            Some(&self.mem[self.data + skip..self.data + self.cached_len])
        } else {
            None
        }
    }
}

impl<R: Read + Seek> Read for SectorReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.len.is_some_and(|len| self.pos >= len) {
            return Ok(0);
        }
        if self.cached().is_none() {
            self.fill()?;
        }
        let Some(available) = self.cached() else {
            return Ok(0); // end of the disk
        };
        let n = available.len().min(out.len());
        out[..n].copy_from_slice(&available[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for SectorReader<R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
            SeekFrom::End(delta) => match self.len {
                Some(len) => len.checked_add_signed(delta),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "the disk's size is not known",
                    ));
                }
            },
        };
        let Some(target) = target else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before the start of the disk",
            ));
        };
        self.pos = target;
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// Fails any read that is not sector-aligned, the way a Windows raw disk does.
    struct StrictDisk {
        data: Vec<u8>,
        sector: u64,
        pos: u64,
        reads: usize,
    }

    impl Read for StrictDisk {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if !self.pos.is_multiple_of(self.sector)
                || !(out.len() as u64).is_multiple_of(self.sector)
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "unaligned"));
            }
            if !(out.as_ptr() as u64).is_multiple_of(self.sector) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unaligned memory",
                ));
            }
            if self.pos + out.len() as u64 > self.data.len() as u64 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "past the end"));
            }
            self.reads += 1;
            let start = self.pos as usize;
            out.copy_from_slice(&self.data[start..start + out.len()]);
            self.pos += out.len() as u64;
            Ok(out.len())
        }
    }

    impl Seek for StrictDisk {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            let SeekFrom::Start(at) = to else {
                unreachable!("the adapter only seeks from the start");
            };
            self.pos = at;
            Ok(at)
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn strict(len: usize, sector: u64) -> StrictDisk {
        StrictDisk {
            data: pattern(len),
            sector,
            pos: 0,
            reads: 0,
        }
    }

    fn read_at<R: Read + Seek>(reader: &mut R, at: u64, len: usize) -> io::Result<Vec<u8>> {
        reader.seek(SeekFrom::Start(at))?;
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        Ok(buf)
    }

    #[test]
    fn unaligned_reads_become_aligned_ones() {
        let len = 1024 * 1024;
        let expected = pattern(len);
        for sector in [512, 4096] {
            let mut reader = SectorReader::new(strict(len, sector), Some(sector), Some(len as u64));
            for (at, n) in [
                (0, 512),
                (513, 7),
                (4000, 300),
                (200_000, 0x10048),
                (len - 3, 3),
            ] {
                let got = read_at(&mut reader, at as u64, n).unwrap();
                assert_eq!(got, expected[at..at + n], "sector {sector}, at {at}");
            }
        }
    }

    #[test]
    fn stops_at_the_end_of_the_disk() {
        // A size that is a multiple of the sector but not of the chunk.
        let len = 512 * 300;
        let mut reader = SectorReader::new(strict(len, 512), Some(512), Some(len as u64));
        let tail = read_at(&mut reader, len as u64 - 512, 512).unwrap();
        assert_eq!(tail, pattern(len)[len - 512..]);
        let err = read_at(&mut reader, len as u64 - 10, 20).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(reader.seek(SeekFrom::End(-512)).unwrap(), len as u64 - 512);
    }

    #[test]
    fn rereads_inside_the_buffer_hit_the_cache() {
        let len = 1024 * 1024;
        let mut reader = SectorReader::new(strict(len, 512), Some(512), Some(len as u64));
        read_at(&mut reader, 0, 512).unwrap();
        read_at(&mut reader, 512, 1024).unwrap();
        read_at(&mut reader, 100, 10).unwrap();
        assert_eq!(reader.inner.reads, 1);
    }

    #[test]
    fn works_on_a_plain_file_without_a_known_size() {
        let path = std::env::temp_dir().join(format!("wada-sector-{}.img", std::process::id()));
        let data = pattern(300_000);
        std::fs::write(&path, &data).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mut reader = SectorReader::new(file, None, None);
        let got = read_at(&mut reader, 299_990, 10).unwrap();
        assert_eq!(got, data[299_990..]);
        let got = read_at(&mut reader, 7, 70_000).unwrap();
        assert_eq!(got, data[7..70_007]);
        assert!(read_at(&mut reader, 299_995, 10).is_err());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn scan_disk_works_through_it() {
        use crate::gpt::COMMON_SECTOR_SIZES;
        use crate::guid::types;
        use crate::probe::Filesystem;
        use crate::scan::scan_disk;
        use crate::testutil::{DiskImage, Part};

        for sector in [512u64, 4096] {
            let image = DiskImage::new(64 * 1024 * 1024, sector)
                .partition(Part::new(types::EFI_SYSTEM, 256, 511, "EFI").with_fs(Filesystem::Fat))
                .partition(
                    Part::new(types::LINUX_FILESYSTEM, 512, 4000, "arch")
                        .with_fs(Filesystem::Btrfs),
                )
                .build();
            let len = image.len() as u64;
            let disk = StrictDisk {
                data: image.clone(),
                sector,
                pos: 0,
                reads: 0,
            };
            let mut reader = SectorReader::new(disk, Some(sector), Some(len));
            let via_adapter = scan_disk(&mut reader, "d".into(), &[sector]);
            let direct = scan_disk(&mut Cursor::new(image), "d".into(), &COMMON_SECTOR_SIZES);
            assert_eq!(via_adapter.partitions.len(), 2);
            for (a, b) in via_adapter.partitions.iter().zip(&direct.partitions) {
                assert_eq!(a.filesystem, b.filesystem);
                assert_eq!(a.offset, b.offset);
            }
            assert_eq!(via_adapter.partitions[1].filesystem, Filesystem::Btrfs);
        }
    }
}
