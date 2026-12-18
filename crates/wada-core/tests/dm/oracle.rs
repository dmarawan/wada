//! A fixture-specific byte model. No Wada parser, layout, row or device
//! numbers enter this module. All expectations use the original regular files.

use std::fs::{self, File};
use std::io;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

const MIB: usize = 1 << 20;
const ARRAY: usize = 128 * 128;

#[repr(align(4096))]
struct Aligned([u8; 65536]);

pub struct Oracle {
    sector: usize,
    source: Vec<u8>,
    private: Vec<u8>,
    esp: Range<usize>,
    msr: Range<usize>,
    windows: Range<usize>,
    complement: [u8; 32],
}

fn lba(bytes: &[u8], at: usize) -> Result<usize> {
    Ok(usize::try_from(u64::from_le_bytes(
        bytes[at..at + 8].try_into()?,
    ))?)
}

fn expect_eio(result: io::Result<usize>, offset: usize) -> Result<()> {
    ensure!(
        matches!(&result, Err(e) if e.raw_os_error() == Some(libc::EIO)),
        "expected EIO at byte {offset}, got {result:?}"
    );
    Ok(())
}

fn compare(file: &File, expected: &[u8], at: usize) -> Result<()> {
    let mut buf = Aligned([0; 65536]);
    for (i, chunk) in expected.chunks(buf.0.len()).enumerate() {
        let pos = at + i * buf.0.len();
        let data = &mut buf.0[..chunk.len()];
        file.read_exact_at(data, pos as u64)
            .with_context(|| format!("read at {pos}"))?;
        if data != chunk {
            let delta = data
                .iter()
                .zip(chunk)
                .position(|(a, b)| a != b)
                .context("difference")?;
            anyhow::bail!("unexpected byte at {}", pos + delta);
        }
    }
    Ok(())
}

impl Oracle {
    pub fn seed(path: &Path, sector: usize) -> Result<Self> {
        let mut source = fs::read(path)?;
        let header = &source[sector..2 * sector];
        ensure!(&header[..8] == b"EFI PART" && lba(header, 72)? == 2);
        ensure!(header[80..88] == [128, 0, 0, 0, 128, 0, 0, 0]);
        let entries = &source[2 * sector..2 * sector + ARRAY];
        let slot = |i: usize| -> Result<Range<usize>> {
            let start = lba(entries, i * 128 + 32)?;
            let last = lba(entries, i * 128 + 40)?;
            ensure!(start <= last && last < source.len() / sector);
            Ok(start * sector..(last + 1) * sector)
        };
        let (esp, msr, windows, host) = (slot(0)?, slot(1)?, slot(2)?, slot(3)?);
        ensure!(esp.start == MIB && esp.end == msr.start && msr.end == windows.start);
        ensure!(msr.len() == 16 * MIB && windows.len() == 400 * MIB && windows.end == host.start);
        ensure!(host.len() == 480 * MIB && host.end < source.len() - MIB);
        ensure!(
            u16::from_le_bytes(source[windows.start + 11..windows.start + 13].try_into()?) as usize
                == sector
        );

        // Keep the real GPTs, filesystem signatures and Btrfs superblocks
        // intact. The script places a 400 MiB filesystem in the host slot.
        let image = File::options().write(true).open(path)?;
        let end = source.len();
        for (range, value) in [
            (2 * sector + ARRAY..esp.start, 0x91),
            (esp.end - MIB..esp.end, 0x92),
            (host.start + MIB..host.start + 2 * MIB, 0x93),
            (host.start + 400 * MIB..host.end, 0x94),
            (host.end..end - sector - ARRAY, 0x95),
            (msr.clone(), 0x26),
        ] {
            source[range.clone()].fill(value);
            image.write_all_at(&source[range.clone()], range.start as u64)?;
        }
        image.sync_all()?;
        let mut private = vec![0x47; esp.len()];
        for (i, block) in private.chunks_exact_mut(sector).enumerate() {
            block[..8].copy_from_slice(&(i as u64).to_le_bytes());
        }
        let complement = Sha256::new()
            .chain_update(&source[..msr.start])
            .chain_update(&source[windows.end..])
            .finalize()
            .into();
        Ok(Self {
            sector,
            source,
            private,
            esp,
            msr,
            windows,
            complement,
        })
    }

    pub fn private(&self) -> &[u8] {
        &self.private
    }

    pub fn reads(&self, map: &File, primary: &[u8], backup: &[u8]) -> Result<()> {
        ensure!(primary.len() == MIB && backup.len() == MIB);
        let end = self.source.len() - MIB;
        let entries = 2 * self.sector;
        let view = &primary[entries..entries + ARRAY];
        ensure!(view[128..384] == self.source[entries + 128..entries + 384]);
        ensure!(view[384..].iter().all(|&b| b == 0));
        ensure!(view[32..48] == self.source[entries + 32..entries + 48]);
        ensure!(view[16..32] != self.source[entries + 16..entries + 32]);
        ensure!(backup[MIB - self.sector - ARRAY..MIB - self.sector] == *view);
        compare(map, primary, 0)?;
        compare(map, &self.private, self.esp.start)?;
        compare(
            map,
            &self.source[self.msr.start..self.windows.end],
            self.msr.start,
        )?;
        compare(map, backup, end)?;
        // A single error for a large read cannot prove every LBA is hidden.
        let mut buf = Aligned([0; 65536]);
        for pos in (self.windows.end..end).step_by(self.sector) {
            expect_eio(map.read_at(&mut buf.0[..self.sector], pos as u64), pos)?;
        }
        eprintln!(
            "checked all {} blocks, including {} individual hole errors",
            self.source.len() / self.sector,
            (end - self.windows.end) / self.sector
        );
        Ok(())
    }

    pub fn writes(&mut self, map: &File, image: &File) -> Result<()> {
        let l = self.sector;
        let d = self.source.len();
        let mut block = Aligned([0xad; 65536]);
        for pos in [
            0,
            l,
            2 * l,
            MIB - l,
            self.windows.end,
            d - MIB - l,
            d - MIB,
            d - l - ARRAY,
            d - l,
        ] {
            expect_eio(map.write_at(&block.0[..l], pos as u64), pos)?;
        }
        for (i, range) in [self.esp.clone(), self.msr.clone(), self.windows.clone()]
            .into_iter()
            .enumerate()
        {
            for (j, pos) in [range.start, range.start + range.len() / 2, range.end - l]
                .into_iter()
                .enumerate()
            {
                let bytes = &mut block.0[..l];
                bytes.fill(0xb0 + (3 * i + j) as u8);
                ensure!(
                    map.write_at(bytes, pos as u64)? == l,
                    "short write at {pos}"
                );
                if self.esp.contains(&pos) {
                    let offset = pos - self.esp.start;
                    self.private[offset..offset + l].copy_from_slice(bytes);
                } else {
                    self.source[pos..pos + l].copy_from_slice(bytes);
                }
                compare(map, bytes, pos)?;
            }
        }
        map.sync_all().context("whole-map flush")?;
        compare(image, &self.source, 0)?;

        // One system call straddles Windows and the error target. dm may
        // complete the writable prefix even when the request returns EIO.
        let pos = self.windows.end - l;
        block.0.fill(0xd3);
        let result = map.write_at(&block.0[..2 * l], pos as u64);
        if !matches!(result, Ok(n) if n == l) {
            expect_eio(result, pos)?;
        }
        map.sync_all().context("flush after split write")?;
        let mut actual = vec![0; l];
        image.read_exact_at(&mut actual, pos as u64)?;
        for (before, after) in self.source[pos..pos + l].iter_mut().zip(actual) {
            ensure!(after == *before || after == 0xd3);
            *before = after;
        }
        // No byte outside that prefix is allowed to differ.
        compare(image, &self.source, 0)
    }

    pub fn verify(&self, image: &File, private: &Path) -> Result<()> {
        let mut hash = Sha256::new();
        let mut buf = vec![0; MIB];
        for range in [0..self.msr.start, self.windows.end..self.source.len()] {
            for offset in range.clone().step_by(MIB) {
                let chunk = &mut buf[..MIB.min(range.end - offset)];
                image.read_exact_at(chunk, offset as u64)?;
                hash.update(chunk);
            }
        }
        ensure!(
            <[u8; 32]>::from(hash.finalize()) == self.complement,
            "source complement changed"
        );
        compare(image, &self.source[self.esp.clone()], self.esp.start)?;
        compare(image, &self.source, 0)?;
        compare(&File::open(private)?, &self.private, 0)?;
        eprintln!("verified SHA-256 of all non-guest bytes, source ESP and exact writable bytes");
        Ok(())
    }
}

// The QEMU tests supply a bootable FAT image in place of the patterned private
// file. Positions still come exclusively from the independent source GPT.
#[allow(dead_code, reason = "used by the service's claimed-device fixture")]
impl Oracle {
    pub fn boot_layout(&self) -> (usize, usize, usize) {
        (self.sector, self.source.len(), self.msr.start)
    }
    pub fn boot_image(&mut self, bytes: Vec<u8>) -> Result<()> {
        ensure!(self.esp.len() == bytes.len());
        self.private = bytes;
        Ok(())
    }
    pub fn flushed_records(&mut self) {
        let offset = self.private.len() - self.sector;
        self.private[offset..].fill(0x61);
        let a = self.msr.start + self.sector;
        self.source[a..a + self.sector].fill(0x62);
        let b = self.windows.start + 200 * MIB;
        self.source[b..b + self.sector].fill(0x63);
    }
}
