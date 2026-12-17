//! Reads through the same direct-I/O description retained for QEMU.
//! NTFS metadata accesses may be smaller than a logical block.
use super::*;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;

#[repr(align(4096))]
struct Block([u8; 4096]);

pub(super) struct View<'a> {
    pub file: &'a File,
    pub position: u64,
    pub sector: usize,
}

impl Seek for View<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let offset = match position {
            SeekFrom::Start(pos) => pos,
            SeekFrom::End(0) => self.file.seek(position)?,
            _ => return Err(io::ErrorKind::Unsupported.into()),
        };
        self.position = offset;
        Ok(offset)
    }
}

impl Read for View<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut block = Block([0; 4096]);
        let offset = (self.position % self.sector as u64) as usize;
        let start = self.position - offset as u64;
        let n = out.len().min(self.sector - offset);
        if self.file.read_at(&mut block.0[..self.sector], start)? != self.sector {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        out[..n].copy_from_slice(&block.0[offset..offset + n]);
        self.position = self
            .position
            .checked_add(n as u64)
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(n)
    }
}

/// Cross-check the buffered survey against direct I/O, both before loading
/// and under claim. Keep the exact slot-to-kernel-device binding.
pub(super) fn source(layout: &ValidatedLayout) -> Result<String> {
    let old = layout.kernel();
    let k = wada_core::host::linux::kernel_disk(&sys(old.device))?;
    ensure!(k.device == old.device && k.path == old.path && k.geometry == old.geometry);
    wada_core::firewall::check_extents(layout.table(), &k)?;
    for p in &old.partitions {
        ensure!(
            k.partitions
                .iter()
                .any(|n| n.number == p.number && n.device == p.device)
        );
    }
    let disk = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECT | libc::O_NOFOLLOW)
        .open(node(k.device)?)?;
    verify_fd(&disk, k.device)?;
    let mut source = View {
        file: &disk,
        position: 0,
        sector: k.geometry.logical.try_into()?,
    };
    ensure!(wada_core::gpt::strict::read(&mut source, k.geometry)? == *layout.table());
    survey::fingerprint(&mut source, &k)
}
