//! Fixed newstyle with GO for the default export (NBD protocol, option haggling).
use anyhow::{Result, bail, ensure};
use std::io::{Read, Write};

#[derive(Debug, PartialEq)]
pub struct Export {
    pub bytes: u64,
    pub block: u32,
    pub flags: u16,
}

fn read<const N: usize>(stream: &mut impl Read) -> Result<[u8; N]> {
    let mut buf = [0; N];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

// Exact reads only. The next byte after ACK belongs to the kernel.
pub fn negotiate(stream: &mut (impl Read + Write)) -> Result<Export> {
    ensure!(
        &read::<16>(stream)? == b"NBDMAGICIHAVEOPT",
        "invalid NBD greeting"
    );
    let flags = u16::from_be_bytes(read(stream)?);
    ensure!(flags & 1 != 0, "fixed newstyle required");
    let mut request = u32::from(flags & 3).to_be_bytes().to_vec();
    request.extend(b"IHAVEOPT");
    request.extend(7u32.to_be_bytes()); // NBD_OPT_GO
    request.extend(10u32.to_be_bytes());
    request.extend([0, 0, 0, 0, 0, 2, 0, 0, 0, 3]); // empty name, INFO_EXPORT and INFO_BLOCK_SIZE
    stream.write_all(&request)?;
    stream.flush()?;

    let mut export = None;
    let mut block = None;
    // Exactly two information replies, in either order, followed by ACK.
    for _ in 0..3 {
        ensure!(
            u64::from_be_bytes(read(stream)?) == 0x3e889045565a9
                && u32::from_be_bytes(read(stream)?) == 7,
            "invalid NBD GO reply"
        );
        let code = u32::from_be_bytes(read(stream)?);
        let len = u32::from_be_bytes(read(stream)?);
        match (code, len) {
            (1, 0) => {
                let (Some((bytes, flags)), Some(block)) = (export, block) else {
                    bail!("incomplete NBD export information")
                };
                ensure!(
                    bytes > 0 && bytes <= i64::MAX as u64 && bytes % u64::from(block) == 0,
                    "invalid NBD size"
                );
                return Ok(Export {
                    bytes,
                    block,
                    flags,
                });
            }
            (3, 12) if export.is_none() => {
                ensure!(
                    u16::from_be_bytes(read(stream)?) == 0,
                    "expected NBD_INFO_EXPORT"
                );
                let size = u64::from_be_bytes(read(stream)?);
                let flags = u16::from_be_bytes(read(stream)?);
                // Never enable commands that the Wada server doesn't implement.
                ensure!(
                    flags & 1 != 0 && (flags & 2 != 0 || flags & 4 != 0),
                    "writable NBD needs FLUSH"
                );
                export = Some((size, flags & 7));
            }
            (3, 14) if block.is_none() => {
                ensure!(
                    u16::from_be_bytes(read(stream)?) == 3,
                    "expected NBD_INFO_BLOCK_SIZE"
                );
                let min = u32::from_be_bytes(read(stream)?);
                let preferred = u32::from_be_bytes(read(stream)?);
                let max = u32::from_be_bytes(read(stream)?);
                // Preferred is a transfer hint. The server's minimum of one byte means
                // a 512-byte Linux logical sector, even with a 4 KiB preference.
                // Linux NBD can issue up to 65536 sectors per request.
                ensure!(
                    min.is_power_of_two()
                        && min <= 4096
                        && preferred.is_power_of_two()
                        && preferred >= min
                        && preferred <= max
                        && max >= 32 << 20,
                    "unsupported NBD block limits"
                );
                block = Some(min.max(512));
            }
            _ => bail!("unexpected NBD GO reply {code:#x} of length {len}"),
        }
    }
    bail!("missing NBD GO acknowledgement")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct Wire {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Wire {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn wire(min: u32) -> Wire {
        let mut bytes = b"NBDMAGICIHAVEOPT\0\x03".to_vec();
        let mut sizes = vec![0, 3];
        for n in [min, 4096, 32 << 20] {
            sizes.extend(n.to_be_bytes());
        }
        let mut export = vec![0, 0];
        export.extend((8u64 << 30).to_be_bytes());
        export.extend([0, 5]);
        for (code, data) in [(3u32, sizes), (3, export), (1, vec![])] {
            bytes.extend(0x3e889045565a9u64.to_be_bytes());
            bytes.extend(7u32.to_be_bytes());
            bytes.extend(code.to_be_bytes());
            bytes.extend((data.len() as u32).to_be_bytes());
            bytes.extend(data);
        }
        Wire {
            input: io::Cursor::new(bytes),
            output: vec![],
        }
    }
    #[test]
    fn accepts_reordered_info_and_honors_minimum() {
        for (min, block) in [(1, 512), (512, 512), (4096, 4096)] {
            let mut w = wire(min);
            assert_eq!(
                negotiate(&mut w).unwrap(),
                Export {
                    bytes: 8 << 30,
                    block,
                    flags: 5
                }
            );
            assert_eq!(
                w.output,
                b"\0\0\0\x03IHAVEOPT\0\0\0\x07\0\0\0\x0a\0\0\0\0\0\x02\0\0\0\x03"
            );
        }
    }
    #[test]
    fn rejects_missing_ack_impossible_limits_and_untrusted_lengths() {
        let mut w = wire(1);
        w.input.get_mut().pop();
        assert!(negotiate(&mut w).is_err());
        assert!(negotiate(&mut wire(0)).is_err());
        let mut w = wire(1);
        w.input.get_mut()[34..38].fill(0xff);
        assert!(negotiate(&mut w).is_err());
    }
}
