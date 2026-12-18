//! Single-connection, fixed-newstyle [NBD] server with one default export.
//! The caller supplies a trusted extent plan, backing store and transport.
//! No authentication or encryption is negotiated. Use a private channel and
//! set transport timeouts, including for draining rejected WRITE payloads.
//!
//! [NBD]: https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md

use std::io::{self, Read, Write};

use thiserror::Error;

/// Positional operations must transfer the full slice or report an error.
/// The caller owns the backing store and its lifetime and exclusivity.
pub trait Backing {
    fn read_at(&mut self, offset: u64, data: &mut [u8]) -> io::Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
}

#[derive(Debug)]
pub enum Source {
    Zero,
    /// Owned by the export. Changes never reach the backing store.
    Private(Vec<u8>),
    Disk {
        offset: u64,
        writable: bool,
    },
}

/// All positions and lengths are in bytes.
#[derive(Debug)]
pub struct Extent {
    pub start: u64,
    pub len: u64,
    pub source: Source,
}

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("extents must cover the nonempty export exactly once, in order")]
    Coverage,
    #[error("private buffer length does not match the extent at {0}")]
    PrivateLength(u64),
    #[error("backing range overflows at virtual offset {0}")]
    Overflow(u64),
    #[error("backing ranges overlap")]
    Alias,
}

#[derive(Debug)]
pub struct Export {
    size: u64,
    extents: Vec<Extent>,
}

impl Export {
    pub fn new(size: u64, extents: Vec<Extent>) -> Result<Self, PlanError> {
        let mut next = 0;
        let mut ranges = Vec::new();
        for e in &extents {
            if e.start != next || e.len == 0 {
                return Err(PlanError::Coverage);
            }
            next = next.checked_add(e.len).ok_or(PlanError::Coverage)?;
            match &e.source {
                Source::Private(data) if data.len() as u64 != e.len => {
                    return Err(PlanError::PrivateLength(e.start));
                }
                Source::Disk { offset, .. } => {
                    let end = offset
                        .checked_add(e.len)
                        .ok_or(PlanError::Overflow(e.start))?;
                    ranges.push((*offset, end));
                }
                _ => {}
            }
        }
        if size == 0 || next != size {
            return Err(PlanError::Coverage);
        }
        // A writable alias would bypass another extent's read-only policy.
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(PlanError::Alias);
        }
        Ok(Self { size, extents })
    }

    /// Serve until DISC or a transport/framing failure. Permission failures
    /// change nothing. An underlying I/O failure can leave a partial write.
    pub fn serve(
        &mut self,
        stream: &mut (impl Read + Write),
        disk: &mut impl Backing,
    ) -> io::Result<()> {
        negotiate(stream, self.size)?;
        loop {
            let request = Request::read(stream)?;
            // DISC has no reply, even when its other fields are invalid.
            if request.command == DISC {
                return Ok(());
            }
            let mut data = Vec::new();
            let result = match self.check(&request) {
                Err(errno) => {
                    // Even a rejected write carries bytes before the next header.
                    if request.command == WRITE {
                        drain(stream, request.len)?;
                    }
                    Err(errno)
                }
                Ok(()) if request.command == FLUSH => disk.flush().map_err(|_| EIO),
                Ok(()) => {
                    data.resize(request.len as usize, 0);
                    if request.command == WRITE {
                        stream.read_exact(&mut data)?;
                    }
                    self.transfer(disk, &request, &mut data).map_err(|_| EIO)
                }
            };
            stream.write_all(&0x67446698u32.to_be_bytes())?;
            stream.write_all(&result.err().unwrap_or(0).to_be_bytes())?;
            stream.write_all(&request.cookie)?;
            if result.is_ok() && request.command == READ {
                stream.write_all(&data)?;
            }
            stream.flush()?;
        }
    }

    fn check(&self, r: &Request) -> Result<(), u32> {
        if r.flags != 0 {
            return Err(EINVAL);
        }
        match r.command {
            FLUSH if r.offset == 0 && r.len == 0 => return Ok(()),
            READ | WRITE if (1..=MAX_REQUEST).contains(&r.len) => {}
            _ => return Err(EINVAL),
        }
        let end = r
            .offset
            .checked_add(u64::from(r.len))
            .filter(|&end| end <= self.size)
            .ok_or(if r.command == WRITE { EPERM } else { EINVAL })?;
        // Check every intersection before reading the payload or writing
        // even the first byte. Coverage and the end bound prove completeness.
        if r.command == WRITE
            && self.extents[self.first(r.offset)..]
                .iter()
                .take_while(|e| e.start < end)
                .any(|e| {
                    matches!(
                        e.source,
                        Source::Zero
                            | Source::Disk {
                                writable: false,
                                ..
                            }
                    )
                })
        {
            return Err(EPERM);
        }
        Ok(())
    }

    fn first(&self, offset: u64) -> usize {
        self.extents.partition_point(|e| e.start + e.len <= offset)
    }

    fn transfer(
        &mut self,
        disk: &mut impl Backing,
        r: &Request,
        mut data: &mut [u8],
    ) -> io::Result<()> {
        let first = self.first(r.offset);
        let mut pos = r.offset;
        for extent in &mut self.extents[first..] {
            let relative = pos - extent.start;
            let count = (extent.len - relative).min(data.len() as u64) as usize;
            let (part, tail) = data.split_at_mut(count);
            match (&mut extent.source, r.command) {
                (Source::Zero, READ) => part.fill(0),
                (Source::Private(bytes), cmd) => {
                    let start = relative as usize;
                    let local = &mut bytes[start..start + count];
                    if cmd == READ {
                        part.copy_from_slice(local);
                    } else {
                        local.copy_from_slice(part);
                    }
                }
                (Source::Disk { offset, .. }, READ) => disk.read_at(*offset + relative, part)?,
                (
                    Source::Disk {
                        offset,
                        writable: true,
                    },
                    WRITE,
                ) => disk.write_at(*offset + relative, part)?,
                _ => return Err(io::ErrorKind::PermissionDenied.into()),
            }
            data = tail;
            if data.is_empty() {
                return Ok(());
            }
            pos += count as u64;
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

const READ: u16 = 0;
const WRITE: u16 = 1;
const DISC: u16 = 2;
const FLUSH: u16 = 3;
const EPERM: u32 = 1;
const EIO: u32 = 5;
const EINVAL: u32 = 22;
const MAX_REQUEST: u32 = 32 << 20;

struct Request {
    flags: u16,
    command: u16,
    cookie: [u8; 8],
    offset: u64,
    len: u32,
}

impl Request {
    fn read(stream: &mut impl Read) -> io::Result<Self> {
        // Read the entire header at once, including for unbuffered sockets.
        let header: [u8; 28] = take(stream)?;
        let mut bytes = header.as_slice();
        // Without valid framing the length cannot be trusted, even to drain a WRITE.
        if u32::from_be_bytes(take(&mut bytes)?) != 0x25609513 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid NBD request magic",
            ));
        }
        Ok(Self {
            flags: u16::from_be_bytes(take(&mut bytes)?),
            command: u16::from_be_bytes(take(&mut bytes)?),
            cookie: take(&mut bytes)?,
            offset: u64::from_be_bytes(take(&mut bytes)?),
            len: u32::from_be_bytes(take(&mut bytes)?),
        })
    }
}

fn take<const N: usize>(stream: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn drain(stream: &mut impl Read, len: u32) -> io::Result<()> {
    let len = u64::from(len);
    if io::copy(&mut stream.take(len), &mut io::sink())? != len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

const FIXED: u32 = 1;
const NO_ZEROES: u32 = 2;
const EXPORT_NAME: u32 = 1;
const GO: u32 = 7;
const ACK: u32 = 1;
const INFO: u32 = 3;
const UNSUPPORTED: u32 = 0x80000001;
const INVALID: u32 = 0x80000003;
const UNKNOWN: u32 = 0x80000006;
const TOO_BIG: u32 = 0x80000009;
const INFO_EXPORT: u16 = 0;
const BLOCK_SIZE: u16 = 3;
const OPTIONS: &[u8; 8] = b"IHAVEOPT";

fn option_reply(stream: &mut impl Write, option: u32, code: u32, payload: &[u8]) -> io::Result<()> {
    stream.write_all(&0x3e889045565a9u64.to_be_bytes())?;
    stream.write_all(&option.to_be_bytes())?;
    stream.write_all(&code.to_be_bytes())?;
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(payload)
}

fn negotiate(stream: &mut (impl Read + Write), size: u64) -> io::Result<()> {
    stream.write_all(b"NBDMAGICIHAVEOPT")?;
    stream.write_all(&((FIXED | NO_ZEROES) as u16).to_be_bytes())?;
    stream.flush()?;
    let flags = u32::from_be_bytes(take(stream)?);
    if flags & !NO_ZEROES != FIXED {
        // There is no option to reply to until client flags are valid.
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid NBD client flags",
        ));
    }
    let mut export = size.to_be_bytes().to_vec();
    export.extend_from_slice(&5u16.to_be_bytes()); // HAS_FLAGS | SEND_FLUSH

    loop {
        let magic = take::<8>(stream)?;
        let option = u32::from_be_bytes(take(stream)?);
        let len = u32::from_be_bytes(take(stream)?);
        // GO carries a string (at most 4096 bytes) and a u16 count of u16 IDs.
        let error = if &magic != OPTIONS {
            Some(INVALID)
        } else if option == EXPORT_NAME {
            // EXPORT_NAME has no option error reply. Only the default export exists.
            if len != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown NBD export name",
                ));
            }
            stream.write_all(&export)?;
            if flags & NO_ZEROES == 0 {
                stream.write_all(&[0; 124])?;
            }
            return stream.flush();
        } else if option != GO {
            Some(UNSUPPORTED)
        } else if len > 6 + 4096 + 2 * u32::from(u16::MAX) {
            Some(TOO_BIG)
        } else {
            None
        };
        if let Some(code) = error {
            drain(stream, len)?;
            option_reply(stream, option, code, &[])?;
            stream.flush()?;
            continue;
        }

        let mut body = vec![0; len as usize];
        stream.read_exact(&mut body)?;
        match parse_go(&body) {
            Err(code) => {
                option_reply(stream, option, code, &[])?;
                stream.flush()?;
            }
            Ok(block_size) => {
                let mut info = INFO_EXPORT.to_be_bytes().to_vec();
                info.extend_from_slice(&export);
                option_reply(stream, GO, INFO, &info)?;
                if block_size {
                    let mut sizes = BLOCK_SIZE.to_be_bytes().to_vec();
                    for n in [1, 4096, MAX_REQUEST] {
                        sizes.extend_from_slice(&n.to_be_bytes());
                    }
                    option_reply(stream, GO, INFO, &sizes)?;
                }
                option_reply(stream, GO, ACK, &[])?;
                return stream.flush();
            }
        }
    }
}

fn parse_go(mut body: &[u8]) -> Result<bool, u32> {
    let name_len = u32::from_be_bytes(take(&mut body).map_err(|_| INVALID)?);
    if name_len > 4096 || name_len as usize > body.len() {
        return Err(INVALID);
    }
    body = &body[name_len as usize..];
    let count = u16::from_be_bytes(take(&mut body).map_err(|_| INVALID)?);
    if body.len() != usize::from(count) * 2 {
        return Err(INVALID);
    }
    if name_len != 0 {
        return Err(UNKNOWN);
    }
    Ok(body.as_chunks::<2>().0.contains(&BLOCK_SIZE.to_be_bytes()))
}
