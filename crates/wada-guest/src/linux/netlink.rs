//! Linux generic netlink (linux/genetlink.h and linux/nbd-netlink.h).
//! CONNECT sets all parameters atomically. Never reconfigure a busy device.
use crate::protocol::Export;
use anyhow::{Result, bail, ensure};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{FromRawFd, RawFd},
};

const CTRL: u16 = 0x10;
const GET_FAMILY: u8 = 3;
const FAMILY_ID: u16 = 1;
const FAMILY_NAME: u16 = 2;
const CONNECT: u8 = 1;
const INDEX: u16 = 1;
const SIZE_BYTES: u16 = 2;
const BLOCK_BYTES: u16 = 3;
const SERVER_FLAGS: u16 = 5;
const NESTED: u16 = 1 << 15;
const SOCKETS: u16 = 7;
const SOCK_ITEM: u16 = 1;
const SOCK_FD: u16 = 1;

fn channel() -> io::Result<File> {
    // SAFETY: zero initializes the reserved padding, pid 0 (kernel) and
    // multicast groups. The File takes ownership only on socket success.
    unsafe {
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as _;
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_GENERIC,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = File::from_raw_fd(fd);
        if libc::connect(fd, (&raw const addr).cast(), size_of_val(&addr) as _) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
    let len = 4 + data.len();
    let mut a = (len as u16).to_ne_bytes().to_vec();
    a.extend(kind.to_ne_bytes());
    a.extend(data);
    a.resize(len.next_multiple_of(4), 0);
    a
}

fn exchange<const N: usize>(
    family: u16,
    cmd: u8,
    attributes: &[u8],
    wanted: u16,
) -> Result<[u8; N]> {
    let mut socket = channel()?;
    let mut message = ((20 + attributes.len()) as u32).to_ne_bytes().to_vec();
    message.extend(family.to_ne_bytes());
    message.extend(1u16.to_ne_bytes()); // NLM_F_REQUEST
    message.extend(1u32.to_ne_bytes()); // sequence, fresh socket per request
    message.extend(0u32.to_ne_bytes());
    message.extend([cmd, 1, 0, 0]);
    message.extend(attributes);
    ensure!(
        socket.write(&message)? == message.len(),
        "short netlink send"
    );

    let mut buf = [0u8; 8192];
    let n = socket.read(&mut buf)?;
    ensure!(n >= 20, "short netlink reply");
    let len = u32::from_ne_bytes(buf[..4].try_into()?) as usize;
    ensure!(
        (20..=n).contains(&len) && buf[8..12] == 1u32.to_ne_bytes(),
        "bad netlink header"
    );
    let ty = u16::from_ne_bytes(buf[4..6].try_into()?);
    if ty == libc::NLMSG_ERROR as u16 {
        let errno = i32::from_ne_bytes(buf[16..20].try_into()?);
        return Err(io::Error::from_raw_os_error(errno.saturating_neg()).into());
    }
    ensure!(ty == family, "unexpected netlink family");
    let mut attrs = &buf[20..len];
    while attrs.len() >= 4 {
        let len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        ensure!(
            len >= 4 && len.next_multiple_of(4) <= attrs.len(),
            "bad netlink attribute"
        );
        if u16::from_ne_bytes([attrs[2], attrs[3]]) == wanted {
            return Ok(attrs[4..len].try_into()?);
        }
        attrs = &attrs[len.next_multiple_of(4)..];
    }
    bail!("missing netlink attribute {wanted}")
}

pub fn attach(fd: RawFd, export: &Export) -> Result<()> {
    let family = u16::from_ne_bytes(exchange(
        CTRL,
        GET_FAMILY,
        &attr(FAMILY_NAME, b"nbd\0"),
        FAMILY_ID,
    )?);
    let socket = attr(SOCK_ITEM | NESTED, &attr(SOCK_FD, &fd.to_ne_bytes()));
    let config = [
        attr(INDEX, &0u32.to_ne_bytes()),
        attr(SIZE_BYTES, &export.bytes.to_ne_bytes()),
        attr(BLOCK_BYTES, &u64::from(export.block).to_ne_bytes()),
        attr(SERVER_FLAGS, &u64::from(export.flags).to_ne_bytes()),
        attr(SOCKETS | NESTED, &socket),
    ]
    .concat();
    let index = u32::from_ne_bytes(exchange(family, CONNECT, &config, INDEX)?);
    ensure!(index == 0, "unexpected NBD device {index}");
    Ok(())
}
