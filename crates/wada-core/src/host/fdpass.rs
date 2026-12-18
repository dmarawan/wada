//! Pass one open descriptor over a connected Unix stream socket
//! (SCM_RIGHTS). Used to hand a VM display connection from the service to
//! the desktop user without either side opening a path the other controls.
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const SPACE: usize = 64;

#[repr(C)]
union Control {
    buf: [u8; SPACE],
    _align: libc::cmsghdr,
}

/// Send `data` (at least one byte) with `fd` attached, in one message.
pub fn send(socket: &impl AsRawFd, data: &[u8], fd: RawFd) -> io::Result<()> {
    if data.is_empty() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut _,
        iov_len: data.len(),
    };
    let mut control = Control { buf: [0; SPACE] };
    // SAFETY: an all-zero msghdr is valid; every pointer set below outlives
    // the sendmsg call, and CMSG_* stay within the control buffer.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.buf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
        let n = libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != data.len() {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
    }
    Ok(())
}

/// Receive into `buf` and take ownership of at most one attached
/// descriptor, close-on-exec. Refuse a message carrying more than one, or
/// one whose control data was truncated, after closing whatever arrived.
pub fn recv(socket: &impl AsRawFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = Control { buf: [0; SPACE] };
    let mut fds = Vec::new();
    // SAFETY: as in `send`. Received descriptors are owned immediately so
    // that every early return closes them.
    let (n, flags) = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.buf.as_mut_ptr().cast();
        msg.msg_controllen = SPACE as _;
        let n = libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg);
                let len = (*cmsg).cmsg_len as usize - (data as usize - cmsg as usize);
                for i in 0..len / size_of::<RawFd>() {
                    let fd = std::ptr::read_unaligned(data.cast::<RawFd>().add(i));
                    fds.push(OwnedFd::from_raw_fd(fd));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        (n as usize, msg.msg_flags)
    };
    if flags & libc::MSG_CTRUNC != 0 || fds.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected descriptors",
        ));
    }
    Ok((n, fds.pop()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_descriptor_survives_the_trip() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut inner, outer) = UnixStream::pair().unwrap();
        send(&a, b"x", outer.as_raw_fd()).unwrap();
        drop(outer);
        let mut buf = [0; 4];
        let (n, fd) = recv(&b, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"x");
        let mut got = UnixStream::from(fd.unwrap());
        got.write_all(b"hello").unwrap();
        let mut text = [0; 5];
        inner.read_exact(&mut text).unwrap();
        assert_eq!(&text, b"hello");
    }

    #[test]
    fn plain_data_has_no_descriptor() {
        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(b"y").unwrap();
        let mut buf = [0; 4];
        let (n, fd) = recv(&b, &mut buf).unwrap();
        assert_eq!((n, fd.is_none()), (1, true));
        assert!(send(&a, b"", 0).is_err());
    }
}
