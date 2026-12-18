//! Hyper-V sockets on the host: the guest's vsock connection to
//! host CID 2 arrives here. The listener is bound to one VM, so no other
//! VM or container on this PC can connect.

use std::io::{self, Read, Write};
use std::mem::size_of;
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Networking::WinSock::{
    AF_HYPERV, INVALID_SOCKET, SOCK_STREAM, SOCKADDR, SOCKET, WSADATA, WSAGetLastError, WSAStartup,
    accept, bind, closesocket, listen, recv, send, socket,
};
use windows_sys::Win32::System::Hypervisor::{HV_PROTOCOL_RAW, SOCKADDR_HV};
use windows_sys::core::GUID;

use crate::guid::Guid;

fn startup() -> io::Result<()> {
    static DONE: OnceLock<i32> = OnceLock::new();
    let status = *DONE.get_or_init(|| {
        // SAFETY: an all-zero WSADATA is valid; WSAStartup fills it in.
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: `data` is valid for writes.
        unsafe { WSAStartup(0x0202, &mut data) }
    });
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    Ok(())
}

fn last_error() -> io::Error {
    // SAFETY: no arguments.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn to_guid(g: Guid) -> GUID {
    let b = g.as_bytes();
    GUID {
        data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        data2: u16::from_le_bytes([b[4], b[5]]),
        data3: u16::from_le_bytes([b[6], b[7]]),
        data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    }
}

struct Socket(SOCKET);

impl Drop for Socket {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open socket, closed only here.
        unsafe { closesocket(self.0) };
    }
}

pub struct Listener(Socket);

impl Listener {
    /// Listens for `service` from the VM `vm` only.
    pub fn bind(vm: Guid, service: Guid) -> io::Result<Listener> {
        startup()?;
        // SAFETY: plain arguments.
        let s = unsafe { socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW as i32) };
        if s == INVALID_SOCKET {
            return Err(last_error());
        }
        let s = Socket(s);
        let addr = SOCKADDR_HV {
            Family: AF_HYPERV,
            Reserved: 0,
            VmId: to_guid(vm),
            ServiceId: to_guid(service),
        };
        // SAFETY: `addr` is a SOCKADDR_HV of the given length, alive for the call.
        let bound = unsafe {
            bind(
                s.0,
                ptr::from_ref(&addr).cast::<SOCKADDR>(),
                size_of::<SOCKADDR_HV>() as i32,
            )
        };
        // SAFETY: `s.0` is an open, bound socket.
        if bound != 0 || unsafe { listen(s.0, 1) } != 0 {
            return Err(last_error());
        }
        Ok(Listener(s))
    }

    /// Waits for the next connection.
    pub fn accept(&self) -> io::Result<Stream> {
        // SAFETY: the address is not wanted, so both pointers are null.
        let s = unsafe { accept(self.0.0, ptr::null_mut(), ptr::null_mut()) };
        if s == INVALID_SOCKET {
            return Err(last_error());
        }
        Ok(Stream(Socket(s)))
    }
}

pub struct Stream(Socket);

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(i32::MAX as usize) as i32;
        // SAFETY: `buf` is valid for writes of `len` bytes.
        let n = unsafe { recv(self.0.0, buf.as_mut_ptr(), len, 0) };
        if n < 0 {
            return Err(last_error());
        }
        Ok(n as usize)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(i32::MAX as usize) as i32;
        // SAFETY: `buf` is valid for reads of `len` bytes.
        let n = unsafe { send(self.0.0, buf.as_ptr(), len, 0) };
        if n < 0 {
            return Err(last_error());
        }
        Ok(n as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_keep_their_text_form() {
        let g = to_guid(Guid::from_fields(
            0x0000_002a,
            0xfacb,
            0x11e6,
            [0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3],
        ));
        assert_eq!(
            (g.data1, g.data2, g.data3, g.data4),
            (
                0x2a,
                0xfacb,
                0x11e6,
                [0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3]
            )
        );
    }
}
