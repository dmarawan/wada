//! Hyper-V sockets on the host: the guest's vsock connection to
//! host CID 2 arrives here. The listener takes connections from one VM
//! only, so no other VM or container on this PC reaches the disk.

use std::io::{self, Read, Write};
use std::mem::size_of;
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::Networking::WinSock::{
    AF_HYPERV, FIONBIO, INVALID_SOCKET, POLLRDNORM, POLLWRNORM, SOCK_STREAM, SOCKADDR, SOCKET,
    WSADATA, WSAGetLastError, WSAPOLL_EVENT_FLAGS, WSAPOLLFD, WSAPoll, WSAStartup, accept, bind,
    closesocket, ioctlsocket, listen, recv, send, socket,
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

impl Socket {
    // Winsock handles are inheritable by default, and Wada starts vmconnect
    // and the display window after it listens: a window left open from an
    // earlier session kept the port bound (error 10048 on the next start).
    fn own(s: SOCKET) -> io::Result<Socket> {
        if s == INVALID_SOCKET {
            return Err(last_error());
        }
        let socket = Socket(s);
        // SAFETY: `s` is an open socket, which is a kernel handle.
        if unsafe { SetHandleInformation(s as HANDLE, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open socket, closed only here.
        unsafe { closesocket(self.0) };
    }
}

pub struct Listener {
    socket: Socket,
    vm: GUID,
}

impl Listener {
    /// Listens for `service` and takes connections from the VM `vm` only.
    // Windows refuses to bind to a VM's id while that VM is off (error
    // 10049), and the VM must not boot before Wada listens. So bind to every
    // VM and turn away any connection that is not from `vm`.
    pub fn bind(vm: Guid, service: Guid) -> io::Result<Listener> {
        startup()?;
        // SAFETY: plain arguments.
        let socket = Socket::own(unsafe {
            socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW as i32)
        })?;
        let addr = SOCKADDR_HV {
            Family: AF_HYPERV,
            Reserved: 0,
            // HV_GUID_WILDCARD.
            VmId: to_guid(Guid::from_fields(0, 0, 0, [0; 8])),
            ServiceId: to_guid(service),
        };
        // SAFETY: `addr` is a SOCKADDR_HV of the given length, alive for the call.
        let bound = unsafe {
            bind(
                socket.0,
                ptr::from_ref(&addr).cast::<SOCKADDR>(),
                size_of::<SOCKADDR_HV>() as i32,
            )
        };
        // SAFETY: `socket.0` is an open, bound socket.
        if bound != 0 || unsafe { listen(socket.0, 1) } != 0 {
            return Err(last_error());
        }
        Ok(Listener {
            socket,
            vm: to_guid(vm),
        })
    }

    /// Waits for the next connection from the VM.
    pub fn accept(&self) -> io::Result<Stream> {
        loop {
            // SAFETY: an all-zero SOCKADDR_HV is valid; accept fills it in.
            let mut peer: SOCKADDR_HV = unsafe { std::mem::zeroed() };
            let mut len = size_of::<SOCKADDR_HV>() as i32;
            // SAFETY: `peer` is valid for writes of `len` bytes.
            let s = unsafe {
                accept(
                    self.socket.0,
                    ptr::from_mut(&mut peer).cast::<SOCKADDR>(),
                    &mut len,
                )
            };
            let stream = Stream(Socket::own(s)?);
            if same_guid(&peer.VmId, &self.vm) {
                return Ok(stream);
            }
            eprintln!(
                "note: turned away a disk connection from another VM ({})",
                guid_text(&peer.VmId)
            );
        }
    }
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

fn guid_text(g: &GUID) -> String {
    let d = g.data4;
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

pub struct Stream(Socket);

impl Stream {
    /// Opt in on an accepted connection only. The listener and the
    /// blocking disk server retain their original socket semantics.
    pub fn set_nonblocking(&self, enabled: bool) -> io::Result<()> {
        let mut value = u32::from(enabled);
        // SAFETY: This stream owns the socket and the flag lives through the call.
        if unsafe { ioctlsocket(self.0.0, FIONBIO, &mut value) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    pub fn writable(&self, timeout_ms: i32) -> io::Result<bool> {
        self.poll(POLLWRNORM, timeout_ms)
    }

    /// Wait up to `timeout_ms` for data or a hangup, so one thread can
    /// read a stream and still do other work while the peer is quiet.
    pub fn readable(&self, timeout_ms: i32) -> io::Result<bool> {
        self.poll(POLLRDNORM, timeout_ms)
    }

    fn poll(&self, events: WSAPOLL_EVENT_FLAGS, timeout_ms: i32) -> io::Result<bool> {
        let mut entry = WSAPOLLFD {
            fd: self.0.0,
            events,
            revents: 0,
        };
        // SAFETY: one valid, writable poll entry for an open socket.
        match unsafe { WSAPoll(&mut entry, 1, timeout_ms) } {
            n if n < 0 => Err(last_error()),
            n => Ok(n > 0),
        }
    }
}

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
    fn a_peer_is_known_by_its_vm_id() {
        let vm = to_guid(Guid::from_fields(
            0x0d3a_2b1c,
            0,
            0x4000,
            [0x80, 0, 0, 0, 0, 0, 0, 1],
        ));
        let other = to_guid(Guid::from_fields(
            0x0d3a_2b1c,
            0,
            0x4000,
            [0x80, 0, 0, 0, 0, 0, 0, 2],
        ));
        assert!(same_guid(&vm, &vm));
        assert!(!same_guid(&vm, &other));
        assert_eq!(guid_text(&vm), "0d3a2b1c-0000-4000-8000-000000000001");
    }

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
