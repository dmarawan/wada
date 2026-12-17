//! Authenticate the kernel peer, never an identity from the request body.
use std::ffi::{CStr, c_char};
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::Consent;

#[link(name = "libsystemd.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn sd_pid_get_session(pid: i32, result: *mut *mut c_char) -> i32;
    fn sd_session_get_uid(session: *const c_char, uid: *mut u32) -> i32;
    fn sd_session_is_active(session: *const c_char) -> i32;
    fn sd_session_is_remote(session: *const c_char) -> i32;
    fn sd_session_get_seat(session: *const c_char, seat: *mut *mut c_char) -> i32;
}

struct OwnedString(*mut c_char);

impl Drop for OwnedString {
    fn drop(&mut self) {
        // SAFETY: sd-login returns malloc-allocated strings on success.
        unsafe { libc::free(self.0.cast()) }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    pub uid: u32,
    pub session: String,
    pub pid: i32,
    pub start_ticks: u64,
}

pub fn start_ticks(pid: i32) -> Result<u64> {
    // comm may contain spaces or ')' characters. Field 22 starts 19
    // tokens after the final closing parenthesis.
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    Ok(stat
        .rsplit_once(')')
        .context("process stat")?
        .1
        .split_whitespace()
        .nth(19)
        .context("start time")?
        .parse()?)
}

pub fn now() -> Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the kernel fills one valid timespec. Include suspend time.
    ensure!(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } == 0);
    Ok(time.tv_sec.try_into()?)
}

pub fn caller(socket: &UnixStream) -> Result<Caller> {
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: both output pointers and the connected socket are live.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut peer).cast(),
            &mut size,
        )
    };
    ensure!(
        result == 0 && size as usize == size_of::<libc::ucred>() && peer.pid > 0 && peer.uid != 0
    );
    let start = start_ticks(peer.pid)?;
    let mut session = std::ptr::null_mut();
    let mut seat = std::ptr::null_mut();
    let mut uid = 0;
    // SAFETY: sd-login writes into valid out pointers and the string from
    // sd_pid_get_session stays alive through all dependent calls.
    let session = unsafe {
        ensure!(
            sd_pid_get_session(peer.pid, &mut session) >= 0,
            "no login session"
        );
        let id = OwnedString(session);
        ensure!(sd_session_get_uid(id.0, &mut uid) >= 0 && uid == peer.uid);
        ensure!(sd_session_is_remote(id.0) == 0 && sd_session_is_active(id.0) > 0);
        ensure!(sd_session_get_seat(id.0, &mut seat) >= 0, "no local seat");
        let _seat = OwnedString(seat);
        CStr::from_ptr(id.0).to_str()?.to_owned()
    };
    ensure!(start_ticks(peer.pid)? == start);
    Ok(Caller {
        uid,
        session,
        pid: peer.pid,
        start_ticks: start,
    })
}

pub fn authorize(socket: &UnixStream, consent: &Consent) -> Result<()> {
    ensure!(caller(socket)? == consent.caller);
    let c = &consent.caller;
    // Include both start time and UID in the polkit subject. No shell,
    // cached grants, internal auth agent or caller-controlled option.
    let subject = format!("{},{},{}", c.pid, c.start_ticks, c.uid);
    let status = Command::new("/usr/bin/pkcheck")
        .env_clear()
        .args([
            "--action-id",
            "org.wada.firewall.launch",
            "--process",
            &subject,
            "--detail",
            "plan",
            &consent.digest()?,
            "--detail",
            "session",
            &c.session,
            "--detail",
            "expiry",
            &consent.expires.to_string(),
            "--allow-user-interaction",
        ])
        .status()?;
    ensure!(status.success(), "administrator authorization denied");
    ensure!(
        caller(socket)? == consent.caller,
        "caller changed during authorization"
    );
    Ok(())
}
