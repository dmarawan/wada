//! The PC firmware's boot entries, read through Windows (T50). Only reads:
//! Wada never writes a firmware variable. Reading them needs the
//! administrator's SeSystemEnvironmentPrivilege, which this enables for the
//! process alone.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ENVVAR_NOT_FOUND, ERROR_INVALID_FUNCTION, ERROR_NOT_ALL_ASSIGNED,
    GetLastError, HANDLE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::GetFirmwareEnvironmentVariableW;

use crate::efi_boot::{self, LoadOption};

/// The entries in the firmware's boot order. `None` when Windows booted
/// through legacy BIOS, or the firmware has no boot order.
pub fn boot_options() -> io::Result<Option<Vec<LoadOption>>> {
    enable_privilege()?;
    let Some(order) = read("BootOrder")? else {
        return Ok(None);
    };
    let mut options = Vec::new();
    for number in efi_boot::parse_boot_order(&order) {
        if let Some(data) = read(&efi_boot::boot_variable(number))?
            && let Some(option) = efi_boot::parse_load_option(&data)
        {
            options.push(option);
        }
    }
    Ok(Some(options))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn read(name: &str) -> io::Result<Option<Vec<u8>>> {
    let name = wide(name);
    let guid = wide(efi_boot::GLOBAL_VARIABLE);
    let mut buf = vec![0u8; 64 * 1024];
    // SAFETY: both strings are NUL-terminated; buf is valid for its length.
    let n = unsafe {
        GetFirmwareEnvironmentVariableW(
            name.as_ptr(),
            guid.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    if n == 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error().map(|e| e as u32) {
            // No such variable, or no UEFI at all (legacy BIOS boot).
            Some(ERROR_ENVVAR_NOT_FOUND | ERROR_INVALID_FUNCTION) => Ok(None),
            _ => Err(err),
        };
    }
    buf.truncate(n as usize);
    Ok(Some(buf))
}

fn enable_privilege() -> io::Result<()> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the pseudo-handle of this process; token receives a handle.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        let name = wide("SeSystemEnvironmentPrivilege");
        // SAFETY: name is NUL-terminated; luid is writable.
        if unsafe { LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: token is open with TOKEN_ADJUST_PRIVILEGES; privileges is
        // a valid TOKEN_PRIVILEGES; no previous state is asked for.
        if unsafe {
            AdjustTokenPrivileges(token, 0, &privileges, 0, ptr::null_mut(), ptr::null_mut())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: reads this thread's last error, set by the call above.
        if unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
            return Err(io::Error::other(
                "reading the firmware's boot entries needs an administrator",
            ));
        }
        Ok(())
    })();
    // SAFETY: token was opened above and is closed once.
    unsafe { CloseHandle(token) };
    result
}
