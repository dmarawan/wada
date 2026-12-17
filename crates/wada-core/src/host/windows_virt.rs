//! Windows host: whether the CPU's virtualization is usable, and whether
//! Windows Hypervisor Platform can run VMs.
//!
//! Only asks; creates no VM and changes nothing. Needs no administrator
//! rights. `doctor` decides what the answers mean, so that logic is tested on
//! Linux too.

use std::ffi::c_void;
use std::io;
use std::mem::{self, size_of};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_MOD_NOT_FOUND, FreeLibrary, HMODULE};
use windows_sys::Win32::System::Hypervisor::{
    WHV_CAPABILITY, WHV_CAPABILITY_CODE, WHvCapabilityCodeHypervisorPresent,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::{IsProcessorFeaturePresent, PF_VIRT_FIRMWARE_ENABLED};
use windows_sys::core::{BOOL, HRESULT};

use crate::doctor::{Whp, WindowsVirtualization};

pub fn virtualization() -> WindowsVirtualization {
    WindowsVirtualization {
        firmware_enabled: firmware_enabled(),
        hypervisor_present: hypervisor_present(),
        whp: whp(),
    }
}

fn firmware_enabled() -> bool {
    // SAFETY: takes a plain number and touches no memory of ours.
    unsafe { IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) != 0 }
}

#[cfg(target_arch = "x86_64")]
fn hypervisor_present() -> Option<bool> {
    // `__cpuid` is unsafe in older Rust releases and safe in newer ones.
    #[allow(unused_unsafe)]
    // SAFETY: every x86_64 processor has CPUID, and leaf 1 always exists.
    let leaf = unsafe { std::arch::x86_64::__cpuid(1) };
    // Intel and AMD reserve this bit for hypervisors to say they are there.
    Some(leaf.ecx & (1 << 31) != 0)
}

#[cfg(not(target_arch = "x86_64"))]
fn hypervisor_present() -> Option<bool> {
    None
}

/// `WHvGetCapability`, from WinHvPlatform.h.
type WhvGetCapability = unsafe extern "system" fn(
    code: WHV_CAPABILITY_CODE,
    buffer: *mut c_void,
    buffer_size: u32,
    written: *mut u32,
) -> HRESULT;

/// Asks Windows Hypervisor Platform whether it has a hypervisor to run VMs
/// on. The library is loaded at run time, so Wada still starts where the
/// feature is off.
fn whp() -> Whp {
    let name: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();
    // SAFETY: `name` is NUL-terminated; the file handle must be null; the
    // flag limits the search to System32, so no other copy can be loaded.
    let module =
        unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        let err = io::Error::last_os_error();
        return if err.raw_os_error() == Some(ERROR_MOD_NOT_FOUND as i32) {
            Whp::NotInstalled
        } else {
            Whp::Unknown {
                reason: format!("could not load WinHvPlatform.dll: {err}"),
            }
        };
    }
    let library = Library(module);

    // SAFETY: `library.0` is a loaded module; the name is NUL-terminated.
    let Some(proc) = (unsafe { GetProcAddress(library.0, c"WHvGetCapability".as_ptr().cast()) })
    else {
        return Whp::Unknown {
            reason: "WinHvPlatform.dll has no WHvGetCapability".to_owned(),
        };
    };
    // SAFETY: WinHvPlatform.dll exports WHvGetCapability with the signature
    // of `WhvGetCapability`; both are plain function pointers.
    let get_capability =
        unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, WhvGetCapability>(proc) };

    let mut capability = WHV_CAPABILITY::default();
    let mut written = 0u32;
    // SAFETY: `capability` is valid for writes of its size, which is what the
    // API expects for any capability code; `written` is a valid u32. The
    // library stays loaded until `library` drops, after this call.
    let result = unsafe {
        get_capability(
            WHvCapabilityCodeHypervisorPresent,
            ptr::from_mut(&mut capability).cast(),
            size_of::<WHV_CAPABILITY>() as u32,
            &mut written,
        )
    };
    if result < 0 {
        return Whp::Unknown {
            reason: format!("WHvGetCapability failed with error {result:#010x}"),
        };
    }
    if (written as usize) < size_of::<BOOL>() {
        return Whp::Unknown {
            reason: "WHvGetCapability returned no answer".to_owned(),
        };
    }
    // SAFETY: for this code the API writes the `HypervisorPresent` member,
    // and every bit pattern is a valid BOOL.
    if unsafe { capability.HypervisorPresent } != 0 {
        Whp::Available
    } else {
        Whp::NoHypervisor
    }
}

/// Unloads a library loaded with `LoadLibraryExW` when dropped.
struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from a successful LoadLibraryExW and is freed
        // only here; no function pointer from it outlives `self`.
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
