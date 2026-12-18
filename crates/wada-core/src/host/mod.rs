//! The running host: which disks it has and how it is using them.
//!
//! Everything platform-specific lives under this module.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::doctor::{HostInfo, HostOs, HostVirtualization};
use crate::gpt::COMMON_SECTOR_SIZES;
use crate::scan::{DiskScan, Scan, Source, scan_disk};

#[cfg(target_os = "linux")]
pub mod fdpass;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub mod qemu;
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub mod windows_virt;

// Used by the Windows scanner; built everywhere so Linux CI tests them too.
#[cfg_attr(not(windows), allow(dead_code))]
pub mod hyperv;
#[cfg_attr(not(windows), allow(dead_code))]
mod sector_reader;
#[cfg_attr(not(windows), allow(dead_code))]
pub mod vmware;
#[cfg_attr(not(windows), allow(dead_code))]
mod windows_admit;
#[cfg_attr(not(windows), allow(dead_code))]
mod windows_data;

pub fn current_os() -> HostOs {
    if cfg!(target_os = "linux") {
        HostOs::Linux
    } else if cfg!(windows) {
        HostOs::Windows
    } else {
        HostOs::Other
    }
}

/// Facts about this machine that the doctor checks.
pub fn host_info() -> HostInfo {
    HostInfo {
        os: current_os(),
        #[cfg(target_os = "linux")]
        virtualization: Some(HostVirtualization::Linux(linux::virtualization())),
        #[cfg(windows)]
        virtualization: Some(HostVirtualization::Windows(windows_virt::virtualization())),
        #[cfg(not(any(target_os = "linux", windows)))]
        virtualization: None,
    }
}

/// Scans every physical disk of this machine, read-only, and finds the
/// partition the running system lives on.
pub fn scan_host() -> Result<Scan, String> {
    #[cfg(target_os = "linux")]
    {
        linux::scan().map_err(|err| format!("could not list the disks: {err}"))
    }
    #[cfg(windows)]
    {
        windows::scan().map_err(|err| format!("could not list the disks: {err}"))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(
            "scanning this computer's disks is only built for Linux and Windows so far; \
             pass --image to scan a disk image"
                .to_owned(),
        )
    }
}

/// Scans disk image files as if they were disks.
pub fn scan_images(paths: &[PathBuf]) -> Scan {
    Scan {
        disks: paths.iter().map(|path| scan_image(path)).collect(),
        source: Source::Images,
    }
}

/// Scans a disk image file as if it were a disk. Nothing in it is in use.
pub fn scan_image(path: &Path) -> DiskScan {
    let display = path.display().to_string();
    match File::open(path) {
        Ok(mut file) => {
            let size = file.metadata().ok().map(|m| m.len());
            let mut scan = scan_disk(&mut file, display, &COMMON_SECTOR_SIZES);
            scan.size = size;
            scan
        }
        Err(err) => DiskScan::open_failed(display, &err),
    }
}
