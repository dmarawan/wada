//! Windows host: disks from `\\.\PhysicalDriveN`, usage from the volumes
//! Windows has.
//!
//! Disks are opened for reading only (`GENERIC_READ`), never for writing. Disk
//! and volume queries use handles opened with no access rights at all, which
//! is enough for the IOCTLs used here.
//!
//! The logic that does not need Windows lives in `windows_data.rs` and
//! `sector_reader.rs`, so it is tested on Linux too.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_NOT_READY,
    ERROR_NOT_SUPPORTED, HANDLE, INVALID_HANDLE_VALUE, MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_READ, FILE_SHARE_WRITE, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, GetVolumePathNamesForVolumeNameW,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    DISK_EXTENT, DISK_GEOMETRY, DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR,
    STORAGE_PROPERTY_QUERY, StorageDeviceProperty, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

use super::sector_reader::SectorReader;
use super::windows_data::{
    self as data, Volume, apply_volumes, from_wide, locate_volume, parse_device_model,
    parse_disk_extents, parse_geometry, split_multi_sz,
};
use crate::gpt::COMMON_SECTOR_SIZES;
use crate::scan::{DiskScan, Scan, Source, scan_disk};

// The parsers in `windows_data` read these structures by byte offset. Make
// sure the offsets are the ones Windows uses.
const _: () = {
    assert!(offset_of!(DISK_GEOMETRY_EX, Geometry) == 0);
    assert!(offset_of!(DISK_GEOMETRY, BytesPerSector) == data::GEOMETRY_BYTES_PER_SECTOR);
    assert!(offset_of!(DISK_GEOMETRY_EX, DiskSize) == data::GEOMETRY_DISK_SIZE);
    assert!(offset_of!(VOLUME_DISK_EXTENTS, Extents) == data::EXTENTS_HEADER);
    assert!(size_of::<DISK_EXTENT>() == data::EXTENT_SIZE);
    assert!(offset_of!(DISK_EXTENT, DiskNumber) == 0);
    assert!(offset_of!(DISK_EXTENT, StartingOffset) == 8);
    assert!(offset_of!(DISK_EXTENT, ExtentLength) == 16);
    assert!(
        offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset) == data::DESCRIPTOR_VENDOR_OFFSET
    );
    assert!(
        offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset) == data::DESCRIPTOR_PRODUCT_OFFSET
    );
};

/// Disk numbers are tried from 0 up to this.
const MAX_DISKS: u32 = 64;
/// Disk numbers can have gaps (a USB disk was unplugged), so stop only after
/// this many missing in a row.
const MAX_MISSING_IN_A_ROW: u32 = 8;

/// Scans every physical disk, read-only, and finds the partition that holds
/// the running Windows (its `Windows` directory).
pub fn scan() -> io::Result<Scan> {
    // Without the volume list Wada cannot tell which partitions Windows is
    // using, and would call them free. Fail instead.
    let volumes = list_volumes()?;

    let mut disks = Vec::new();
    let mut missing = 0;
    for number in 0..MAX_DISKS {
        match scan_one(number, &volumes) {
            Some(scan) => {
                missing = 0;
                disks.push((number, scan));
            }
            None => {
                missing += 1;
                if missing >= MAX_MISSING_IN_A_ROW {
                    break;
                }
            }
        }
    }

    let running_system = windows_volume_name().ok().and_then(|name| {
        let volume = volumes
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(&name))?;
        let numbered: Vec<(u32, &DiskScan)> = disks.iter().map(|(n, d)| (*n, d)).collect();
        locate_volume(volume, &numbered)
    });

    Ok(Scan {
        disks: disks.into_iter().map(|(_, disk)| disk).collect(),
        source: Source::Host {
            running_system: running_system.into_iter().collect(),
            root: None,
        },
    })
}

/// Scans `\\.\PhysicalDrive{number}`. `None` when there is no such disk.
fn scan_one(number: u32, volumes: &[Volume]) -> Option<DiskScan> {
    let path = format!(r"\\.\PhysicalDrive{number}");

    // Size and model come from a handle with no access rights, so they show
    // even when reading the disk is refused.
    let (sector, size, model) = match open_device(&path, Access::QueryOnly) {
        Ok(device) => {
            let (sector, size) = query(&device, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None::<&()>, 512)
                .map(|bytes| parse_geometry(&bytes))
                .unwrap_or((None, None));
            (sector, size, device_model(&device))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => (None, None, None),
    };

    let mut scan = match open_device(&path, Access::Read) {
        Ok(file) => {
            let sizes = match sector {
                Some(s) => vec![s],
                None => COMMON_SECTOR_SIZES.to_vec(),
            };
            let mut reader = SectorReader::new(file, sector, size);
            scan_disk(&mut reader, path.clone(), &sizes)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        // `doctor` says to run as administrator when access was denied.
        Err(err) => DiskScan::open_failed(path.clone(), &err),
    };
    scan.size = size;
    scan.model = model;
    apply_volumes(&mut scan, number, volumes);
    Some(scan)
}

fn device_model(device: &File) -> Option<String> {
    let request = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    query(device, IOCTL_STORAGE_QUERY_PROPERTY, Some(&request), 4096)
        .ok()
        .and_then(|bytes| parse_device_model(&bytes))
}

/// Every volume Windows has, with where it lives on the disks.
fn list_volumes() -> io::Result<Vec<Volume>> {
    let mut name = [0u16; MAX_PATH as usize + 1];
    // SAFETY: `name` is valid for writes of `name.len()` UTF-16 units.
    let handle = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let search = VolumeSearch(handle);

    let mut volumes = Vec::new();
    loop {
        if let Some(volume) = describe_volume(from_wide(&name))? {
            volumes.push(volume);
        }
        // SAFETY: `search.0` is an open volume search; `name` as above.
        let more = unsafe { FindNextVolumeW(search.0, name.as_mut_ptr(), name.len() as u32) };
        if more == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                break;
            }
            return Err(err);
        }
    }
    Ok(volumes)
}

/// `name` is `\\?\Volume{GUID}\`. `None` for volumes that are not on a disk,
/// such as a DVD drive, or that went away while Wada was looking.
fn describe_volume(name: String) -> io::Result<Option<Volume>> {
    // Opening the volume itself needs the name without its trailing backslash.
    let device_path = name.trim_end_matches('\\');
    let device = match open_device(device_path, Access::QueryOnly) {
        Ok(device) => device,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(with_context(err, &name)),
    };
    let extents = match volume_extents(&device) {
        Ok(extents) => extents,
        Err(err)
            if [ERROR_INVALID_FUNCTION, ERROR_NOT_READY, ERROR_NOT_SUPPORTED]
                .iter()
                .any(|&code| err.raw_os_error() == Some(code as i32)) =>
        {
            // The volume has no disk extents (an optical drive, an empty card
            // reader, a RAM disk), so it cannot be on a partition Wada scans.
            return Ok(None);
        }
        Err(err) => return Err(with_context(err, &name)),
    };
    // If the mount paths cannot be read, the volume still counts as in use,
    // under its volume name.
    let mount_paths = mount_paths(&name).unwrap_or_default();
    Ok(Some(Volume {
        name,
        mount_paths,
        extents,
    }))
}

fn volume_extents(device: &File) -> io::Result<Vec<data::Extent>> {
    // Room for many extents first; volumes on more disks than that are rare,
    // and Windows says ERROR_MORE_DATA for them.
    let mut count: u32 = 32;
    loop {
        match query(
            device,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None::<&()>,
            data::disk_extents_len(count),
        ) {
            Ok(bytes) => return Ok(parse_disk_extents(&bytes)),
            Err(err) if err.raw_os_error() == Some(ERROR_MORE_DATA as i32) && count < 4096 => {
                count *= 8;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Drive letters and folders where the volume `name` (`\\?\Volume{GUID}\`) is
/// mounted, such as `C:\`.
fn mount_paths(name: &str) -> io::Result<Vec<String>> {
    let wide_name = to_wide(name);
    let mut len = MAX_PATH + 1;
    for _ in 0..4 {
        let mut buf = vec![0u16; len as usize];
        let mut needed = 0u32;
        // SAFETY: `wide_name` is NUL-terminated; `buf` is valid for writes of
        // `len` UTF-16 units; `needed` is a valid u32.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(wide_name.as_ptr(), buf.as_mut_ptr(), len, &mut needed)
        };
        if ok != 0 {
            return Ok(split_multi_sz(&buf));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
            return Err(err);
        }
        len = needed.max(len.saturating_mul(2));
    }
    Err(io::Error::other("the list of mount paths kept growing"))
}

/// `\\?\Volume{GUID}\` of the volume that holds the running Windows'
/// `Windows` directory.
pub fn windows_volume_name() -> io::Result<String> {
    let mut dir = vec![0u16; MAX_PATH as usize + 1];
    let mut done = false;
    for _ in 0..2 {
        // SAFETY: `dir` is valid for writes of `dir.len()` UTF-16 units.
        let n = unsafe { GetWindowsDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < dir.len() {
            // Success: `n` units, without the NUL that follows them.
            dir.truncate(n + 1);
            done = true;
            break;
        }
        // Too small: `n` is the size needed, NUL included.
        dir = vec![0u16; n + 1];
    }
    if !done {
        return Err(io::Error::other(
            "the Windows directory's path kept growing",
        ));
    }

    // The mount point is a prefix of the path, plus a backslash.
    let mut root = vec![0u16; dir.len() + 2];
    // SAFETY: `dir` is NUL-terminated; `root` is valid for writes of its length.
    let ok = unsafe { GetVolumePathNameW(dir.as_ptr(), root.as_mut_ptr(), root.len() as u32) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let root = to_wide(&from_wide(&root));

    // `\\?\Volume{GUID}\` is 49 units; Microsoft suggests a 50-unit buffer.
    let mut name = [0u16; MAX_PATH as usize + 1];
    // SAFETY: `root` is NUL-terminated; `name` is valid for writes of its length.
    let ok = unsafe {
        GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(from_wide(&name))
}

#[derive(Clone, Copy)]
enum Access {
    /// No access rights: enough for the query IOCTLs, and allowed without
    /// administrator rights.
    QueryOnly,
    /// `GENERIC_READ`. Never write.
    Read,
}

/// Opens a disk or volume. Others may keep reading and writing it: Wada must
/// not get in the way of the running system.
fn open_device(path: &str, access: Access) -> io::Result<File> {
    let mut options = OpenOptions::new();
    match access {
        Access::QueryOnly => options.access_mode(0),
        Access::Read => options.read(true),
    };
    options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    options.open(path)
}

/// Sends a query IOCTL and returns the bytes it wrote (at most `out_len`).
/// `input` is the IOCTL's input structure, when it takes one.
fn query<T>(device: &File, code: u32, input: Option<&T>, out_len: usize) -> io::Result<Vec<u8>> {
    // u64 words keep the output 8-byte aligned, as the structures need.
    let mut out = vec![0u64; out_len.div_ceil(8)];
    let out_bytes = u32::try_from(out.len() * 8)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "IOCTL buffer too large"))?;
    let (in_ptr, in_len) = match input {
        Some(value) => (ptr::from_ref(value).cast(), size_of::<T>() as u32),
        None => (ptr::null(), 0),
    };
    let mut returned = 0u32;
    // SAFETY: the handle is open for the lifetime of `device`; `in_ptr` points
    // to `in_len` readable bytes (or is null with length 0); `out` is valid for
    // writes of `out_bytes` bytes; the call is synchronous (no OVERLAPPED).
    let ok = unsafe {
        DeviceIoControl(
            device.as_raw_handle() as HANDLE,
            code,
            in_ptr,
            in_len,
            out.as_mut_ptr().cast(),
            out_bytes,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(out
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .take(returned as usize)
        .collect())
}

/// Closes a `FindFirstVolumeW` search when dropped.
struct VolumeSearch(HANDLE);

impl Drop for VolumeSearch {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from a successful FindFirstVolumeW and is
        // closed only here.
        unsafe {
            FindVolumeClose(self.0);
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn with_context(err: io::Error, volume: &str) -> io::Error {
    io::Error::new(err.kind(), format!("volume {volume}: {err}"))
}
