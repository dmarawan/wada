//! Windows host: disks from `\\.\PhysicalDriveN`, usage from the volumes
//! Windows has.
//!
//! Disks are opened for reading only (`GENERIC_READ`), never for writing,
//! except by [`set_disk_offline`], which needs write access for the
//! attribute and writes no data. Disk and volume queries use handles opened
//! with no access rights at all, which is enough for the IOCTLs used here.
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
    ERROR_GEN_FAILURE, ERROR_INVALID_FUNCTION, ERROR_MORE_DATA, ERROR_NO_MORE_FILES,
    ERROR_NOT_READY, ERROR_NOT_SUPPORTED, HANDLE, INVALID_HANDLE_VALUE, MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_READ, FILE_SHARE_WRITE, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, GetVolumePathNamesForVolumeNameW,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, QueryDosDeviceW,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    DISK_ATTRIBUTE_OFFLINE, DISK_ATTRIBUTE_READ_ONLY, DISK_EXTENT, DISK_GEOMETRY, DISK_GEOMETRY_EX,
    FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, GET_DISK_ATTRIBUTES, IOCTL_DISK_GET_DISK_ATTRIBUTES,
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_SET_DISK_ATTRIBUTES, IOCTL_STORAGE_QUERY_PROPERTY,
    PropertyStandardQuery, SET_DISK_ATTRIBUTES, STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageAccessAlignmentProperty,
    StorageDeviceProperty, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

use super::sector_reader::SectorReader;
use super::windows_admit;
pub use super::windows_admit::{AdmitError, Lock, WholeDiskError};
use super::windows_data::{
    self as data, Volume, apply_volumes, from_wide, locate_volume, parse_device_model,
    parse_disk_extents, parse_geometry, parse_physical_sector, parse_serial, split_multi_sz,
};
use crate::firewall::vmdk;
use crate::gpt::strict::{self, Geometry};
use crate::gpt::{COMMON_SECTOR_SIZES, GptTable};
use crate::guid::Guid;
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
    assert!(
        offset_of!(STORAGE_DEVICE_DESCRIPTOR, SerialNumberOffset) == data::DESCRIPTOR_SERIAL_OFFSET
    );
    assert!(
        offset_of!(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, BytesPerPhysicalSector)
            == data::ALIGNMENT_PHYSICAL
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

// A disk shared with a Linux guest. See docs/design/windows-host-vmware.md.

/// How an enrollment names its disk. Drive numbers change between boots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskIdentity {
    pub disk_guid: Guid,
    pub bytes: u64,
    /// Compared when known. Virtual disks often have none.
    pub serial: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundDisk {
    pub number: u32,
    pub geometry: Geometry,
    pub table: GptTable,
    pub serial: Option<String>,
}

/// Holds a volume locked and dismounted. Windows refuses raw writes into a
/// mounted volume, and remounts it once this is dropped.
pub struct VolumeLock {
    _device: File,
    pub volume: String,
}

/// An admitted disk and the locks that must outlive the VM.
pub struct Admission {
    pub disk: FoundDisk,
    pub locks: Vec<VolumeLock>,
}

/// Reads `\\.\PhysicalDrive{number}`'s GPT strictly. `None` when there is no
/// such disk; an error when it cannot be read or has no valid GPT.
fn read_disk(number: u32) -> io::Result<Option<FoundDisk>> {
    let path = format!(r"\\.\PhysicalDrive{number}");
    let device = match open_device(&path, Access::QueryOnly) {
        Ok(device) => device,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let (logical, bytes) = parse_geometry(&query(
        &device,
        IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
        None::<&()>,
        512,
    )?);
    let (Some(logical), Some(bytes)) = (logical, bytes) else {
        return Err(io::Error::other("the disk reported no geometry"));
    };
    let property = |id| STORAGE_PROPERTY_QUERY {
        PropertyId: id,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    // Without a reported physical sector size, assume 4 KiB: a larger value
    // only makes the shared-sector check stricter.
    let physical = query(
        &device,
        IOCTL_STORAGE_QUERY_PROPERTY,
        Some(&property(StorageAccessAlignmentProperty)),
        64,
    )
    .ok()
    .and_then(|b| parse_physical_sector(&b))
    .unwrap_or(4096)
    .max(logical);
    let serial = query(
        &device,
        IOCTL_STORAGE_QUERY_PROPERTY,
        Some(&property(StorageDeviceProperty)),
        4096,
    )
    .ok()
    .and_then(|b| parse_serial(&b));
    let geometry = Geometry {
        bytes,
        logical,
        physical,
        alignment_offset: 0,
    };
    let file = open_device(&path, Access::Read)?;
    let mut reader = SectorReader::new(file, Some(logical), Some(bytes));
    let table = strict::read(&mut reader, geometry).map_err(io::Error::other)?;
    Ok(Some(FoundDisk {
        number,
        geometry,
        table,
        serial,
    }))
}

/// The one disk that matches `id`. Two matches (a cloned disk) are refused.
pub fn find_disk(id: &DiskIdentity) -> io::Result<FoundDisk> {
    let mut found: Vec<FoundDisk> = list_disks()
        .into_iter()
        .filter(|disk| {
            disk.table.disk_guid == id.disk_guid
                && disk.geometry.bytes == id.bytes
                && (id.serial.is_none() || disk.serial == id.serial)
        })
        .collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the enrolled disk is not attached, or its partition table changed",
        )),
        _ => Err(io::Error::other(
            "more than one disk has the enrolled disk's identity",
        )),
    }
}

/// The volumes of the running Windows and of its boot (system) partition.
pub fn system_volume_names(volumes: &[Volume]) -> io::Result<Vec<String>> {
    let mut names = vec![windows_volume_name()?];
    // HKLM\SYSTEM\Setup\SystemPartition names the boot partition's device,
    // such as \Device\HarddiskVolume1.
    let key = to_wide(r"SYSTEM\Setup");
    let value = to_wide("SystemPartition");
    let mut buf = vec![0u16; 512];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: key and value are NUL-terminated; buf is valid for len bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let system = from_wide(&buf);
    for v in volumes {
        // QueryDosDeviceW takes `Volume{GUID}`, without `\\?\` and the
        // trailing backslash.
        let short = v.name.trim_start_matches(r"\\?\").trim_end_matches('\\');
        let short = to_wide(short);
        let mut target = vec![0u16; 1024];
        // SAFETY: short is NUL-terminated; target is valid for its length.
        let n =
            unsafe { QueryDosDeviceW(short.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if n != 0 && from_wide(&target).eq_ignore_ascii_case(&system) {
            names.push(v.name.clone());
        }
    }
    if names.len() < 2 {
        return Err(io::Error::other(
            "could not find the volume of Windows' boot partition",
        ));
    }
    Ok(names)
}

/// Locks and dismounts `name` (`\\?\Volume{GUID}\`) for as long as the result
/// lives. Fails if anything has the volume open.
pub fn lock_volume(name: &str) -> io::Result<VolumeLock> {
    let device = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(name.trim_end_matches('\\'))
        .map_err(|e| with_context(e, name))?;
    query(&device, FSCTL_LOCK_VOLUME, None::<&()>, 0).map_err(|e| with_context(e, name))?;
    query(&device, FSCTL_DISMOUNT_VOLUME, None::<&()>, 0).map_err(|e| with_context(e, name))?;
    Ok(VolumeLock {
        _device: device,
        volume: name.to_owned(),
    })
}

/// IOCTL_VOLUME_IS_OFFLINE and IOCTL_VOLUME_ONLINE, from ntddvol.h.
const IOCTL_VOLUME_IS_OFFLINE: u32 = 0x0056_0010;
const IOCTL_VOLUME_ONLINE: u32 = 0x0056_C008;

/// Whether Windows has the volume `name` (`\\?\Volume{GUID}\`) offline.
/// Reads still reach an offline volume's sectors through the disk, but
/// Windows fails every write there with "The device is not ready", even
/// while VMware holds the volume's lock: a guest then boots and stalls on its
/// first write. Opening the volume for no data access neither mounts it nor
/// needs its lock.
pub fn volume_offline(name: &str) -> io::Result<bool> {
    let device = OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(name.trim_end_matches('\\'))
        .map_err(|e| with_context(e, name))?;
    match query(&device, IOCTL_VOLUME_IS_OFFLINE, None::<&()>, 0) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(ERROR_GEN_FAILURE as i32) => Ok(false),
        Err(e) => Err(with_context(e, name)),
    }
}

/// Brings the volume `name` back online: Windows' own state for it, which
/// changes nothing on the disk.
pub fn bring_online(name: &str) -> io::Result<()> {
    let device = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(name.trim_end_matches('\\'))
        .map_err(|e| with_context(e, name))?;
    query(&device, IOCTL_VOLUME_ONLINE, None::<&()>, 0).map_err(|e| with_context(e, name))?;
    Ok(())
}

/// Every disk with a GPT the strict reader accepts. Disks it refuses are
/// left out: Wada cannot share them.
pub fn list_disks() -> Vec<FoundDisk> {
    let mut found = Vec::new();
    let mut missing = 0;
    for number in 0..MAX_DISKS {
        match read_disk(number) {
            Ok(Some(disk)) => {
                missing = 0;
                found.push(disk);
            }
            Ok(None) => {
                missing += 1;
                if missing >= MAX_MISSING_IN_A_ROW {
                    break;
                }
            }
            Err(_) => missing = 0,
        }
    }
    found
}

/// Finds the enrolled disk and checks that a Linux guest may have the
/// approved partitions, changing nothing. Returns the disk and the volumes
/// that starting would lock.
pub fn check_disk(id: &DiskIdentity, approved: &[Guid]) -> io::Result<(FoundDisk, Vec<String>)> {
    let disk = find_disk(id)?;
    let volumes = list_volumes()?;
    let system = system_volume_names(&volumes)?;
    let plan = windows_admit::admit(disk.number, &disk.table, approved, &volumes, &system)
        .map_err(io::Error::other)?;
    Ok((disk, plan.into_iter().map(|l| l.volume).collect()))
}

/// Finds the enrolled disk, checks that a Linux guest may have the approved
/// partitions, and locks their volumes. The GPT is read again under the
/// locks and must not have changed.
pub fn admit_disk(id: &DiskIdentity, approved: &[Guid]) -> io::Result<Admission> {
    let (disk, volumes) = check_disk(id, approved)?;
    let locks = volumes
        .iter()
        .map(|v| lock_volume(v))
        .collect::<io::Result<Vec<_>>>()?;
    if !unchanged(&disk)? {
        return Err(io::Error::other(
            "the disk changed while Wada was locking its partitions",
        ));
    }
    Ok(Admission { disk, locks })
}

/// The disk's GPT metadata: its sectors before the first usable LBA and
/// after the last. VMware compares its copy of the partition table with
/// these and refuses to start if they differ.
pub fn read_metadata(disk: &FoundDisk) -> io::Result<(Vec<u8>, Vec<u8>)> {
    use std::io::{Read, Seek, SeekFrom};
    let sector = disk.geometry.logical;
    let sectors = disk.geometry.bytes / sector;
    let mut file = open_device(&format!(r"\\.\PhysicalDrive{}", disk.number), Access::Read)?;
    let mut read = |at: u64, n: u64| -> io::Result<Vec<u8>> {
        let mut buf = vec![0; (n * sector) as usize];
        file.seek(SeekFrom::Start(at * sector))?;
        file.read_exact(&mut buf)?;
        Ok(buf)
    };
    let lba1 = read(1, 1)?;
    let (head, tail) = vmdk::metadata_sectors(&lba1, sectors).map_err(io::Error::other)?;
    Ok((read(0, head)?, read(sectors - tail, tail)?))
}

/// Whether the disk still has the same number, size and GPT.
pub fn unchanged(disk: &FoundDisk) -> io::Result<bool> {
    Ok(read_disk(disk.number)?.as_ref() == Some(disk))
}

// A whole disk for Hyper-V. See docs/design/windows-host-hyperv.md.

/// Finds the enrolled disk and checks that Hyper-V may have all of it,
/// changing nothing. Returns the disk and its volumes, which must be locked
/// before it goes offline.
pub fn check_whole_disk(id: &DiskIdentity) -> io::Result<(FoundDisk, Vec<String>)> {
    let disk = find_disk(id)?;
    let volumes = list_volumes()?;
    let system = system_volume_names(&volumes)?;
    let lock =
        windows_admit::admit_whole(disk.number, &volumes, &system).map_err(io::Error::other)?;
    if disk_attributes(disk.number)? & DISK_ATTRIBUTE_READ_ONLY != 0 {
        return Err(io::Error::other(
            "Windows has this disk read-only; clear that in diskpart (attributes disk clear readonly) first",
        ));
    }
    Ok((disk, lock))
}

fn disk_attributes(number: u32) -> io::Result<u64> {
    let device = open_device(&format!(r"\\.\PhysicalDrive{number}"), Access::QueryOnly)?;
    let bytes = query(
        &device,
        IOCTL_DISK_GET_DISK_ATTRIBUTES,
        None::<&()>,
        size_of::<GET_DISK_ATTRIBUTES>(),
    )?;
    let at = offset_of!(GET_DISK_ATTRIBUTES, Attributes);
    bytes
        .get(at..at + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| io::Error::other("the disk reported no attributes"))
}

/// Whether Windows has disk `number` offline: no volumes, so nothing on
/// Windows' side can use it.
pub fn disk_offline(number: u32) -> io::Result<bool> {
    Ok(disk_attributes(number)? & DISK_ATTRIBUTE_OFFLINE != 0)
}

/// Takes disk `number` offline or brings it back online. Not persistent: if
/// Windows restarts first, the disk comes back online by itself. Changes
/// Windows' state for the disk, nothing on it. Its volumes must be locked
/// and dismounted before it goes offline.
pub fn set_disk_offline(number: u32, offline: bool) -> io::Result<()> {
    let device = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(format!(r"\\.\PhysicalDrive{number}"))?;
    let request = SET_DISK_ATTRIBUTES {
        Version: size_of::<SET_DISK_ATTRIBUTES>() as u32,
        Persist: 0,
        Reserved1: [0; 3],
        Attributes: if offline { DISK_ATTRIBUTE_OFFLINE } else { 0 },
        AttributesMask: DISK_ATTRIBUTE_OFFLINE,
        Reserved2: [0; 4],
    };
    query(&device, IOCTL_DISK_SET_DISK_ATTRIBUTES, Some(&request), 0)?;
    Ok(())
}

/// The disk as a Hyper-V guest's NBD export reads and writes it:
/// only at whole sectors, and only where the export allows. Opened for
/// writing, unlike every other disk handle here; the approved partitions'
/// volumes must stay locked and dismounted while it is used.
pub struct GuestDisk {
    file: File,
    sector: u64,
}

pub fn open_guest_disk(disk: &FoundDisk) -> io::Result<GuestDisk> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(format!(r"\\.\PhysicalDrive{}", disk.number))?;
    Ok(GuestDisk {
        file,
        sector: disk.geometry.logical,
    })
}

impl GuestDisk {
    fn check(&self, offset: u64, len: usize) -> io::Result<()> {
        if !offset.is_multiple_of(self.sector) || !(len as u64).is_multiple_of(self.sector) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the guest asked for part of a sector",
            ));
        }
        Ok(())
    }
}

impl crate::nbd::Backing for GuestDisk {
    fn read_at(&mut self, offset: u64, mut data: &mut [u8]) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        self.check(offset, data.len())?;
        let mut at = offset;
        while !data.is_empty() {
            let n = self.file.seek_read(data, at)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            at += n as u64;
            data = &mut data[n..];
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, mut data: &[u8]) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        self.check(offset, data.len())?;
        let mut at = offset;
        while !data.is_empty() {
            let n = self.file.seek_write(data, at)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            at += n as u64;
            data = &data[n..];
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.sync_all()
    }
}

/// A read-only window onto one partition of a disk.
struct Window<R> {
    inner: R,
    base: u64,
    len: u64,
    pos: u64,
}

impl<R: io::Read + io::Seek> io::Read for Window<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let n = (buf.len() as u64).min(left) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.inner.seek(io::SeekFrom::Start(self.base + self.pos))?;
        let n = self.inner.read(&mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R> io::Seek for Window<R> {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        let pos = match to {
            io::SeekFrom::Start(n) => Some(n),
            io::SeekFrom::End(n) => self.len.checked_add_signed(n),
            io::SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        self.pos = pos.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.pos)
    }
}

/// The FAT32 volume of partition `slot` of the disk, read-only, such as
/// the shared ESP the native kernel lives on.
pub fn open_fat(
    disk: &FoundDisk,
    slot: u32,
) -> io::Result<crate::fat::Fat32<impl io::Read + io::Seek>> {
    let p = disk
        .table
        .partitions
        .iter()
        .find(|p| p.number == slot)
        .ok_or_else(|| io::Error::other("no such partition"))?;
    let sector = disk.table.sector_size;
    let file = open_device(&format!(r"\\.\PhysicalDrive{}", disk.number), Access::Read)?;
    let reader = SectorReader::new(file, Some(disk.geometry.logical), Some(disk.geometry.bytes));
    let len = (p.last_lba - p.first_lba + 1) * sector;
    let window = Window {
        inner: reader,
        base: p.first_lba * sector,
        len,
        pos: 0,
    };
    // Only read, so a filesystem that stops short of the partition's end is
    // fine.
    crate::fat::Fat32::open_fit(window, len, crate::fat::Fit::Within).map_err(io::Error::other)
}

pub mod firmware;
pub mod hvsock;

#[cfg(test)]
mod shared_disk_tests;
