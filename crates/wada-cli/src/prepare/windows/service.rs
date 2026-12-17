//! A native dual-boot install normally has no virtio controller yet.
//! The driver package alone does not create its boot-start service.
use std::io;
use std::ptr::null;

use anyhow::{Result, ensure};
use windows_sys::{
    Win32::{
        Foundation::ERROR_SERVICE_DOES_NOT_EXIST,
        System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOPPED,
        },
    },
    core::w,
};
use winreg::{
    RegKey, RegValue,
    enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_CREATED_NEW_KEY, REG_EXPAND_SZ},
    types::ToRegValue,
};

use super::{flush, optional};

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

fn parent() -> Result<RegKey> {
    Ok(
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(SERVICES, KEY_READ | KEY_WRITE)?,
    )
}

pub fn exists() -> Result<bool> {
    Ok(optional(parent()?.open_subkey("viostor"))?.is_some())
}

fn entries(path: &str) -> Vec<(&'static str, &'static str, RegValue<'_>)> {
    let binary = RegValue {
        bytes: path.to_reg_value().bytes.into_owned().into(),
        vtype: REG_EXPAND_SZ,
    };
    vec![
        ("", "Type", 1u32.to_reg_value()),
        ("", "ErrorControl", 1u32.to_reg_value()),
        ("", "Group", "SCSI miniport".to_reg_value()),
        ("", "ImagePath", binary),
        ("Parameters", "BusType", 1u32.to_reg_value()),
        (r"Parameters\PnpInterface", "5", 1u32.to_reg_value()),
        ("StartOverride", "0", 0u32.to_reg_value()),
        ("", "Start", 0u32.to_reg_value()),
    ]
}

pub fn install(path: &str) -> Result<()> {
    let (root, disposition) = parent()?.create_subkey("viostor")?;
    ensure!(
        disposition == REG_CREATED_NEW_KEY,
        "viostor appeared during setup"
    );
    for (key, name, value) in entries(path) {
        let (target, _) = root.create_subkey(key)?;
        target.set_raw_value(name, &value)?;
        ensure!(
            target.get_raw_value(name)? == value,
            "failed to set viostor {name}"
        );
    }
    flush(&root)
}

fn require_stopped() -> Result<()> {
    // SAFETY: both handles are checked and closed on all paths. The name
    // is static and QueryServiceStatus writes into a valid SERVICE_STATUS.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let svc = OpenServiceW(scm, w!("viostor"), SERVICE_QUERY_STATUS);
        let error = io::Error::last_os_error();
        CloseServiceHandle(scm);
        if svc.is_null() {
            ensure!(
                error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32),
                "viostor status: {error}"
            );
        } else {
            let mut status = SERVICE_STATUS::default();
            let ok = QueryServiceStatus(svc, &mut status);
            CloseServiceHandle(svc);
            ensure!(
                ok != 0 && status.dwCurrentState == SERVICE_STOPPED,
                "viostor may be in use. Boot natively"
            );
        }
    }
    Ok(())
}

pub fn remove(path: &str) -> Result<()> {
    let services = parent()?;
    let Some(root) = optional(services.open_subkey_with_flags("viostor", KEY_READ | KEY_WRITE))?
    else {
        return Ok(());
    };
    require_stopped()?;
    // Tolerate an interrupted install or undo, but never recursively
    // remove extra PnP state or values that no longer belong to Wada.
    let keys = [
        r"Parameters\PnpInterface",
        "Parameters",
        "StartOverride",
        "",
    ];
    let expected = entries(path);
    for key in keys {
        let Some(target) = optional(root.open_subkey(key))? else {
            continue;
        };
        for item in target.enum_values() {
            let (name, value) = item?;
            ensure!(
                expected
                    .iter()
                    .any(|(k, n, v)| *k == key && name == *n && v == &value),
                "viostor changed: {key}\\{name}"
            );
        }
        for item in target.enum_keys() {
            let child = item?;
            ensure!(
                matches!(
                    (key, child.as_str()),
                    ("", "Parameters" | "StartOverride") | ("Parameters", "PnpInterface")
                ),
                "unexpected viostor subkey {child}"
            );
        }
    }
    for key in &keys[..3] {
        optional(root.delete_subkey(key))?;
    }
    drop(root);
    services.delete_subkey("viostor")?;
    flush(&services)
}
