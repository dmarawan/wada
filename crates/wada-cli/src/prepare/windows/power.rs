use std::process::Command;

use anyhow::{Result, ensure};
use windows_sys::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};
use windows_sys::Win32::System::SystemServices::{HIBERFILE_TYPE_FULL, HIBERFILE_TYPE_REDUCED};
use winreg::{
    RegKey,
    enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE},
};

use super::super::plan::Power;
use super::{drivers, flush, optional};

const BOOT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power";
const POWER: &str = r"SYSTEM\CurrentControlSet\Control\Power";

pub fn read() -> Result<Power> {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let boot = machine.open_subkey(BOOT)?;
    let power = machine.open_subkey(POWER)?;
    let mut capabilities = SYSTEM_POWER_CAPABILITIES::default();
    // SAFETY: GetPwrCapabilities fills the caller-owned structure.
    ensure!(
        unsafe { GetPwrCapabilities(&mut capabilities) } != 0,
        "cannot read power capabilities"
    );
    let active_file_type = if capabilities.HiberFilePresent != 0 {
        let kind = u32::from(capabilities.HiberFileType);
        ensure!(
            matches!(kind, HIBERFILE_TYPE_FULL | HIBERFILE_TYPE_REDUCED),
            "unknown hiberfile type"
        );
        kind
    } else {
        0
    };
    Ok(Power {
        fast_startup: optional(boot.get_value("HiberbootEnabled"))?,
        enabled: optional(power.get_value("HibernateEnabled"))?,
        default_enabled: optional(power.get_value("HibernateEnabledDefault"))?,
        file_type: optional(power.get_value("HiberFileType"))?,
        percent: optional(power.get_value("HiberFileSizePercent"))?,
        active_file_type,
    })
}

fn write(path: &str, name: &str, desired: Option<u32>) -> Result<()> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_SET_VALUE | KEY_READ)?;
    if optional(key.get_value::<u32, _>(name))? != desired {
        match desired {
            Some(number) => key.set_value(name, &number)?,
            None => key.delete_value(name)?,
        }
        flush(&key)?;
    }
    Ok(())
}

fn hibernate(args: &[&str]) -> Result<()> {
    let status = Command::new(drivers::windows()?.join(r"System32\powercfg.exe"))
        .arg("/hibernate")
        .args(args)
        .status()?;
    ensure!(status.success(), "powercfg rejected hibernation settings");
    Ok(())
}

pub fn disable(before: &Power) -> Result<Power> {
    ensure!(
        read()? == *before,
        "power settings changed during preparation"
    );
    if before.active_file_type != 0 {
        hibernate(&["off"])?;
    }
    write(POWER, "HibernateEnabled", Some(0))?;
    write(BOOT, "HiberbootEnabled", Some(0))?;
    let after = read()?;
    ensure!(
        after.enabled == Some(0) && after.fast_startup == Some(0) && after.active_file_type == 0,
        "Windows did not disable hibernation"
    );
    Ok(after)
}

pub fn restore(before: &Power, after: Option<&Power>) -> Result<()> {
    let current = read()?;
    if current == *before {
        return Ok(());
    }
    ensure!(
        after.is_none_or(|p| p == &current),
        "power settings changed since preparation"
    );
    if before.active_file_type != 0 && current.active_file_type == 0 {
        hibernate(&["on"])?;
        if before.active_file_type == HIBERFILE_TYPE_REDUCED {
            hibernate(&["/size", "0"])?;
            hibernate(&["/type", "reduced"])?;
        } else {
            hibernate(&["/type", "full"])?;
            if let Some(percent) = before.percent {
                hibernate(&["/size", &percent.to_string()])?;
            }
        }
    }
    for (name, value) in [
        ("HibernateEnabled", before.enabled),
        ("HibernateEnabledDefault", before.default_enabled),
        ("HiberFileType", before.file_type),
        ("HiberFileSizePercent", before.percent),
    ] {
        write(POWER, name, value)?;
    }
    write(BOOT, "HiberbootEnabled", before.fast_startup)?;
    ensure!(read()? == *before, "power settings were not restored");
    Ok(())
}
