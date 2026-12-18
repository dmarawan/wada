mod drivers;
mod power;
mod service;

use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::null;

use anyhow::{Context, Result, ensure};
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
use windows_sys::Win32::System::Registry::RegFlushKey;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::core::w;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY};
use winreg::{RegKey, RegValue};

use super::Options;
use super::plan::{self, Change, Driver, Host, Log};

const JOURNAL: &str = "Wada.Prepare.v1";

fn optional<T>(value: io::Result<T>) -> io::Result<Option<T>> {
    match value {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn flush(key: &RegKey) -> Result<()> {
    // SAFETY: the borrowed key remains open until the flush finishes.
    let err = unsafe { RegFlushKey(key.raw_handle()) };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32).into());
    }
    Ok(())
}

fn lock() -> Result<OwnedHandle> {
    // SAFETY: named kernel object, default security descriptor, no wait.
    // Exclusive creation serializes even elevated users in other sessions.
    unsafe {
        let raw = CreateMutexW(null(), 0, w!("Global\\Wada.Prepare.v1"));
        if raw.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let error = GetLastError();
        let handle = OwnedHandle::from_raw_handle(raw);
        ensure!(
            error != ERROR_ALREADY_EXISTS,
            "another prepare operation is running"
        );
        Ok(handle)
    }
}

struct Windows {
    software: RegKey,
    media: PathBuf,
    release: &'static str,
}

impl Windows {
    fn inf_in(&self, driver: Driver, release: &str) -> PathBuf {
        self.media
            .join(driver.folder())
            .join(release)
            .join("amd64")
            .join(format!("{}.inf", driver.name()))
    }

    fn inf(&self, driver: Driver) -> PathBuf {
        self.inf_in(driver, self.release)
    }

    /// A guest tool's INF for this release, or the Windows 10 build, which
    /// also serves Windows 11 (virtio-win ships QXL only for w10).
    fn tool_inf(&self, driver: Driver) -> Option<PathBuf> {
        [self.release, "w10"]
            .into_iter()
            .map(|release| self.inf_in(driver, release))
            .find(|path| path.is_file())
    }

    fn inspect(&self) -> Result<Log> {
        let package = |driver, inf: &std::path::Path| -> Result<_> {
            let package = drivers::verify(driver, inf)
                .with_context(|| format!("checking {driver:?} for {}", self.release))?;
            let present = drivers::find(&package)?.is_some();
            Ok((package, present))
        };
        let mut tools = Vec::new();
        for driver in plan::GUEST_TOOLS {
            match self.tool_inf(driver) {
                Some(inf) => tools.push(package(driver, &inf)?),
                None => println!(
                    "Not on this virtio-win media: the {} driver. The VM still works without it.",
                    driver.description()
                ),
            }
        }
        plan::plan(
            [
                package(Driver::Viostor, &self.inf(Driver::Viostor))?,
                package(Driver::NetKvm, &self.inf(Driver::NetKvm))?,
            ],
            tools,
            service::exists()?,
            power::read()?,
        )
    }

    fn log(&self) -> Result<Option<Log>> {
        optional(self.software.get_raw_value(JOURNAL))?
            .map(|value| {
                ensure!(value.vtype == REG_BINARY, "unexpected preparation log type");
                Log::decode(&value.bytes)
            })
            .transpose()
    }
}

impl Host for Windows {
    fn save(&mut self, log: &Log) -> Result<()> {
        if log.changes.is_empty() {
            self.software.delete_value(JOURNAL)?;
        } else {
            self.software.set_raw_value(
                JOURNAL,
                &RegValue {
                    bytes: serde_json::to_vec(log)?.into(),
                    vtype: REG_BINARY,
                },
            )?;
        }
        flush(&self.software)
    }

    fn resolve(&self, step: &mut Change) -> Result<()> {
        if let Change::Boot { storage, image } = step {
            *image = Some(drivers::image_path(storage)?);
        }
        Ok(())
    }

    fn verify(&self, step: &Change) -> Result<()> {
        if let Change::Stage {
            package,
            published: Some(name),
        } = step
        {
            ensure!(
                drivers::find(package)?.is_some_and(|p| p.eq_ignore_ascii_case(name)),
                "staged package does not match the confirmed files"
            );
        }
        Ok(())
    }

    fn apply(&mut self, step: &mut Change) -> Result<()> {
        match step {
            Change::Stage { package, published } => {
                let inf = if plan::GUEST_TOOLS.contains(&package.driver) {
                    self.tool_inf(package.driver)
                        .context("guest tool missing from the media")?
                } else {
                    self.inf(package.driver)
                };
                *published = Some(drivers::stage(package, &inf)?);
                Ok(())
            }
            Change::Boot { storage, image } => {
                let path = drivers::image_path(storage)?;
                ensure!(image.as_ref() == Some(&path));
                service::install(&path)
            }
            Change::Power { before, after } => {
                *after = Some(power::disable(before)?);
                Ok(())
            }
        }
    }

    fn restore(&mut self, step: &Change) -> Result<()> {
        match step {
            Change::Stage { package, published } => drivers::remove(package, published.as_deref()),
            Change::Boot { storage, image } => {
                let path = drivers::image_path(storage)?;
                ensure!(image.as_ref() == Some(&path), "driver path changed");
                service::remove(&path)
            }
            Change::Power { before, after } => power::restore(before, after.as_ref()),
        }
    }
}

pub fn run(opts: Options) -> Result<()> {
    ensure!(
        cfg!(target_arch = "x86_64"),
        "only native amd64 Windows is supported"
    );
    let _guard = lock()?;
    let software = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags("SOFTWARE", KEY_READ | KEY_SET_VALUE)
        .context("run from an elevated administrator terminal")?;
    let version = software.open_subkey(r"Microsoft\Windows NT\CurrentVersion")?;
    let build = version
        .get_value::<String, _>("CurrentBuildNumber")?
        .parse::<u32>()?;
    ensure!(build >= 16299, "requires Windows 10 1709 or newer");
    let mut host = Windows {
        software,
        media: opts
            .virtio_win
            .map(std::path::absolute)
            .transpose()?
            .unwrap_or_default(),
        release: if build >= 22000 { "w11" } else { "w10" },
    };
    let previous = host.log()?;
    let plan = if opts.undo {
        previous.context("no Windows preparation log to undo")?
    } else {
        ensure!(
            previous.is_none(),
            "already prepared or interrupted. Use wada prepare --undo"
        );
        host.inspect()?
    };
    for step in plan.describe(opts.undo) {
        println!("  {step}");
    }
    if !opts.apply && !opts.undo {
        println!("Dry run. Repeat with --apply to confirm these changes.");
        return Ok(());
    }
    if !opts.yes {
        let word = if opts.undo { "UNDO" } else { "APPLY" };
        println!("Type {word} to confirm changes to this Windows installation.");
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        ensure!(answer.trim() == word, "cancelled without changes");
    }
    if opts.undo {
        ensure!(host.log()?.as_ref() == Some(&plan), "log changed");
        plan::undo(&mut host, plan).context("undo incomplete. Preserve the log and retry")?;
        println!("Restored the recorded Windows settings and driver packages.");
    } else {
        ensure!(
            host.log()?.is_none() && host.inspect()? == plan,
            "state changed. Review a new plan"
        );
        plan::apply(&mut host, plan)
            .context("preparation interrupted. Inspect and run wada prepare --undo")?;
        println!(
            "Prepared Windows. Shut down fully before switching OS. To reverse, run wada prepare --undo."
        );
    }
    Ok(())
}
