//! Stage only the two requested packages. SetupAPI owns the Driver Store
//! and the PnP database, including the matching PCI IDs.
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SP_COPY_NOOVERWRITE, SP_INF_SIGNER_INFO_V2_W, SPOST_PATH, SetupCopyOEMInfW,
    SetupGetInfDriverStoreLocationW, SetupUninstallOEMInfW, SetupVerifyInfFileW,
};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

use super::super::plan::{Driver, Package};

pub fn windows() -> Result<PathBuf> {
    let mut buf = [0; 260];
    // SAFETY: buf holds the stated number of writable UTF-16 units.
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(
        n > 0 && n < buf.len(),
        "cannot locate the Windows directory"
    );
    Ok(OsString::from_wide(&buf[..n]).into())
}

fn wide(path: &Path) -> Result<Vec<u16>> {
    let mut units: Vec<_> = path.as_os_str().encode_wide().collect();
    ensure!(
        !units.contains(&0) && units.len() < 260,
        "invalid or long driver path"
    );
    units.push(0);
    Ok(units)
}

fn from_wide(buf: &[u16]) -> Result<PathBuf> {
    let n = buf
        .iter()
        .position(|&c| c == 0)
        .context("unterminated path")?;
    ensure!(n != 0, "empty driver path");
    Ok(OsString::from_wide(&buf[..n]).into())
}

fn hash(path: &Path) -> Result<String> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(format!("{:x}", Sha256::digest(&data)))
}

fn fingerprint(driver: Driver, inf: &Path) -> Result<Package> {
    Ok(Package {
        driver,
        inf_hash: hash(inf)?,
        sys_hash: hash(&inf.with_extension("sys"))?,
        cat_hash: hash(&inf.with_extension("cat"))?,
    })
}

pub fn verify(driver: Driver, inf: &Path) -> Result<Package> {
    let package = fingerprint(driver, inf)?;
    let path = wide(inf)?;
    let mut signer = SP_INF_SIGNER_INFO_V2_W {
        cbSize: size_of::<SP_INF_SIGNER_INFO_V2_W>() as u32,
        ..Default::default()
    };
    // SAFETY: path is NUL-terminated, signer is the declared size, NULL
    // selects the current Windows platform and its signature policy.
    if unsafe { SetupVerifyInfFileW(path.as_ptr(), null(), &mut signer) } == 0 {
        return Err(io::Error::last_os_error())
            .context("Windows rejected the INF catalog signature");
    }
    let catalog = from_wide(&signer.CatalogFile)?;
    ensure!(
        catalog
            .file_name()
            .is_some_and(|f| f.eq_ignore_ascii_case(format!("{}.cat", driver.name()).as_str())),
        "unexpected signing catalog: {catalog:?}"
    );
    // A signed driver for some other hardware must not become a boot driver.
    let bytes = fs::read(inf)?;
    let text = if bytes.starts_with(&[0xff, 0xfe]) {
        let (pairs, tail) = bytes[2..].as_chunks::<2>();
        ensure!(tail.is_empty(), "truncated INF");
        String::from_utf16(
            &pairs
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect::<Vec<_>>(),
        )?
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    }
    .to_ascii_lowercase();
    let (id, class) = match driver {
        Driver::Viostor => ("1042", "4d36e97b-e325-11ce-bfc1-08002be10318"),
        Driver::NetKvm => ("1041", "4d36e972-e325-11ce-bfc1-08002be10318"),
    };
    ensure!(
        text.contains(class)
            && text.contains(&format!(r"pci\ven_1af4&dev_{id}"))
            && text.contains(&format!("{}.sys", driver.name()))
            && text.contains("ntamd64"),
        "expected a virtio {driver:?} x64 package for the modern PCI ID"
    );
    Ok(package)
}

fn published(name: &str) -> bool {
    name.to_ascii_lowercase()
        .strip_prefix("oem")
        .and_then(|n| n.strip_suffix(".inf"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn store_inf(name: &str) -> Result<PathBuf> {
    ensure!(published(name), "invalid published driver name");
    let name = wide(Path::new(name))?;
    let mut out = [0; 260];
    // SAFETY: bounded input/output paths, NULL optional parameters.
    if unsafe {
        SetupGetInfDriverStoreLocationW(
            name.as_ptr(),
            null(),
            null(),
            out.as_mut_ptr(),
            out.len() as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("locating staged package");
    }
    from_wide(&out)
}

pub fn find(package: &Package) -> Result<Option<String>> {
    let mut found = None;
    for entry in fs::read_dir(windows()?.join("INF"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !published(&name) || hash(&entry.path())? != package.inf_hash {
            continue;
        }
        let path = store_inf(&name)?;
        ensure!(
            fingerprint(package.driver, &path)? == *package,
            "package files disagree with the Driver Store"
        );
        ensure!(found.replace(name).is_none(), "ambiguous package");
    }
    Ok(found)
}

pub fn stage(package: &Package, inf: &Path) -> Result<String> {
    ensure!(
        verify(package.driver, inf)? == *package,
        "driver changed since confirmation"
    );
    let path = wide(inf)?;
    let mut out = [0; 260];
    // SAFETY: both paths are bounded buffers. No overwrite, deletion of
    // source media, forced installation or device reconfiguration.
    if unsafe {
        SetupCopyOEMInfW(
            path.as_ptr(),
            null(),
            SPOST_PATH,
            SP_COPY_NOOVERWRITE,
            out.as_mut_ptr(),
            out.len() as u32,
            null_mut(),
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("staging driver package");
    }
    let path = from_wide(&out)?;
    let name = path
        .file_name()
        .context("missing OEM name")?
        .to_string_lossy()
        .into_owned();
    ensure!(published(&name), "unexpected published name: {name}");
    Ok(name)
}

pub fn remove(package: &Package, receipt: Option<&str>) -> Result<()> {
    let Some(name) = find(package)? else {
        return Ok(());
    };
    ensure!(
        receipt.is_some_and(|s| s.eq_ignore_ascii_case(&name)),
        "cannot prove ownership of {name}. Preserve the log for manual review"
    );
    let name = wide(Path::new(&name))?;
    // SAFETY: validated oemNN.inf with matching hashes. Zero never forces
    // removal of a package that Windows has started using.
    if unsafe { SetupUninstallOEMInfW(name.as_ptr(), 0, null()) } == 0 {
        return Err(io::Error::last_os_error()).context("removing staged package");
    }
    ensure!(find(package)?.is_none(), "package still present");
    Ok(())
}

pub fn image_path(storage: &Package) -> Result<String> {
    ensure!(storage.driver == Driver::Viostor);
    let name = find(storage)?.context("viostor was not staged")?;
    let sys = store_inf(&name)?.with_extension("sys");
    let path = sys.to_str().context("driver path encoding")?;
    let root = windows()?;
    let prefix = root.to_str().context("Windows path encoding")?;
    ensure!(
        path.to_ascii_lowercase().starts_with(&format!(
            r"{}\system32\driverstore\filerepository\viostor.inf_amd64_",
            prefix.to_ascii_lowercase()
        )),
        "unexpected driver path {path}"
    );
    Ok(format!(r"\SystemRoot{}", &path[prefix.len()..]))
}
