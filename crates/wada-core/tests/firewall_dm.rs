//! Privileged, disposable Linux CI fixtures only. Never run a host scan or
//! accept device paths from the caller.
#![cfg(target_os = "linux")]

mod dm;

use std::env;
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use wada_core::firewall::planner::{Loops, PrivateEsp, plan};
use wada_core::firewall::private::{PrivateDir, PrivateFile};
use wada_core::firewall::{Device, Installation, validate};
use wada_core::gpt::strict;
use wada_core::guid::Guid;
use wada_core::host::linux::kernel_disk;
use wada_core::scan::{Scan, Source, scan_disk};

use dm::{Role, Session, oracle::Oracle, run};

#[test]
fn firewall_dm() -> Result<()> {
    if env::var("WADA_DM_TESTS").as_deref() != Ok("1") {
        eprintln!(
            "Skipping privileged loop/dm fixtures. Set WADA_DM_TESTS=1 on a disposable Linux runner."
        );
        return Ok(());
    }
    ensure!(
        run(Command::new("id").arg("-u"))? == "0",
        "WADA_DM_TESTS=1 requires root"
    );
    // Direct I/O can change which backing limits loop inherits. Probe
    // separately without relaxing either mandatory native case.
    for (sector, direct) in [(512, false), (4096, false), (512, true)] {
        // Private from creation: PrivateDir refuses group or other access.
        let dir = tempfile::Builder::new()
            .prefix("wada-test-")
            .rand_bytes(16)
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()?;
        let mut session = Session::new(dir.path())?;
        let result = exercise(&mut session, dir.path(), sector, direct);
        let cleanup = session.cleanup();
        if let Err(error) = cleanup {
            anyhow::bail!("cleanup failed: {error:#}, fixture result: {result:?}");
        }
        result.with_context(|| format!("{sector}-byte fixture"))?;
        eprintln!("{sector}: all device bindings removed");
    }
    Ok(())
}

/// The loop must hold the very file `PrivateDir` created and pinned.
fn pinned(file: &PrivateFile, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    let id = file.identity();
    ensure!(
        (meta.dev(), meta.ino(), meta.len()) == (id.device, id.inode, id.len),
        "private file {path:?} is not the pinned one"
    );
    Ok(())
}

// Never let a planner regression pass a foreign device to privileged dmsetup.
fn check_targets(text: &str, allowed: &[Device]) -> Result<()> {
    for row in text.lines() {
        let fields = row.split_whitespace().collect::<Vec<_>>();
        ensure!(matches!(fields.len(), 3 | 5));
        fields[0].parse::<u64>()?;
        fields[1].parse::<u64>()?;
        match fields[2..] {
            ["error"] => (),
            ["linear", dev, "0"] if allowed.iter().any(|d| d.to_string() == dev) => (),
            _ => anyhow::bail!("untrusted dm row: {row}"),
        }
    }
    Ok(())
}

fn exercise(session: &mut Session, dir: &Path, sector: u64, direct: bool) -> Result<()> {
    let path = dir.join("source.img");
    run(Command::new("bash")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/make-test-image.sh"
        ))
        .arg(&path)
        .arg("shut-down")
        .arg(sector.to_string())
        .env("TMPDIR", dir))?;
    let mut oracle = Oracle::seed(&path, sector as usize)?;
    let image = File::open(&path)?;
    let source = session.attach(&path, sector, Role::Source { direct })?;
    let (mut reader, sys) = session.source()?;
    let kernel = kernel_disk(&sys)?;
    ensure!(kernel.device == source && kernel.geometry.bytes == image.metadata()?.len());
    let physical = kernel.geometry.physical;
    eprintln!("source loop reports {sector} logical, {physical} physical");
    if direct && physical != 4096 {
        eprintln!("512e unavailable even with direct I/O requested, physical size was {physical}");
        return Ok(());
    }
    ensure!(
        direct || physical == sector,
        "required native sector size unavailable"
    );
    let mut disk = scan_disk(&mut reader, kernel.path.clone(), &[sector]);
    disk.size = Some(kernel.geometry.bytes);
    let scan = Scan {
        source: Source::Images,
        disks: vec![disk],
    };
    let table = strict::read(&mut reader, kernel.geometry)?;
    let [esp, msr, windows, _] = table.partitions.as_slice() else {
        anyhow::bail!("expected four fixture partitions");
    };
    let approved = [msr.unique_guid, windows.unique_guid];
    let installation = Installation {
        esp: esp.unique_guid,
        system: windows.unique_guid,
        dedicated: vec![msr.unique_guid],
        source: table,
    };
    let layout = validate(&mut reader, &kernel, &scan, &installation)?;
    drop(reader);

    // The harness's session directory is the private directory: 0700, root's.
    let private_dir = PrivateDir::open(dir)?;
    let esp_path = dir.join("private-esp");
    let esp_file = private_dir.create_writable("private-esp", oracle.private())?;
    pinned(&esp_file, &esp_path)?;
    let esp = session.attach(&esp_path, sector, Role::PrivateEsp)?;
    let private = PrivateEsp {
        slot: 1,
        guid: Guid::from_bytes(*b"Wada-test-ESP-01"),
    };
    // The metadata must exist before its read-only bindings do. Use two
    // symbolic numbers for the first in-memory encoding only. Never submit
    // that table, and require identical bytes after binding the real loops.
    let placeholder = |minor| Device { major: 7, minor };
    let preview = plan(
        &layout,
        &approved,
        private,
        Loops {
            primary: placeholder(1_000_000),
            esp,
            backup: placeholder(1_000_001),
        },
    )?;
    let primary = dir.join("primary");
    let backup = dir.join("backup");
    let primary_file = private_dir.create_read_only("primary", preview.primary())?;
    let backup_file = private_dir.create_read_only("backup", preview.backup())?;
    pinned(&primary_file, &primary)?;
    pinned(&backup_file, &backup)?;
    let loops = Loops {
        primary: session.attach(&primary, sector, Role::Metadata)?,
        esp,
        backup: session.attach(&backup, sector, Role::Metadata)?,
    };
    let bound = plan(&layout, &approved, private, loops)?;
    ensure!(preview.primary() == bound.primary() && preview.backup() == bound.backup());
    let text = bound.dm_table();
    let mut allowed = vec![loops.primary, loops.esp, loops.backup];
    allowed.extend(
        kernel
            .partitions
            .iter()
            .filter(|p| matches!(p.number, 2 | 3))
            .map(|p| p.device),
    );
    check_targets(&text, &allowed)?;
    eprintln!("loading verified fixture targets:\n{text}");
    let map = session.load(&text, kernel.geometry.bytes, sector)?;
    oracle.reads(&map, bound.primary(), bound.backup())?;
    oracle.writes(&map, &image)?;
    drop(map);
    session.cleanup()?;
    ensure!(
        fs::read(primary)? == bound.primary() && fs::read(backup)? == bound.backup(),
        "generated GPT backing changed"
    );
    oracle.verify(&image, &esp_path)?;
    for file in [primary_file, backup_file, esp_file] {
        private_dir.remove(file)?;
    }
    Ok(())
}
