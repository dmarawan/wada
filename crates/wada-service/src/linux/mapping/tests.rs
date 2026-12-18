use super::*;
use std::os::unix::fs::PermissionsExt;
use wada_core::firewall::{Installation, private::PrivateDir, validate};
use wada_core::{
    gpt::strict,
    guid::Guid,
    host::linux::kernel_disk,
    scan::{Scan, Source, scan_disk},
};

#[path = "../../../../wada-core/tests/dm/mod.rs"]
#[allow(
    dead_code,
    reason = "share the harness's source guard and oracle, replacing its dm loader"
)]
mod fixture;

#[test]
fn tables_preserve_row_boundaries_and_offsets() {
    let expected = "0 1 linear 7:1 0\n1 1 error\n";
    assert!(same_table("0  1 linear 7:1 0\n1 1 error ", expected));
    for actual in [
        "0 1 linear 7:1 1\n1 1 error",
        "0 1 linear 7:1 0 1 1 error",
        "0 1 linear 7:1 0\n1 1 zero",
    ] {
        assert!(!same_table(actual, expected));
    }
}

fn disposable(parent: &Path) -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .prefix("wada-test-")
        .rand_bytes(16)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?)
}

#[test]
#[ignore = "requires a pristine privileged CI runner with the packaged rules"]
fn claimed_fixture() -> Result<()> {
    ensure!(std::env::var("WADA_MAPPING_TESTS")? == "1");
    ensure!(fixture::run(Command::new("id").arg("-u"))? == "0");
    for l in [512, 4096] {
        exercise(l).with_context(|| format!("{l}-byte fixture"))?;
    }
    Ok(())
}

#[cfg(feature = "claimed-fixture")]
const FIXTURE_SIZE: super::super::worker::Size = super::super::worker::Size {
    memory_mib: 2048,
    vcpus: 2,
    network: wada_core::host::qemu::Network::Internet,
};

fn exercise(l: u64) -> Result<()> {
    let source = disposable(&std::env::temp_dir())?;
    let path = source.path().join("source.img");
    fixture::run(
        Command::new("bash")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../scripts/make-test-image.sh"
            ))
            .arg(&path)
            .arg("shut-down")
            .arg(l.to_string())
            .env("TMPDIR", source.path()),
    )?;
    #[cfg(feature = "claimed-fixture")]
    native_tree(&path, l)?;
    let mut oracle = fixture::oracle::Oracle::seed(&path, l as usize)?;
    let image = File::open(&path)?;
    let mut session = fixture::Session::new(source.path())?;
    let dev = session.attach(&path, l, fixture::Role::Source { direct: false })?;
    policy::settle()?;
    let (mut reader, sys_path) = session.source()?;
    let kernel = kernel_disk(&sys_path)?;
    ensure!(kernel.device == dev && kernel.geometry.logical == l && kernel.geometry.physical == l);
    let mut disk = scan_disk(&mut reader, kernel.path.clone(), &[l]);
    disk.size = Some(kernel.geometry.bytes);
    let scan = Scan {
        source: Source::Images,
        disks: vec![disk],
    };
    let table = strict::read(&mut reader, kernel.geometry)?;
    let [esp, msr, windows, _] = table.partitions.as_slice() else {
        anyhow::bail!("fixture partitions")
    };
    let installation = Installation {
        esp: esp.unique_guid,
        system: windows.unique_guid,
        dedicated: vec![msr.unique_guid],
        source: table,
    };
    let layout = validate(&mut reader, &kernel, &scan, &installation)?;
    drop(reader);
    let private = PrivateEsp {
        slot: 1,
        guid: Guid::from_bytes(*b"Wada-test-ESP-01"),
    };
    let placeholder = |minor| Device { major: 7, minor };
    let plan = planner::plan(
        &layout,
        &[installation.system, installation.dedicated[0]],
        private,
        Loops {
            primary: placeholder(1_000_000),
            backup: placeholder(1_000_001),
            esp: placeholder(1_000_002),
        },
    )?;
    // Inject journal failures after every binding, before and after creating
    // the empty map, after loading the inactive table and after taking the claim.
    for fault in 0..=9 {
        let dir = disposable(Path::new(PRIVATE))?;
        let private_dir = PrivateDir::open(dir.path())?;
        let primary = private_dir.create_read_only("primary", plan.primary())?;
        let backup = private_dir.create_read_only("backup", plan.backup())?;
        #[cfg(feature = "claimed-fixture")]
        if fault == 8 {
            let (built, manifest) =
                wada_core::firewall::esp::build_esp(&layout, &mut &image, private, 0x237fedab)?;
            check_servicing(&layout, private, &image, &built, &manifest)?;
            oracle.boot_image(built)?;
        }
        #[cfg(feature = "claimed-fixture")]
        if fault == 9 {
            install_probe(dir.path(), &mut oracle)?;
        }
        let esp = private_dir.create_writable("esp", oracle.private())?;
        let uuid = format!(
            "WADA-{}",
            dir.path().file_name().context("id")?.to_string_lossy()
        );
        let mut map = Mapping::new(&uuid);
        let mut count = 0;
        let files = || [&primary, &backup, &esp].map(|p| (p.file(), p.identity().into()));
        let guest = kernel
            .partitions
            .iter()
            .find(|p| p.number == 3)
            .context("Windows")?
            .device;
        let competitor = if fault == 0 {
            Some(probe(guest)?)
        } else {
            None
        };
        let result = map.build(&layout, private, files(), &plan, |resources, phase| {
            count += 1;
            eprintln!("{l} fault {fault} checkpoint {count} {phase:?} {resources:?}");
            if count == fault {
                anyhow::bail!("injected checkpoint")
            }
            Ok(())
        });
        let devices = map.bindings.iter().map(|b| b.device).collect::<Vec<_>>();
        let output = map.resources.output.clone();
        if fault == 0 {
            ensure!(
                result
                    .unwrap_err()
                    .downcast_ref::<io::Error>()
                    .and_then(|e| e.raw_os_error())
                    == Some(libc::EBUSY)
            );
            drop(competitor);
            drop(map);
        } else if fault <= 7 {
            let error = result.unwrap_err();
            ensure!(error.to_string() == "injected checkpoint", "{error:#}");
            drop(map);
        } else if fault == 8 {
            result?;
            #[cfg(feature = "claimed-fixture")]
            clean_and_crash(&layout, private, &map, dir.path())?;
            map.verify(&layout, &plan)?;
            map.release()?;
        } else {
            result?;
            for target in [guest, map.output()?] {
                let e = probe(target).unwrap_err();
                ensure!(
                    e.downcast_ref::<io::Error>().and_then(|e| e.raw_os_error())
                        == Some(libc::EBUSY)
                );
            }
            let extra = File::open(node(map.output()?)?)?;
            ensure!(map.output().is_err(), "missed additional opener");
            drop(extra);
            map.verify(&layout, &plan)?;
            #[cfg(feature = "claimed-fixture")]
            {
                let vm = Path::new("/var/lib/wada/vms")
                    .join(dir.path().file_name().context("session id")?);
                let mut worker = super::super::worker::Worker::spawn(
                    &layout,
                    private,
                    map.disk()?,
                    &vm,
                    None,
                    FIXTURE_SIZE,
                )?;
                worker.verify(map.disk()?)?;
                ensure!(probe(map.output()?).is_err());
                map.verify(&layout, &plan)?;
                let trace = dir.path().join("syscalls");
                let dev = node(map.output()?)?;
                trace_probe(&mut worker, &trace, &dev)?;
                ensure!(fs::read(vm.join("proof"))? == b"GEOMETRY FLUSH FLUSH FLUSH PROTECTED ");
                worker.close()?;
                // Check before doing any supervisor-side sync or writes.
                oracle.flushed_records();
                oracle.verify(&image, &dir.path().join("esp"))?;
                ensure!(probe(map.output()?).is_err());
                eprintln!(
                    "verified QEMU's retained open file description and the supervisor claim for {l}"
                );
            }
            oracle.reads(map.disk()?, plan.primary(), plan.backup())?;
            oracle.writes(map.disk()?, &image)?;
            ensure!(
                map.verify(&layout, &plan).is_err(),
                "missed damaged NTFS boot sector"
            );
            map.release()?;
        }
        if let Some(number) = output {
            ensure!(!Path::new("/sys/dev/block").join(number).try_exists()?);
        }
        for device in devices {
            ensure!(!sys(device).join("loop/backing_file").try_exists()?);
        }
        drop(probe(guest)?);
        ensure!(
            fs::read(dir.path().join("primary"))? == plan.primary()
                && fs::read(dir.path().join("backup"))? == plan.backup()
        );
        // Compare the entire source after the fault series, before the
        // first intentional guest write, then again after that write set.
        if fault >= 7 {
            oracle.verify(&image, &dir.path().join("esp"))?;
        } else {
            ensure!(fs::read(dir.path().join("esp"))? == oracle.private());
        }
    }
    session.cleanup()
}

#[cfg(feature = "claimed-fixture")]
fn install_probe(dir: &Path, oracle: &mut fixture::oracle::Oracle) -> Result<()> {
    let (sector, bytes, msr) = oracle.boot_layout();
    let size = oracle.private().len();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../wada-core/tests/efi/claimed.c"
    );
    fixture::run(
        Command::new("clang")
            .current_dir(dir)
            .args([
                "--target=x86_64-unknown-windows",
                "-ffreestanding",
                "-fno-stack-protector",
                "-mno-red-zone",
                "-nostdlib",
                "-fuse-ld=lld-link",
                "-Wl,-entry:efi_main",
                "-Wl,-subsystem:efi_application",
            ])
            .arg(format!("-DSECTOR={sector}"))
            .arg(format!("-DCAPACITY={bytes}"))
            .arg(format!("-DMSR={msr}"))
            .arg("-DPROTECTED=0")
            .args([script, "-o", "probe.efi"]),
    )?;
    let file = dir.join("payload.img");
    File::create_new(&file)?.set_len(size as u64)?;
    fixture::run(
        Command::new("mkfs.fat")
            .args(["-F", "32", "-S", &sector.to_string()])
            .arg(&file),
    )?;
    fixture::run(Command::new("mmd").arg("-i").arg(&file).args([
        "::/EFI",
        "::/EFI/Microsoft",
        "::/EFI/Microsoft/Boot",
    ]))?;
    fixture::run(
        Command::new("mcopy")
            .arg("-i")
            .arg(&file)
            .arg(dir.join("probe.efi"))
            .arg("::/EFI/Microsoft/Boot/bootmgfw.efi"),
    )?;
    oracle.boot_image(fs::read(file)?)
}

/// Trace only the disposable, paused QEMU after descriptor verification.
/// The QMP flush counter alone does not prove a host sync occurred.
#[cfg(feature = "claimed-fixture")]
fn trace_probe(worker: &mut super::super::worker::Worker, trace: &Path, node: &Path) -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    let pid = worker.trace_id();
    let mut tracer = Command::new("/usr/bin/strace")
        .args([
            "-f",
            "-qq",
            "-yy",
            "-e",
            "trace=io_submit,fdatasync,fsync",
            "-o",
        ])
        .arg(trace)
        .args(["-p", &pid.to_string()])
        .spawn()?;
    let probe = (|| -> Result<()> {
        for _ in 0..200 {
            let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
            if status.lines().any(|line| {
                line.strip_prefix("TracerPid:")
                    .is_some_and(|s| s.trim() == tracer.id().to_string())
            }) {
                return worker.probe();
            }
            ensure!(tracer.try_wait()?.is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        anyhow::bail!("tracer could not attach to fixture QEMU")
    })();
    // SAFETY: this is our own unreaped child. SIGINT detaches strace.
    if tracer.try_wait()?.is_none() {
        ensure!(unsafe { libc::kill(tracer.id().try_into()?, libc::SIGINT) } == 0);
    }
    let status = tracer.wait()?;
    probe?;
    ensure!(status.success() || status.signal() == Some(libc::SIGINT));
    let content = fs::read_to_string(trace)?;
    let path = format!("<{}<", node.display());
    let mut writes = 0;
    let mut boundaries = 0;
    let mut pending = false;
    for line in content.lines().filter(|line| line.contains(&path)) {
        if line.contains("io_submit(") && line.contains("PWRITE") {
            writes += 1;
            pending = true;
        }
        if pending
            && (line.contains("fdatasync(")
                || line.contains("fsync(")
                || line.contains("IOCB_CMD_FDSYNC")
                || line.contains("IOCB_CMD_FSYNC"))
        {
            boundaries += 1;
            pending = false;
        }
    }
    eprintln!("native AIO write submissions {writes}, subsequent sync boundaries {boundaries}");
    if writes < 4 || boundaries < 3 {
        for line in content
            .lines()
            .filter(|line| !line.contains("PREAD"))
            .take(25)
        {
            eprintln!("{line}");
        }
        anyhow::bail!("missing native async writes or flushes on the claimed disk");
    }
    Ok(())
}

#[cfg(feature = "claimed-fixture")]
fn native_tree(path: &Path, l: u64) -> Result<()> {
    let dir = path.parent().context("fixture")?;
    let mut file = File::open(path)?;
    let g = strict::Geometry {
        bytes: file.metadata()?.len(),
        logical: l,
        physical: l,
        alignment_offset: 0,
    };
    let table = strict::read(&mut file, g)?;
    let [esp, _, windows, _] = table.partitions.as_slice() else {
        anyhow::bail!("fixture GPT")
    };
    let vol = format!("{}@@{}", path.display(), esp.offset(l));
    let bcd = wada_core::bcd::fixture_store(table.disk_guid, esp.unique_guid, windows.unique_guid);
    fs::write(dir.join("BCD"), bcd)?;
    fixture::run(Command::new("bash").current_dir(dir).arg(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../wada-core/tests/efi/build.sh"
    )))?;
    fixture::run(Command::new("mmd").args([
        "-i",
        &vol,
        "::/EFI",
        "::/EFI/Microsoft",
        "::/EFI/Microsoft/Boot",
    ]))?;
    for (file, name) in [("probe.efi", "bootmgfw.efi"), ("BCD", "BCD")] {
        fixture::run(Command::new("mcopy").current_dir(dir).args([
            "-i",
            &vol,
            file,
            &format!("::/EFI/Microsoft/Boot/{name}"),
        ]))?;
    }
    file.sync_all()?;
    Ok(())
}

#[cfg(feature = "claimed-fixture")]
fn check_servicing(
    layout: &ValidatedLayout,
    private: PrivateEsp,
    image: &File,
    built: &[u8],
    manifest: &wada_core::firewall::esp::Manifest,
) -> Result<()> {
    use wada_core::firewall::esp::validate_esp;
    let mut update = built.to_vec();
    let pattern = b"WADA-OVMF-DISK";
    let pos = update
        .windows(pattern.len())
        .position(|p| p == pattern)
        .context("EFI payload")?;
    update[pos] ^= 1;
    ensure!(
        validate_esp(
            &mut io::Cursor::new(update),
            manifest,
            layout,
            private,
            &mut &*image
        )
        .is_err(),
        "divergent loader accepted"
    );
    let mut stale = manifest.clone();
    stale.files[0].sha256[0] ^= 1;
    ensure!(
        validate_esp(
            &mut io::Cursor::new(built),
            &stale,
            layout,
            private,
            &mut &*image
        )
        .is_err(),
        "stale generation accepted"
    );
    eprintln!("rejected serviced guest loader and stale native manifest");
    Ok(())
}

#[cfg(feature = "claimed-fixture")]
fn clean_and_crash(
    layout: &ValidatedLayout,
    private: PrivateEsp,
    map: &Mapping,
    dir: &Path,
) -> Result<()> {
    use super::super::worker::{Worker, seal};
    let vm = Path::new("/var/lib/wada/vms").join(dir.file_name().context("session")?);
    let mut prior = None;
    for count in 1..=2 {
        let mut worker = Worker::spawn(
            layout,
            private,
            map.disk()?,
            &vm,
            prior.as_deref(),
            FIXTURE_SIZE,
        )?;
        worker.resume()?;
        let start = std::time::Instant::now();
        while !worker.poll(false)? {
            ensure!(
                start.elapsed() < Duration::from_secs(90),
                "guest shutdown timeout"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        drop(worker);
        map.disk()?.sync_all()?;
        ensure!(fs::read(vm.join("proof"))? == b"WADA-OVMF-DISK");
        fs::remove_file(vm.join("proof"))?;
        prior = Some(seal(&vm)?);
        eprintln!("private ESP boot {count} and QMP guest shutdown verified");
    }
    ensure!(
        Worker::spawn(
            layout,
            private,
            map.disk()?,
            &vm,
            Some("wrong generation"),
            FIXTURE_SIZE
        )
        .is_err()
    );
    let mut worker = Worker::spawn(
        layout,
        private,
        map.disk()?,
        &vm,
        prior.as_deref(),
        FIXTURE_SIZE,
    )?;
    worker.resume()?;
    // SAFETY: this exact, verified QEMU process is still our worker's child.
    ensure!(unsafe { libc::kill(worker.trace_id().try_into()?, libc::SIGKILL) } == 0);
    ensure!(
        worker.poll(false).is_err(),
        "killed guest counted as a clean shutdown"
    );
    drop(worker);
    ensure!(probe(map.output()?).is_err());
    eprintln!("QEMU crash denied clean release and preserved supervisor claim");
    Ok(())
}
