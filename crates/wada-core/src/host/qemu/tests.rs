use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Instant;

use super::*;
use crate::guid::types;
use crate::testutil::{DiskImage, Part};
use anyhow::{Result, ensure};

const MIB: u64 = 1 << 20;
pub(super) const CONFIG: Config = Config {
    memory_mib: 512,
    vcpus: 2,
    geometry: Geometry {
        bytes: 66 * MIB,
        logical: 512,
        physical: 4096,
        alignment_offset: 0,
    },
    esp: BootTarget {
        slot: 1,
        first_lba: 2048,
        blocks: 64 * MIB / 512,
        guid: Guid::from_fields(1, 0, 0, [0; 8]),
    },
    network: Network::Internet,
};

#[test]
fn exact_kvm_arguments() {
    assert_eq!(
        CONFIG.arguments(
            Backend::Kvm,
            8,
            9,
            10,
            Some(11),
            "/usr/share/OVMF/OVMF_CODE_4M.fd"
        ),
        include_str!("kvm.args").lines().collect::<Vec<_>>()
    );
}

#[test]
fn network_choices() {
    let code = "/usr/share/OVMF/OVMF_CODE_4M.fd";
    let netdev = |network, fd| {
        let config = Config { network, ..CONFIG };
        let args = config.arguments(Backend::Kvm, 8, 9, 10, fd, code);
        let at = args.iter().position(|a| a == "-netdev");
        at.map(|i| args[i + 1].clone())
    };
    assert_eq!(
        netdev(Network::Internet, Some(11)).as_deref(),
        Some("stream,id=net,server=off,addr.type=fd,addr.str=11")
    );
    assert_eq!(
        netdev(Network::InternetAndHost, None).as_deref(),
        Some("user,id=net")
    );
    assert_eq!(netdev(Network::Off, None), None);
    // A missing or unexpected socket never falls back to another network.
    assert_eq!(netdev(Network::Internet, None), None);
    assert_eq!(netdev(Network::InternetAndHost, Some(11)), None);
    for name in Network::NAMES {
        let network = Network::from_name(name).expect(name);
        assert_eq!(serde_json::to_value(network).unwrap(), name);
    }
    assert_eq!(Network::from_name("host"), None);
    assert_eq!(Network::default(), Network::Internet);
}

#[test]
fn rejects_root_setuid_and_bad_resources() {
    assert!(check_uid(1000, 1000, 1000).is_ok());
    for (real, effective, saved) in [
        (0, 0, 0),
        (0, 1000, 1000),
        (1000, 0, 1000),
        (1000, 1000, 0),
        (1000, 2000, 1000),
    ] {
        assert!(matches!(
            check_uid(real, effective, saved),
            Err(Error::Privileged)
        ));
    }
    assert!(CONFIG.validate().is_ok());
    for config in [
        Config { vcpus: 0, ..CONFIG },
        Config {
            memory_mib: 0,
            ..CONFIG
        },
        Config {
            geometry: Geometry {
                logical: 0,
                ..CONFIG.geometry
            },
            ..CONFIG
        },
        Config {
            geometry: Geometry {
                bytes: 65 * MIB,
                ..CONFIG.geometry
            },
            ..CONFIG
        },
    ] {
        assert!(config.validate().is_err());
    }
    for esp in [
        BootTarget {
            slot: 0,
            ..CONFIG.esp
        },
        BootTarget {
            guid: Guid::ZERO,
            ..CONFIG.esp
        },
        BootTarget {
            first_lba: 0,
            ..CONFIG.esp
        },
        BootTarget {
            blocks: u64::MAX,
            ..CONFIG.esp
        },
        BootTarget {
            blocks: 7,
            ..CONFIG.esp
        },
    ] {
        assert!(Config { esp, ..CONFIG }.validate().is_err());
    }
}

#[test]
fn rejects_buffered_descriptors_and_files_on_the_device_backend() -> Result<()> {
    let disk = tempfile::tempfile()?;
    disk.set_len(CONFIG.geometry.bytes)?;
    ensure!(matches!(
        CONFIG.check_disk(&disk, Backend::Fixture),
        Err(Error::Descriptor)
    ));
    ensure!(matches!(
        CONFIG.check_disk(&disk, Backend::Kvm),
        Err(Error::Descriptor)
    ));
    Ok(())
}

fn fixture(dir: &Path) -> Result<File> {
    let status = Command::new("bash")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/efi/build.sh"))
        .current_dir(dir)
        .status()?;
    ensure!(status.success(), "building EFI fixture: {status}");
    let target = CONFIG.esp;
    let contents = DiskImage::new(CONFIG.geometry.bytes as usize, 512)
        .partition(
            Part::new(
                types::EFI_SYSTEM,
                target.first_lba,
                target.first_lba + target.blocks - 1,
                "private",
            )
            .with_content(fs::read(dir.join("esp"))?),
        )
        .build();
    let path = dir.join("fixture.img");
    fs::write(&path, contents)?;
    let disk = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_DIRECT)
        .open(&path)?;
    ensure!(matches!(
        CONFIG.check_disk(&disk, Backend::Kvm),
        Err(Error::Descriptor)
    ));
    let read_only = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(&path)?;
    ensure!(matches!(
        CONFIG.check_disk(&read_only, Backend::Fixture),
        Err(Error::Descriptor)
    ));
    // The guest can reach this inode only through the passed descriptor.
    fs::remove_file(path)?;
    Ok(disk)
}

#[test]
#[ignore = "requires QEMU, OVMF, swtpm, passt, clang, lld and mtools on an unprivileged Linux runner"]
fn boot_ovmf() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let disk = fixture(tmp.path())?;
    let state = tmp.path().join("private, with spaces");
    fs::create_dir(&state)?;
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;
    let dir = PrivateDir::open(&state)?;
    let firmware = firmware::discover()?;
    let original = fs::read(&firmware.template)?;
    let tpm = tmp.path().join("tpm");
    fs::create_dir(&tpm)?;
    fs::set_permissions(&tpm, fs::Permissions::from_mode(0o700))?;
    let tpm = File::open(tpm)?;
    let mut vm = CONFIG.start(&dir, &disk, Backend::Fixture, &tpm)?;
    for boot in 1..=2 {
        let mut pids = vec![vm.qemu.0.id(), vm.tpm.0.id()];
        // Boot 1 uses passt, boot 2 QEMU user networking.
        if let Some(net) = &mut vm.net {
            ensure!(boot == 1 && net.0.try_wait()?.is_none(), "passt exited");
            pids.push(net.0.id());
        } else {
            ensure!(boot == 2, "boot 1 started without passt");
        }
        ensure!(!state.join("proof").try_exists()? || fs::read(state.join("proof"))?.is_empty());
        ensure!(vm.execute("query-status")?["running"] == false);
        ensure!(vm.execute("query-tpm")?[0]["model"] == "tpm-crb");
        let mut graph = vm.execute("query-named-block-nodes")?;
        let node = graph
            .as_array_mut()
            .and_then(|a| a.iter_mut().find(|n| n["node-name"] == "disk"))
            .expect("checked disk node");
        node["cache"]["no-flush"] = Value::Bool(true);
        ensure!(matches!(
            CONFIG.check_graph(&graph, Backend::Fixture),
            Err(Error::DiskGraph)
        ));
        if boot == 1 {
            spice_handshake(&mut vm)?;
        }
        vm.resume()?;
        ensure!(vm.resume().is_err());
        let start = Instant::now();
        loop {
            if let Some(status) = vm.try_wait()? {
                ensure!(status.success(), "QEMU exited with {status}");
                break;
            }
            ensure!(
                start.elapsed() < Duration::from_secs(90),
                "firmware did not power off"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        loop {
            let event = vm.message()?;
            ensure!(event["event"] != "BLOCK_IO_ERROR");
            if event["event"] == "SHUTDOWN" {
                ensure!(event["data"]["guest"] == true);
                break;
            }
        }
        for pid in pids {
            ensure!(
                !Path::new(&format!("/proc/{pid}")).try_exists()?,
                "child {pid} is still running"
            );
        }
        ensure!(fs::read(state.join("proof"))? == b"WADA-OVMF-DISK");
        ensure!(fs::read(&firmware.template)? == original);
        eprintln!(
            "boot {boot}: OVMF loaded the only EFI application from the unlinked disk, shutdown and reaping verified"
        );
        if boot == 1 {
            fs::remove_file(state.join("proof"))?;
            // Only the known disposable guest may reuse its own variables
            // without a T32 recovery decision. Never expose this bypass.
            let config = Config {
                network: Network::InternetAndHost,
                ..CONFIG
            };
            vm = config.spawn(
                vm.cwd,
                vm.vars,
                &disk,
                Backend::Fixture,
                &firmware.code,
                &tpm,
            )?;
        }
    }
    Ok(())
}

/// Pass one end of a socket pair to QEMU as a SPICE client, as the service
/// does for the desktop viewer, and check that SPICE answers a main-channel
/// link message on the other end.
fn spice_handshake(vm: &mut Vm) -> Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let (mut ours, theirs) = UnixStream::pair()?;
    ours.set_read_timeout(Some(Duration::from_secs(10)))?;
    vm.add_display_client(std::os::fd::OwnedFd::from(theirs))?;
    let mut link = Vec::new();
    link.extend_from_slice(b"REDQ");
    for field in [2u32, 2, 18, 0] {
        // major, minor, size of the link message, connection ID
        link.extend_from_slice(&field.to_le_bytes());
    }
    link.extend_from_slice(&[1, 0]); // main channel, ID 0
    for field in [0u32, 0, 18] {
        // common and channel capability counts, capability offset
        link.extend_from_slice(&field.to_le_bytes());
    }
    ours.write_all(&link)?;
    let mut reply = [0; 16];
    ours.read_exact(&mut reply)?;
    ensure!(
        &reply[..4] == b"REDQ" && reply[4..8] == 2u32.to_le_bytes(),
        "no SPICE reply: {reply:?}"
    );
    Ok(())
}
