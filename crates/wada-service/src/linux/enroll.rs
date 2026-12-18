//! Administrator enrollment (T43). `sudo wada enroll` runs this as
//! `/usr/libexec/wada-service --enroll`, outside the socket service. It
//! builds the private ESP with T7 and writes the record that
//! [`survey::enroll`] reads. Then it runs the same survey a launch runs, so a
//! record the service would refuse is never left behind. It only reads the
//! disk: nothing here writes to a partition.
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use sha2::{Digest, Sha256};
use wada_core::firewall::planner::PrivateEsp;
use wada_core::firewall::private::PrivateDir;
use wada_core::firewall::{Installation, validate};
use wada_core::gpt::strict;
use wada_core::guid::{Guid, types};
use wada_core::host::linux;
use wada_core::host::qemu::Network;

use super::registry::{self, Phase};
use super::survey::{self, Enrollment};
use super::{PRIVATE, REGISTRY, policy};

pub const INSTALLATIONS: &str = "/etc/wada/installations";
/// A world-readable index, so `wada start` can find the caller's enrollment
/// without reading the root-only records. The service never reads it.
pub const ENROLLED: &str = "/etc/wada/enrolled";

#[derive(Debug, PartialEq, Eq)]
struct Args {
    uid: u32,
    system: PathBuf,
    esp: Option<PathBuf>,
    dedicated: Vec<PathBuf>,
    memory_mib: Option<u32>,
    vcpus: Option<u8>,
    network: Option<Network>,
}

fn parse(args: &[OsString]) -> Result<Args> {
    let (mut uid, mut system, mut esp, mut dedicated) = (None, None, None, Vec::new());
    let (mut memory_mib, mut vcpus, mut network) = (None, None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it
            .next()
            .with_context(|| format!("{flag:?} needs a value"))?;
        match flag.to_str() {
            Some("--uid") if uid.is_none() => {
                uid = Some(value.to_str().context("uid")?.parse::<u32>()?);
            }
            Some("--system") if system.is_none() => system = Some(PathBuf::from(value)),
            Some("--esp") if esp.is_none() => esp = Some(PathBuf::from(value)),
            Some("--dedicated") => dedicated.push(PathBuf::from(value)),
            Some("--memory-mib") if memory_mib.is_none() => {
                memory_mib = Some(value.to_str().context("memory")?.parse::<u32>()?);
            }
            Some("--vcpus") if vcpus.is_none() => {
                vcpus = Some(value.to_str().context("vcpus")?.parse::<u8>()?);
            }
            Some("--network") if network.is_none() => {
                let name = value.to_str().context("network")?;
                network = Some(Network::from_name(name).with_context(|| {
                    format!("--network is one of {}", Network::NAMES.join(", "))
                })?);
            }
            _ => bail!("unexpected or repeated argument {flag:?}"),
        }
    }
    let uid = uid.context("--uid is required")?;
    ensure!(
        uid != 0,
        "enroll for the desktop user who starts the VM, not root"
    );
    Ok(Args {
        uid,
        system: system.context("--system is required")?,
        esp,
        dedicated,
        memory_mib,
        vcpus,
        network,
    })
}

/// A partition named by its device node, resolved through sysfs to its disk
/// and GPT entry number. Links such as /dev/disk/by-partuuid are followed.
#[derive(Debug, PartialEq, Eq)]
struct Part {
    node: String,
    number: u32,
}

fn partition(path: &Path) -> Result<Part> {
    let real = fs::canonicalize(path).with_context(|| format!("{}", path.display()))?;
    let m = fs::metadata(&real)?;
    ensure!(
        real.starts_with("/dev/") && m.file_type().is_block_device(),
        "{} is not a block device",
        path.display()
    );
    let sys = Path::new("/sys/dev/block")
        .join(survey::dev(m.rdev()).to_string())
        .canonicalize()?;
    let number = fs::read_to_string(sys.join("partition"))
        .with_context(|| format!("{} is not a partition", path.display()))?
        .trim()
        .parse()?;
    let disk = sys.parent().context("partition without a disk")?;
    let node = disk
        .file_name()
        .and_then(|n| n.to_str())
        .context("disk name")?
        .to_owned();
    ensure!(
        Path::new("/sys/block").join(&node).canonicalize()? == disk,
        "{} is not a partition of a whole disk",
        path.display()
    );
    Ok(Part { node, number })
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    // SAFETY: the buffer is writable for N bytes.
    let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), N, 0) };
    ensure!(n == N as isize, "getrandom");
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A random version-4 GUID in GPT's on-disk byte order.
fn new_guid(mut b: [u8; 16]) -> [u8; 16] {
    b[7] = (b[7] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

pub(super) fn is_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Create a missing root-owned directory, or check an existing one: no
/// link, owned by root and no more open than `mode`.
fn root_dir(path: &Path, mode: u32) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        root_dir(parent, 0o755)?;
    }
    match DirBuilder::new().mode(mode).create(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        other => other?,
    }
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 & !mode == 0,
        "{} must be a root-owned directory with mode {mode:o} or stricter",
        path.display()
    );
    Ok(())
}

fn remove(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => {
            registry::sync_dir(path.parent().context("parent")?)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn root() -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "enrollment must run as root"
    );
    ensure!(
        std::env::var_os("LISTEN_FDS").is_none(),
        "enrollment does not run inside the socket service"
    );
    Ok(())
}

pub fn enroll(args: &[OsString]) -> Result<()> {
    root()?;
    let a = parse(args)?;
    let system = partition(&a.system)?;
    let sys = Path::new("/sys/block").join(&system.node);
    let kernel = linux::kernel_disk(&sys)?;
    let mut source = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&kernel.path)?;
    let meta = source.metadata()?;
    ensure!(meta.file_type().is_block_device() && survey::dev(meta.rdev()) == kernel.device);
    let table = strict::read(&mut source, kernel.geometry)?;
    let guid_of = |path: &Path| -> Result<Guid> {
        let part = partition(path)?;
        ensure!(
            part.node == system.node,
            "{} is not on the Windows disk {}",
            path.display(),
            kernel.path
        );
        Ok(table
            .partitions
            .iter()
            .find(|p| p.number == part.number)
            .context("partition missing from the GPT")?
            .unique_guid)
    };
    let system_guid = guid_of(&a.system)?;
    let esp_guid = match &a.esp {
        Some(path) => guid_of(path)?,
        None => {
            let esps: Vec<_> = table
                .partitions
                .iter()
                .filter(|p| p.type_guid == types::EFI_SYSTEM)
                .collect();
            match esps.as_slice() {
                [one] => one.unique_guid,
                [] => bail!(
                    "the Windows disk {} has no EFI system partition",
                    kernel.path
                ),
                _ => bail!(
                    "the Windows disk {} has several EFI system partitions: name one with --esp",
                    kernel.path
                ),
            }
        }
    };
    let dedicated = a
        .dedicated
        .iter()
        .map(|p| guid_of(p))
        .collect::<Result<Vec<_>>>()?;
    let host = survey::host_size()?;
    let (memory, cpus) = survey::default_size(host);
    let (memory_mib, vcpus) = (a.memory_mib.unwrap_or(memory), a.vcpus.unwrap_or(cpus));
    survey::check_size(memory_mib, vcpus, host)?;
    let network = a.network.unwrap_or_default();
    ensure!(
        network != Network::Internet || Path::new("/usr/bin/passt").is_file(),
        "the default network needs passt: install it, or enroll with --network none"
    );
    let wwid = survey::wwid(&sys)?;
    ensure!(
        policy::identifier(&wwid) && policy::identifier(&system.node),
        "the disk has no usable hardware identifier"
    );
    let gpt_sha256 = survey::fingerprint(&mut source, &kernel)?;
    let installation = Installation {
        source: table,
        system: system_guid,
        esp: esp_guid,
        dedicated: dedicated.clone(),
    };
    let scan = survey::scan(&mut source, &kernel, None)?;
    let layout = validate(&mut source, &kernel, &scan, &installation)?;
    // Refuse before writing anything if T9's preparation is missing.
    let prepare_sha256 = wada_core::firewall::prepared::fingerprint(&mut source, &layout)?;
    let seed = random::<36>()?;
    let id = hex(&seed[..16]);
    let private_guid = new_guid(seed[16..32].try_into()?);
    let volume_id = u32::from_le_bytes(seed[32..36].try_into()?);
    let slot = layout
        .table()
        .partitions
        .iter()
        .find(|p| p.unique_guid == esp_guid)
        .context("ESP slot")?
        .number;
    let private = PrivateEsp {
        slot,
        guid: Guid::from_bytes(private_guid),
    };
    let (image, manifest) =
        wada_core::firewall::esp::build_esp(&layout, &mut source, private, volume_id)?;
    let record = Enrollment {
        uid: a.uid,
        node: system.node.clone(),
        wwid,
        gpt_sha256,
        system: system_guid.to_string(),
        esp: esp_guid.to_string(),
        dedicated: dedicated.iter().map(ToString::to_string).collect(),
        private_guid,
        private_sha256: format!("{:x}", Sha256::digest(&image)),
        volume_id,
        source_generation: manifest.source_generation,
        prepare_sha256,
        memory_mib,
        vcpus,
        network,
    };
    drop(layout);
    drop(source);

    root_dir(Path::new(INSTALLATIONS), 0o700)?;
    root_dir(Path::new(ENROLLED), 0o755)?;
    root_dir(Path::new(PRIVATE), 0o700)?;
    let record_path = Path::new(INSTALLATIONS).join(&id);
    let esp_path = Path::new(PRIVATE).join(format!("{id}.esp"));
    let index_path = Path::new(ENROLLED).join(&id);
    let written = (|| -> Result<()> {
        let dir = PrivateDir::open(Path::new(PRIVATE))?;
        dir.create_writable(&format!("{id}.esp"), &image)?;
        registry::write_atomic(&record_path, &serde_json::to_vec_pretty(&record)?, false)?;
        // Prove the service accepts it, with the reader and survey a launch uses.
        let config = survey::enroll(&id, a.uid)?;
        survey::survey(&config, &id, &hex(&random::<16>()?))?;
        let index = json!({
            "uid": a.uid,
            "system": a.system,
            "disk": kernel.path,
        });
        write_public(&index_path, &serde_json::to_vec_pretty(&index)?)
    })();
    if let Err(error) = written {
        for path in [&index_path, &record_path, &esp_path] {
            if let Err(e) = remove(path) {
                eprintln!("could not remove {}: {e:#}", path.display());
            }
        }
        return Err(error.context("enrollment refused; nothing was kept"));
    }
    println!(
        "{}",
        json!({
            "id": id,
            "disk": kernel.path,
            "system": a.system,
            "record": record_path,
            "private_esp": esp_path,
            "memory_mib": memory_mib,
            "vcpus": vcpus,
            "network": record.network,
        })
    );
    Ok(())
}

fn write_public(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("parent")?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(data)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)?;
    registry::sync_dir(dir)
}

/// Undo an enrollment: remove its record, private ESP and index entry.
/// Refuse while any session of it is unfinished, including one that needs
/// recovery. The VM's firmware variables and TPM are kept.
pub fn unenroll(args: &[OsString]) -> Result<()> {
    root()?;
    let [id] = args else {
        bail!("usage: --unenroll <id>")
    };
    let id = id.to_str().context("id")?;
    ensure!(is_id(id), "an enrollment ID is 32 lowercase hex digits");
    if Path::new(REGISTRY).exists() {
        for r in registry::records(Path::new(REGISTRY))? {
            ensure!(
                r.consent.enrollment != id || r.phase == Phase::Released,
                "a session of this enrollment is {:?}; stop it or recover it first",
                r.phase
            );
        }
    }
    let mut removed = Vec::new();
    for path in [
        Path::new(ENROLLED).join(id),
        Path::new(INSTALLATIONS).join(id),
        Path::new(PRIVATE).join(format!("{id}.esp")),
    ] {
        if remove(&path)? {
            removed.push(path);
        }
    }
    ensure!(!removed.is_empty(), "no enrollment {id}");
    let kept: Vec<_> = [
        Path::new("/var/lib/wada/vms").join(id),
        Path::new("/var/lib/swtpm/wada").join(id),
    ]
    .into_iter()
    .filter(|p| p.exists())
    .collect();
    println!("{}", json!({"removed": removed, "kept": kept}));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_only_known_single_flags() {
        let a = parse(&args(&[
            "--uid",
            "1000",
            "--system",
            "/dev/nvme0n1p3",
            "--dedicated",
            "/dev/nvme0n1p4",
        ]))
        .unwrap();
        assert_eq!(
            a,
            Args {
                uid: 1000,
                system: "/dev/nvme0n1p3".into(),
                esp: None,
                dedicated: vec!["/dev/nvme0n1p4".into()],
                memory_mib: None,
                vcpus: None,
                network: None,
            }
        );
        let sized = parse(&args(&[
            "--uid",
            "1000",
            "--system",
            "/dev/sda3",
            "--memory-mib",
            "8192",
            "--vcpus",
            "4",
            "--network",
            "none",
        ]))
        .unwrap();
        assert_eq!((sized.memory_mib, sized.vcpus), (Some(8192), Some(4)));
        assert_eq!(sized.network, Some(Network::Off));
        for bad in [
            &["--uid", "0", "--system", "/dev/sda3"][..],
            &["--system", "/dev/sda3"],
            &["--uid", "1000"],
            &["--uid", "1000", "--uid", "1001", "--system", "/dev/sda3"],
            &["--uid", "1000", "--system", "/dev/sda3", "--table", "x"],
            &["--uid", "1000", "--system"],
            &[
                "--uid",
                "1000",
                "--system",
                "/dev/sda3",
                "--network",
                "host",
            ],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sizes_leave_the_host_room() {
        use survey::{check_size, default_size};
        assert_eq!(default_size((16384, 8)), (8192, 4));
        assert_eq!(default_size((65536, 32)), (16384, 8));
        assert_eq!(default_size((8192, 4)), (4096, 2));
        assert_eq!(default_size((4096, 2)), (2048, 2));
        assert_eq!(default_size((3072, 1)), (1024, 1));
        for host in [(16384, 8), (65536, 32), (8192, 4), (4096, 2), (3072, 1)] {
            let (m, c) = default_size(host);
            assert!(check_size(m, c, host).is_ok(), "{host:?}");
        }
        assert!(check_size(15000, 4, (16384, 8)).is_err());
        assert!(check_size(4096, 9, (16384, 8)).is_err());
        assert!(check_size(512, 1, (16384, 8)).is_err());
        assert!(check_size(4096, 0, (16384, 8)).is_err());
    }

    #[test]
    fn new_guids_are_random_version_4() {
        let g = new_guid([0xff; 16]);
        assert_eq!((g[7] >> 4, g[8] >> 6), (4, 0b10));
        let g = new_guid([0; 16]);
        assert_eq!((g[7], g[8]), (0x40, 0x80));
        let text = Guid::from_bytes(g).to_string();
        assert_eq!(text.as_bytes()[14], b'4', "{text}");
    }

    #[test]
    fn ids_are_32_lowercase_hex_digits() {
        assert!(is_id(&hex(&[0xab; 16])));
        assert!(!is_id("ABABABABABABABABABABABABABABABAB"));
        assert!(!is_id("abab"));
        assert!(!is_id("../../../../../etc/passwdxxxxxxxx"));
    }

    #[test]
    fn a_non_device_is_not_a_partition() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x");
        fs::write(&file, b"").unwrap();
        assert!(partition(&file).is_err());
        assert!(partition(Path::new("/dev/null")).is_err());
    }
}
