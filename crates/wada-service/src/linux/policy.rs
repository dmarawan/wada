//! No edits to fstab, units or existing policy. Install exactly one early
//! selector, reject pre-existing overrides, and recompute the original udev
//! properties from the distribution rules on release.
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};

use super::registry::{sync_dir, write_atomic};
use super::survey::{Partition, Summary};

const RULES: &str = "/etc/udev/rules.d";

pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-:".contains(&c))
}

pub fn rules(wwid: &str, session: &str, parts: &[Partition]) -> Result<String> {
    ensure!(identifier(wwid) && identifier(session));
    let mut lines = String::new();
    for p in parts.iter().filter(|p| p.writable) {
        for attr in ["wwid", "device/wwid"] {
            lines.push_str(&format!(r#"SUBSYSTEM=="block", ENV{{DEVTYPE}}=="partition", ATTR{{partition}}=="{}", ATTRS{{{attr}}}=="{wwid}", ENV{{WADA_GUEST}}="{session}"
"#,p.slot));
        }
    }
    ensure!(!lines.is_empty());
    Ok(lines)
}

fn command(tool: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(tool)
        .env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .output()?;
    ensure!(
        out.status.success(),
        "{tool}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

fn udev(args: &[&str]) -> Result<String> {
    command("/usr/bin/udevadm", args)
}

fn properties(device: &str) -> Result<String> {
    udev(&[
        "info",
        "--query=property",
        &format!("/sys/dev/block/{device}"),
    ])
}

fn targets(summary: &Summary, dev: u64) -> bool {
    let number = format!("{}:{}", libc::major(dev), libc::minor(dev));
    summary.device == number
        || summary
            .partitions
            .iter()
            .any(|p| p.writable && p.device == number)
}

fn check_path(summary: &Summary, path: &Path) -> Result<()> {
    let m = fs::metadata(path)?;
    let dev = if m.file_type().is_block_device() {
        m.rdev()
    } else {
        m.dev()
    };
    ensure!(!targets(summary, dev), "conflicting input or alias");
    Ok(())
}

fn check_source(summary: &Summary, spec: &str) -> Result<()> {
    // Never guess about an unresolved alias or escaped device specification.
    ensure!(!spec.is_empty() && !spec.contains('\\'));
    if let Some((key, value)) = spec.split_once('=') {
        let key = key.to_ascii_lowercase();
        ensure!(matches!(
            key.as_str(),
            "uuid" | "label" | "partuuid" | "partlabel"
        ));
        let value = value.trim_matches('"');
        ensure!(!value.contains('/'));
        check_path(
            summary,
            &Path::new("/dev/disk").join(format!("by-{key}")).join(value),
        )?;
    } else if spec.starts_with("/dev/") {
        check_path(summary, Path::new(spec))?;
    }
    Ok(())
}

fn reject_automounts(summary: &Summary) -> Result<()> {
    for line in fs::read_to_string("/etc/fstab")?.lines() {
        if let Some(spec) = line
            .split('#')
            .next()
            .and_then(|s| s.split_whitespace().next())
        {
            check_source(summary, spec)?;
        }
    }
    // Include dormant definitions, generated fstab units and transient
    // automounts. An automount's backing source is on the paired .mount.
    let mut units = std::collections::BTreeSet::new();
    for list in ["list-unit-files", "list-units"] {
        let output = command(
            "/usr/bin/systemctl",
            &[
                list,
                "--type=mount,automount",
                "--all",
                "--plain",
                "--no-legend",
                "--no-pager",
            ],
        )?;
        for unit in output.lines().filter_map(|l| l.split_whitespace().next()) {
            if let Some(base) = unit.strip_suffix(".automount") {
                units.insert(format!("{base}.mount"));
            } else {
                ensure!(unit.ends_with(".mount"));
                units.insert(unit.to_owned());
            }
        }
    }
    for unit in units {
        let what = command(
            "/usr/bin/systemctl",
            &["show", "--property=What", "--value", "--", &unit],
        )?;
        check_source(summary, what.trim())?;
    }
    Ok(())
}

/// A process or descriptor that disappears during the scan cannot hold the
/// device, so `NotFound` skips it. Every other error still refuses.
fn gone<T>(result: std::io::Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn check_users(summary: &Summary) -> Result<()> {
    // Check every visible mount namespace and open descriptor. Missing
    // permission or incomplete evidence must never mean "unused".
    let mut namespaces = std::collections::HashSet::new();
    for proc in fs::read_dir("/proc")? {
        let proc = proc?;
        let Ok(pid) = proc.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let dir = proc.path();
        let Some(namespace) = gone(fs::read_link(dir.join("ns/mnt")))? else {
            continue;
        };
        // Record a namespace only once its mounts were read: a process that
        // exits first must not hide the others sharing its namespace.
        if !namespaces.contains(&namespace) {
            let Some(mounts) = gone(fs::read_to_string(dir.join("mountinfo")))? else {
                continue;
            };
            ensure!(!mounts.is_empty());
            for line in mounts.lines() {
                let device = line.split_whitespace().nth(2).context("mountinfo")?;
                ensure!(
                    device != summary.device
                        && !summary
                            .partitions
                            .iter()
                            .any(|p| p.writable && p.device == device),
                    "mounted in another namespace"
                );
            }
            namespaces.insert(namespace);
        }
        if pid == std::process::id() {
            continue;
        }
        let Some(fds) = gone(fs::read_dir(dir.join("fd")))? else {
            continue;
        };
        for entry in fds {
            let Some(meta) = gone(fs::metadata(entry?.path()))? else {
                continue;
            };
            if meta.file_type().is_block_device() {
                ensure!(
                    !targets(summary, meta.rdev()),
                    "another process has the device open"
                );
            }
        }
    }
    let swaps = fs::read_to_string("/proc/swaps")?;
    ensure!(swaps.starts_with("Filename"));
    for line in swaps.lines().skip(1) {
        let path = line.split_whitespace().next().context("swap path")?;
        check_path(summary, Path::new(path))?;
    }
    Ok(())
}

fn baseline(props: &str) -> Result<()> {
    ensure!(
        !props.lines().any(|line| line.starts_with("UDISKS_IGNORE=")
            || line.starts_with("SYSTEMD_READY=")
            || line.starts_with("WADA_")),
        "pre-existing automount policy"
    );
    Ok(())
}

pub fn preflight(summary: &Summary) -> Result<()> {
    reject_automounts(summary)?;
    check_users(summary)?;
    for p in summary.partitions.iter().filter(|p| p.writable) {
        baseline(&properties(&p.device)?)?;
        let sys = Path::new("/sys/dev/block").join(&p.device);
        ensure!(fs::read_dir(sys.join("holders"))?.next().is_none());
    }
    Ok(())
}

fn path(id: &str) -> PathBuf {
    Path::new(RULES).join(format!("08-wada-{id}.rules"))
}

fn refresh(summary: &Summary, id: &str, guarded: bool) -> Result<()> {
    udev(&["control", "--reload"])?;
    for p in summary.partitions.iter().filter(|p| p.writable) {
        let sys = Path::new("/sys/dev/block").join(&p.device).canonicalize()?;
        let parent = sys.parent().context("missing parent")?;
        ensure!(fs::read_to_string(parent.join("diskseq"))?.trim() == summary.sequence.to_string());
        ensure!(fs::read_to_string(sys.join("partition"))?.trim() == p.slot.to_string());
        udev(&[
            "trigger",
            "--action=change",
            "--settle",
            sys.to_str().context("sysfs path")?,
        ])?;
        let props = properties(&p.device)?;
        if guarded {
            for key in [
                "UDISKS_IGNORE=1",
                "SYSTEMD_READY=0",
                "DM_UDEV_DISABLE_OTHER_RULES_FLAG=1",
                &format!("WADA_GUEST={id}"),
            ] {
                ensure!(props.lines().any(|s| s == key), "suppression failed: {key}");
            }
        } else {
            baseline(&props)?;
        }
    }
    Ok(())
}

pub fn suppress(summary: &Summary, id: &str) -> Result<()> {
    write_atomic(&path(id), summary.rules.as_bytes(), false)?;
    refresh(summary, id, true)
}

pub fn release(summary: &Summary, id: &str) -> Result<()> {
    let rule = path(id);
    ensure!(
        fs::symlink_metadata(&rule)?.is_file() && fs::read_to_string(&rule)? == summary.rules,
        "refusing to remove foreign policy"
    );
    refresh(summary, id, true)?;
    fs::remove_file(rule)?;
    sync_dir(Path::new(RULES))?;
    refresh(summary, id, false)
}

pub fn guarded(summary: &Summary, id: &str) -> Result<()> {
    reject_automounts(summary)?;
    check_users(summary)?;
    ensure!(fs::read_to_string(path(id))? == summary.rules);
    for p in summary.partitions.iter().filter(|p| p.writable) {
        let props = properties(&p.device)?;
        for key in [
            "UDISKS_IGNORE=1",
            "SYSTEMD_READY=0",
            "DM_UDEV_DISABLE_OTHER_RULES_FLAG=1",
            &format!("WADA_GUEST={id}"),
        ] {
            ensure!(props.lines().any(|s| s == key), "lost policy {key}");
        }
    }
    Ok(())
}

pub fn synthetic(device: &str) -> Result<()> {
    let props = properties(device)?;
    for key in [
        "WADA_SYNTHETIC=1",
        "UDISKS_IGNORE=1",
        "SYSTEMD_READY=0",
        "DM_UDEV_DISABLE_OTHER_RULES_FLAG=1",
    ] {
        ensure!(
            props.lines().any(|s| s == key),
            "synthetic {device} missing {key}"
        );
    }
    ensure!(
        !props.lines().any(|s| s.starts_with("ID_FS_TYPE=")
            || s.starts_with("DEVLINKS=") && s.contains("/dev/disk/")
            || s.starts_with("TAGS=") && s.contains(":uaccess:")),
        "synthetic alias or tag"
    );
    let name = Path::new("/sys/dev/block").join(device).canonicalize()?;
    let node =
        fs::symlink_metadata(Path::new("/dev").join(name.file_name().context("missing node")?))?;
    ensure!(
        node.file_type().is_block_device()
            && node.uid() == 0
            && node.gid() == 0
            && node.mode() & 0o7777 == 0o600
            && super::survey::dev(node.rdev()).to_string() == device,
        "synthetic node ownership"
    );
    Ok(())
}

pub fn settle() -> Result<()> {
    udev(&["settle", "--timeout=10"])?;
    Ok(())
}
