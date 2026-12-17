use std::env;
use std::io::{self, Write};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use wada_core::gpt::strict;

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "BitLocker is checked for Windows guests on Linux"
)]
fn doctor_on_dual_boot_images() -> Result<()> {
    let path = env::var_os("PATH").unwrap_or_default();
    let missing: Vec<_> = ["bash", "sgdisk", "mkfs.vfat", "mkfs.ntfs", "mkfs.btrfs"]
        .into_iter()
        .filter(|tool| !env::split_paths(&path).any(|dir| dir.join(tool).is_file()))
        .collect();
    if !missing.is_empty() {
        let missing = missing.join(", ");
        if env::var("WADA_REQUIRE_IMAGE_TOOLS").as_deref() == Ok("1") {
            bail!("required image tools missing: {missing}");
        }
        // Write directly so the skip is visible even with cargo test's output capture.
        writeln!(
            io::stderr(),
            "Skipping doctor image tests, missing: {missing}"
        )?;
        return Ok(());
    }

    // Build one image at a time to keep peak disk usage down.
    check_image(None, "ntfs")?;
    check_image(Some("bitlocker"), "bit-locker")
}

fn check_image(mode: Option<&str>, windows_fs: &str) -> Result<()> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let image = dir.path().join("dual.img");
    let build = Command::new("bash")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/make-test-image.sh"
        ))
        .arg(&image)
        .args(mode)
        .env("TMPDIR", dir.path())
        .output()?;
    ensure!(
        build.status.success(),
        "building {windows_fs} image failed ({}): {}",
        build.status,
        String::from_utf8_lossy(&build.stderr)
    );

    // Check both GPT copies produced by sgdisk independently of doctor's
    // deliberately tolerant scan. These files use 512-byte logical blocks.
    let mut file = std::fs::File::open(&image)?;
    let geometry = strict::Geometry {
        bytes: file.metadata()?.len(),
        logical: 512,
        physical: 512,
        alignment_offset: 0,
    };
    assert_eq!(strict::read(&mut file, geometry)?.partitions.len(), 4);

    let output = Command::new(env!("CARGO_BIN_EXE_wada"))
        .args(["doctor", "--image"])
        .arg(&image)
        .arg("--json")
        .output()?;
    let report: Value = serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "invalid JSON for {windows_fs} ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
    })?;

    println!(
        "{windows_fs}: verdict {}, {}",
        report["verdict"], output.status
    );
    let expected_exit = match report["verdict"].as_str() {
        Some("blocked") => 2,
        Some("ready") => 0,
        other => bail!("unexpected verdict for {windows_fs}: {other:?}"),
    };
    assert_eq!(output.status.code(), Some(expected_exit), "{windows_fs}");

    let disks = report["disks"].as_array().context("missing disks")?;
    assert_eq!(disks.len(), 1);
    assert_eq!(disks[0]["table"], "gpt");
    let partitions = disks[0]["partitions"]
        .as_array()
        .context("missing partitions")?;
    assert_eq!(partitions.len(), 4);
    for (number, role, filesystem) in [
        (1, "esp", "fat"),
        (2, "microsoft-reserved", "unknown"),
        (3, "windows-volume", windows_fs),
        (4, "linux-volume", "btrfs"),
    ] {
        let part = partitions
            .iter()
            .find(|p| p["number"] == number)
            .with_context(|| format!("missing partition {number}"))?;
        assert_eq!(part["role"], role, "partition {number}");
        assert_eq!(part["filesystem"], filesystem, "partition {number}");
    }

    let systems = report["systems"].as_array().context("missing systems")?;
    assert_eq!(systems.len(), 2);
    for kind in ["windows", "linux"] {
        assert!(
            systems.iter().any(|s| s["kind"] == kind),
            "missing {kind} system"
        );
    }

    let findings = report["findings"].as_array().context("missing findings")?;
    let has_bitlocker = findings.iter().any(|f| f["code"] == "bitlocker");
    assert_eq!(has_bitlocker, mode == Some("bitlocker"), "{windows_fs}");
    Ok(())
}
