use std::{
    env, fs,
    io::{self, Cursor},
    process::Command,
};
use wada_core::{
    fat::format::{FormatOptions, format},
    vhdx::write_fixed,
};

#[test]
fn qemu_round_trips_a_fat_volume() -> Result<(), Box<dyn std::error::Error>> {
    let raw = format(
        &FormatOptions {
            volume_bytes: 40 << 20,
            sector_size: 512,
            volume_id: 42,
            hidden_sectors: 0,
            min_free_bytes: 0,
        },
        &[("EFI/BOOT/BOOTX64.EFI", b"test payload")],
    )?;
    let dir = tempfile::tempdir()?;
    let mut image = fs::File::create(dir.path().join("disk.vhdx"))?;
    write_fixed(&mut Cursor::new(&raw), &mut image, b"test disk")?;
    drop(image);

    for args in [
        &["check", "-f", "vhdx", "disk.vhdx"][..],
        &[
            "convert",
            "-f",
            "vhdx",
            "-O",
            "raw",
            "disk.vhdx",
            "disk.raw",
        ],
    ] {
        let result = Command::new("qemu-img")
            .current_dir(dir.path())
            .args(args)
            .output();
        if matches!(&result,Err(e) if e.kind()==io::ErrorKind::NotFound)
            && env::var("WADA_REQUIRE_IMAGE_TOOLS").as_deref() != Ok("1")
        {
            eprintln!("Skipping VHDX round trip because qemu-img is unavailable");
            return Ok(());
        }
        let output = result?;
        assert!(
            output.status.success(),
            "qemu-img {args:?} failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(
        fs::read(dir.path().join("disk.raw"))? == raw,
        "converted FAT bytes differ"
    );
    Ok(())
}
