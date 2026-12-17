use std::collections::BTreeSet;
use std::io::Cursor;

use super::*;
use crate::fat::{Fat32, parse_boot_sector};

const MIB: u64 = 1 << 20;

fn options(mib: u64, sector: u64) -> FormatOptions {
    FormatOptions {
        volume_bytes: mib * MIB,
        sector_size: sector,
        volume_id: 0x5eed_7007,
        hidden_sectors: 2048,
        min_free_bytes: 0,
    }
}

#[test]
fn chooses_cluster_sizes_from_the_fat32_table() {
    let spc = |mib: u64, sector: u64| Layout::new(mib * MIB, sector).unwrap().sectors_per_cluster;
    assert_eq!(spc(100, 512), 1);
    assert_eq!(spc(260, 512), 1);
    assert_eq!(spc(261, 512), 8);
    assert_eq!(spc(8 << 10, 512), 8);
    assert_eq!(spc(9 << 10, 512), 16);
    assert_eq!(spc(20 << 10, 512), 32);
    assert_eq!(spc(40 << 10, 512), 64);
    assert_eq!(spc(260, 4096), 1);
    assert_eq!(spc(9 << 10, 4096), 2);
    for (mib, sector) in [(100, 512), (300, 512), (260, 4096), (9 << 10, 4096)] {
        let l = Layout::new(mib * MIB, sector).unwrap();
        assert!(l.fat_sectors * sector / 4 >= l.clusters + 2);
        // One FAT sector less could not cover the clusters it would free.
        let fewer = l.fat_sectors - 1;
        let clusters = (l.total_sectors - RESERVED_SECTORS - FATS * fewer) / l.sectors_per_cluster;
        assert!(fewer * sector / 4 < clusters + 2, "{mib} MiB, {sector}");
    }
}

#[test]
fn refuses_volumes_fat32_cannot_describe() {
    // A 100 MiB ESP on a 4Kn disk has under 65525 clusters of one sector.
    let e = Layout::new(100 * MIB, 4096).unwrap_err();
    assert!(
        matches!(e, FormatError::TooSmall { clusters, .. } if clusters < MIN_CLUSTERS),
        "{e}"
    );
    assert!(e.to_string().contains("65525"));
    for (bytes, sector) in [
        (100 * MIB, 1024),
        (100 * MIB + 512, 4096),
        (100 * MIB + 1, 512),
    ] {
        assert!(matches!(
            Layout::new(bytes, sector),
            Err(FormatError::Geometry)
        ));
    }
    assert!(matches!(
        Layout::new(16 * 512, 512),
        Err(FormatError::TooSmall { .. })
    ));
    assert!(matches!(
        Layout::new((u64::from(u32::MAX) + 1) * 512, 512),
        Err(FormatError::TooLarge)
    ));

    // The smallest 512-byte volume FAT32 allows, found by counting up.
    let mut sectors = MIN_CLUSTERS + RESERVED_SECTORS;
    while Layout::new(sectors * 512, 512).is_err() {
        sectors += 1;
    }
    let l = Layout::new(sectors * 512, 512).unwrap();
    assert_eq!(l.clusters, MIN_CLUSTERS);
    assert!(matches!(
        Layout::new((sectors - 1) * 512, 512),
        Err(FormatError::TooSmall { .. })
    ));
}

#[test]
fn makes_names_as_windows_does() {
    let plain = plain_short_name;
    assert_eq!(plain("BCD"), Some((*b"BCD        ", Some(0))));
    assert_eq!(
        plain("bootmgfw.efi"),
        Some((*b"BOOTMGFWEFI", Some(LOWER_BASE | LOWER_EXT)))
    );
    assert_eq!(
        plain("memtest.EFI"),
        Some((*b"MEMTEST EFI", Some(LOWER_BASE)))
    );
    assert_eq!(plain("BOOT.efi"), Some((*b"BOOT    EFI", Some(LOWER_EXT))));
    assert_eq!(plain("123.efi"), Some((*b"123     EFI", Some(LOWER_EXT))));
    // Mixed case fits 8.3 but needs a long name to keep its spelling.
    assert_eq!(plain("Boot"), Some((*b"BOOT       ", None)));
    assert_eq!(plain("en-US"), Some((*b"EN-US      ", None)));
    for name in [
        "bootmgfw.efi.mui",
        "verylongname",
        "a b",
        ".hidden",
        "a+b",
        "café",
        "x.abcd",
    ] {
        assert_eq!(plain(name), None, "{name}");
    }

    assert_eq!(
        basis_name("A Long Name.txt"),
        ("ALONGNAM".into(), "TXT".into())
    );
    assert_eq!(
        basis_name("bootmgfw.efi.mui"),
        ("BOOTMGFW".into(), "MUI".into())
    );
    assert_eq!(basis_name(".bashrc"), ("BASHRC".into(), "".into()));
    assert_eq!(
        basis_name("a+b;c=d.tar.gz"),
        ("A_B_C_D".into(), "GZ".into())
    );
    assert_eq!(basis_name("café.text"), ("CAF_".into(), "TEX".into()));

    let mut checksum_entry = [0; ENTRY];
    checksum_entry[..11].copy_from_slice(b"ALONGN~1TXT");
    let long = long_entries("A Long Name.txt", b"ALONGN~1TXT");
    assert_eq!(long.len(), 2);
    assert_eq!((long[0][0], long[1][0]), (0x42, 0x01));
    assert!(
        long.iter()
            .all(|e| e[13] == short_checksum(&checksum_entry))
    );
    // Thirteen units fill one piece exactly: no terminator, no padding.
    let exact = long_entries("Exactly13.efi", b"EXACTL~1EFI");
    assert_eq!(exact.len(), 1);
    assert_eq!(&exact[0][30..32], &u16::from(b'i').to_le_bytes());
    for bad in [
        "", ".", "..", "a.", "a ", "a:b", "a\u{1}", "a*", "a|b", "a\"b",
    ] {
        assert!(!valid_long_name(bad), "{bad:?}");
    }
    assert!(!valid_long_name(&"x".repeat(256)));
    assert!(valid_long_name(&"x".repeat(255)));
}

#[test]
fn numbers_colliding_short_names_from_one() {
    let files: Vec<(String, Vec<u8>)> = [
        "Long File Name One.txt",
        "LONGFI~1.TXT",
        "Long File Name Two.txt",
        "longfilename.txt",
        "Boot",
    ]
    .iter()
    .map(|n| (format!(r"\d\{n}"), n.as_bytes().to_vec()))
    .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let mut root = build_tree(&refs).unwrap();
    let Node::Dir(d) = &mut root.children.get_mut("D").unwrap().node else {
        panic!("not a directory");
    };
    assign_short_names(d, r"\d").unwrap();
    let short = |name: &str| {
        let c = &d.children[&name.to_uppercase()];
        (String::from_utf8(c.short.to_vec()).unwrap(), c.long)
    };
    // The literal 8.3 name keeps ~1; generated ones take the next free tails
    // in name order.
    assert_eq!(short("LONGFI~1.TXT"), ("LONGFI~1TXT".into(), false));
    assert_eq!(
        short("Long File Name One.txt"),
        ("LONGFI~2TXT".into(), true)
    );
    assert_eq!(
        short("Long File Name Two.txt"),
        ("LONGFI~3TXT".into(), true)
    );
    assert_eq!(short("longfilename.txt"), ("LONGFI~4TXT".into(), true));
    assert_eq!(short("Boot"), ("BOOT       ".into(), true));

    // Tails grow and shorten the base: ~10 leaves room for five characters.
    let many: Vec<(String, Vec<u8>)> = (0..12)
        .map(|i| (format!("Same long prefix {i:02}.efi"), vec![]))
        .collect();
    let refs: Vec<(&str, &[u8])> = many
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let mut root = build_tree(&refs).unwrap();
    assign_short_names(&mut root, "").unwrap();
    let shorts: BTreeSet<String> = root
        .children
        .values()
        .map(|c| String::from_utf8(c.short.to_vec()).unwrap())
        .collect();
    assert!(shorts.contains("SAMELO~9EFI"));
    assert!(shorts.contains("SAMEL~10EFI"));
    assert!(shorts.contains("SAMEL~12EFI"));
    assert_eq!(shorts.len(), 12);
}

#[test]
fn refuses_bad_trees() {
    let opts = options(100, 512);
    let one = |path: &str| format(&opts, &[(path, b"x".as_slice())]).unwrap_err();
    assert!(matches!(one(r"\EFI\a:b"), FormatError::Name(n) if n == "a:b"));
    assert!(matches!(one(r"\\"), FormatError::Name(_)));
    assert!(matches!(one(r"\EFI\trailing."), FormatError::Name(_)));
    let deep = format!("{}\\file", "\\d".repeat(MAX_DEPTH));
    assert!(matches!(one(&deep), FormatError::TooDeep(_)));
    let ok = format!("{}\\file", "\\d".repeat(MAX_DEPTH - 1));
    format(&opts, &[(&ok, b"x")]).unwrap();

    let two = |a: &str, b: &str| format(&opts, &[(a, b"x".as_slice()), (b, b"y")]).unwrap_err();
    assert!(matches!(two(r"\a\b", r"\A\B"), FormatError::Duplicate(_)));
    assert!(matches!(two(r"\a\b", r"\a\b"), FormatError::Duplicate(_)));
    assert!(matches!(two(r"\a\b", r"\a"), FormatError::Duplicate(_)));
    assert!(matches!(two(r"\a", r"\a\b"), FormatError::Duplicate(_)));
    // One directory spelled two ways: no guessing which to keep.
    assert!(matches!(
        two(r"\EFI\a", r"\efi\b"),
        FormatError::Duplicate(_)
    ));
}

#[test]
fn refuses_files_that_do_not_fit_or_leave_too_little_free() {
    let opts = options(100, 512);
    let available = Layout::new(opts.volume_bytes, 512).unwrap().clusters * 512;
    let big = vec![1; available as usize];
    // The root directory needs a cluster too.
    let e = format(&opts, &[("big", &big)]).unwrap_err();
    assert!(
        matches!(e, FormatError::DoesNotFit { needed, available: a } if needed == available + 512 && a == available),
        "{e}"
    );
    let fits = &big[..available as usize - 512];
    let full = format(&opts, &[("big", fits)]).unwrap();
    let fat = Fat32::open(Cursor::new(&full), full.len() as u64).unwrap();
    assert_eq!(fat.free_bytes(), 0);

    let needed = 16 * MIB;
    let opts = FormatOptions {
        min_free_bytes: needed,
        ..opts
    };
    let leaves = &big[..(available - needed) as usize];
    let e = format(&opts, &[("big", leaves)]).unwrap_err();
    assert!(
        matches!(e, FormatError::NotEnoughFree { free, needed: n } if free == needed - 512 && n == needed),
        "{e}"
    );
    let leaves = &big[..(available - needed - 512) as usize];
    let volume = format(&opts, &[("big", leaves)]).unwrap();
    let fat = Fat32::open(Cursor::new(&volume), volume.len() as u64).unwrap();
    assert_eq!(fat.free_bytes(), needed);
}

#[test]
fn writes_the_documented_boot_sector_and_reproducible_bytes() {
    let files: [(&str, &[u8]); 1] = [(r"\EFI\Microsoft\Boot\BCD", b"regf")];
    let volume = format(&options(100, 512), &files).unwrap();
    assert_eq!(volume, format(&options(100, 512), &files).unwrap());
    assert_eq!(volume.len() as u64, 100 * MIB);
    let g = parse_boot_sector(&volume, volume.len() as u64).unwrap();
    assert_eq!(
        (
            g.bytes_per_sector,
            g.reserved_sectors,
            g.fats,
            g.root_cluster
        ),
        (512, 32, 2, 2)
    );
    assert_eq!(g.volume_id, 0x5eed_7007);
    assert_eq!(&volume[..3], &[0xeb, 0x58, 0x90]);
    assert!(volume[90..510].iter().all(|&b| b == 0));
    assert_eq!(volume[21], MEDIA);
    assert_eq!(&volume[71..82], LABEL);
    assert_eq!(&volume[28..32], &2048u32.to_le_bytes());
    assert_eq!(&volume[48..52], &[1, 0, 6, 0]);
    assert_eq!(&volume[..512], &volume[6 * 512..7 * 512]);
    assert_eq!(&volume[512..1024], &volume[7 * 512..8 * 512]);
    assert_eq!(&volume[512..516], b"RRaA");
    let free = u32::from_le_bytes(volume[512 + 488..512 + 492].try_into().unwrap());
    let fat = Fat32::open(Cursor::new(&volume), volume.len() as u64).unwrap();
    assert_eq!(u64::from(free) * 512, fat.free_bytes());
}

#[cfg(unix)]
mod oracles {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use super::*;
    use crate::testutil::have_tools;

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u32).wrapping_mul(31).wrapping_add(u32::from(seed)) as u8)
            .collect()
    }

    fn tools() -> bool {
        have_tools("FAT writer oracles", &["fsck.vfat", "mdir", "mcopy"])
    }

    fn mtools(tool: &str, image: &Path) -> Command {
        let mut command = Command::new(tool);
        // UTF-8, so mtools shows and takes long names that are not ASCII.
        command
            .env("MTOOLS_SKIP_CHECK", "1")
            .env("LC_ALL", "C.UTF-8")
            .arg("-i")
            .arg(image);
        command
    }

    fn run(command: &mut Command) -> String {
        let out = command.output().expect("start tool");
        assert!(
            out.status.success(),
            "{command:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// fsck.fat finds nothing to fix and counts the clusters the reader does.
    fn fsck(image: &Path, volume: &[u8]) {
        let out = run(Command::new("fsck.vfat").arg("-n").arg(image));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "fsck.fat reported problems:\n{out}");
        let counts = lines[1].split_whitespace().rev().nth(1).unwrap();
        let (used, total) = counts.split_once('/').unwrap();
        let fat = Fat32::open(Cursor::new(volume), volume.len() as u64).unwrap();
        let g = fat.geometry();
        assert_eq!(total.parse::<u64>().unwrap(), g.clusters);
        let free = g.clusters - used.parse::<u64>().unwrap();
        assert_eq!(free * g.cluster_bytes(), fat.free_bytes());
    }

    /// Writes the volume, then checks it with fsck.fat, mtools and the reader.
    fn check(dir: &Path, options: &FormatOptions, files: &[(String, Vec<u8>)]) -> Vec<u8> {
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        let volume = format(options, &refs).unwrap();
        assert_eq!(volume.len() as u64, options.volume_bytes);
        let image = dir.join(format!("format-{}.img", options.sector_size));
        fs::write(&image, &volume).unwrap();
        fsck(&image, &volume);

        // mtools lists exactly these files, with their long names.
        let listed: BTreeSet<String> = run(mtools("mdir", &image).args(["-/", "-b", "::"]))
            .lines()
            .filter(|l| !l.ends_with('/'))
            .map(str::to_owned)
            .collect();
        let expected: BTreeSet<String> = files
            .iter()
            .map(|(p, _)| format!("::{}", p.replace('\\', "/")))
            .collect();
        assert_eq!(listed, expected);
        let out = dir.join("out");
        for (path, bytes) in files {
            let _ = fs::remove_file(&out);
            run(mtools("mcopy", &image)
                .arg(format!("::{}", path.replace('\\', "/")))
                .arg(&out));
            assert_eq!(&fs::read(&out).unwrap(), bytes, "{path}");
        }

        let mut fat = Fat32::open(Cursor::new(&volume), volume.len() as u64).unwrap();
        assert_eq!(fat.geometry().volume_id, options.volume_id);
        assert_eq!(fat.geometry().bytes_per_sector, options.sector_size);
        let found = fat.files().unwrap();
        let mut want: Vec<&(String, Vec<u8>)> = files.iter().collect();
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(found.len(), want.len());
        for (file, (path, bytes)) in found.iter().zip(want) {
            assert_eq!(&file.path, path);
            assert_eq!(&fat.read_file(&file.entry).unwrap(), bytes);
        }
        assert!(!fat.cross_linked().unwrap());
        volume
    }

    fn tree(cluster: usize) -> Vec<(String, Vec<u8>)> {
        let boot = r"\EFI\Microsoft\Boot";
        let deep: String = (1..MAX_DEPTH).map(|i| format!("\\level {i}")).collect();
        let mut files = vec![
            (format!(r"{boot}\bootmgfw.efi"), pattern(1_500_000, 1)),
            (format!(r"{boot}\BCD"), pattern(32 << 10, 2)),
            (format!(r"{boot}\en-US\bootmgfw.efi.mui"), pattern(5000, 3)),
            (format!(r"{boot}\Fonts\wgl4_boot.ttf"), pattern(40_000, 4)),
            (format!(r"{boot}\empty.log"), Vec::new()),
            (format!(r"{boot}\one cluster.bin"), pattern(cluster, 5)),
            (format!(r"{boot}\CLUSTER.BIN"), pattern(cluster + 1, 6)),
            (format!(r"{boot}\memtest.EFI"), pattern(10, 7)),
            (format!(r"{boot}\Exactly13.efi"), pattern(13, 8)),
            (
                format!(r"{boot}\A name of exactly twenty-six"),
                pattern(26, 9),
            ),
            (format!(r"{boot}\Long File Name One.txt"), pattern(1, 10)),
            (format!(r"{boot}\Long File Name Two.txt"), pattern(2, 11)),
            (format!(r"{boot}\LONGFI~1.TXT"), pattern(3, 12)),
            (format!(r"{boot}\.hidden"), pattern(4, 13)),
            (format!(r"{boot}\naïve résumé.txt"), pattern(5, 14)),
            (format!("{deep}\\bottom.txt"), pattern(6, 15)),
            (r"\top".into(), Vec::new()),
        ];
        // Enough entries that a directory takes several clusters.
        for i in 0..40 {
            files.push((format!(r"\many\a file with a long name {i}"), vec![i]));
        }
        files
    }

    #[test]
    fn fsck_mtools_and_the_reader_accept_what_it_writes() {
        if !tools() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for (sector, mib) in [(512, 100), (4096, 300)] {
            let opts = options(mib, sector);
            let cluster = Layout::new(opts.volume_bytes, sector)
                .unwrap()
                .cluster_bytes() as usize;
            check(dir.path(), &opts, &tree(cluster));
        }
        // A volume over 260 MiB with 512-byte sectors uses 4 KiB clusters.
        let opts = options(300, 512);
        check(dir.path(), &opts, &tree(4096));
    }

    #[test]
    fn mtools_reads_files_by_their_generated_short_names() {
        if !tools() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let files: Vec<(String, Vec<u8>)> = [
            ("Long File Name One.txt", "one"),
            ("LONGFI~1.TXT", "literal"),
            ("Long File Name Two.txt", "two"),
            ("bootmgfw.efi.mui", "mui"),
        ]
        .iter()
        .map(|(n, b)| (format!(r"\d\{n}"), b.as_bytes().to_vec()))
        .collect();
        let opts = options(100, 512);
        check(dir.path(), &opts, &files);
        let image = dir.path().join("format-512.img");
        let out = dir.path().join("short");
        for (short, bytes) in [
            ("LONGFI~1.TXT", "literal"),
            ("LONGFI~2.TXT", "one"),
            ("LONGFI~3.TXT", "two"),
            ("BOOTMG~1.MUI", "mui"),
        ] {
            let _ = fs::remove_file(&out);
            run(mtools("mcopy", &image)
                .arg(format!("::/D/{short}"))
                .arg(&out));
            assert_eq!(fs::read(&out).unwrap(), bytes.as_bytes(), "{short}");
        }
        // mdir shows lowercase 8.3 names from the NT case flags alone.
        let listing = run(mtools("mdir", &image).arg("::/"));
        assert!(listing.contains("WADA-ESP"), "{listing}");
    }

    #[test]
    fn picks_the_cluster_size_mkfs_fat_picks() {
        if !have_tools("FAT cluster sizes", &["mkfs.vfat"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("mkfs.img");
        for (mib, sector) in [
            (100, 512),
            (260, 512),
            (261, 512),
            (260, 4096),
            (2000, 4096),
            (9000, 512),
        ] {
            let _ = fs::remove_file(&image);
            // Sparse: mkfs.fat writes only the metadata.
            fs::File::create_new(&image)
                .unwrap()
                .set_len(mib * MIB)
                .unwrap();
            run(Command::new("mkfs.vfat")
                .args(["-F", "32", "-S", &sector.to_string()])
                .arg(&image));
            let mut boot = [0; 512];
            std::io::Read::read_exact(&mut fs::File::open(&image).unwrap(), &mut boot).unwrap();
            let ours = Layout::new(mib * MIB, sector).unwrap();
            assert_eq!(
                ours.sectors_per_cluster,
                u64::from(boot[13]),
                "{mib} MiB, {sector}"
            );
        }
    }

    #[test]
    fn fsck_accepts_the_smallest_fat32_volume() {
        if !tools() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut sectors = MIN_CLUSTERS + RESERVED_SECTORS;
        while Layout::new(sectors * 512, 512).is_err() {
            sectors += 1;
        }
        let opts = FormatOptions {
            volume_bytes: sectors * 512,
            ..options(0, 512)
        };
        check(
            dir.path(),
            &opts,
            &[(r"\EFI\Microsoft\Boot\BCD".into(), pattern(100, 1))],
        );
    }
}
