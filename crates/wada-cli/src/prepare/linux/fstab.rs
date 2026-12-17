//! `/etc/fstab`. In the VM only the guest's own partitions exist, so a mount
//! of a Windows partition fails there, and systemd drops a boot whose fstab
//! mount fails into emergency mode unless the mount says `nofail`.

use std::fs;
use std::ops::Range;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};

use super::Change;
use super::files::{self, at};

pub const PATH: &str = "/etc/fstab";
/// Options that let the boot go on without the partition, after at most ten
/// seconds of waiting for it instead of systemd's default ninety.
pub const GUARD: [&str; 2] = ["nofail", "x-systemd.device-timeout=10s"];
/// Filesystems only Windows partitions carry on a dual boot.
const WINDOWS_TYPES: [&str; 5] = ["ntfs", "ntfs3", "ntfs-3g", "lowntfs-3g", "exfat"];
/// Where an EFI system partition is usually mounted.
const ESP_MOUNTS: [&str; 3] = ["/boot", "/efi", "/boot/efi"];

/// An active line: a mount, not a comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The line's byte range in the file, without its line break.
    pub line: Range<usize>,
    pub source: String,
    /// Decoded: fstab writes a space as `\040`.
    pub target: String,
    pub fstype: String,
    pub options: Option<Range<usize>>,
    /// Where to insert options when the line has none.
    pub fstype_end: usize,
}

impl Entry {
    fn options<'a>(&self, text: &'a str) -> &'a str {
        self.options.clone().map_or("defaults", |r| &text[r])
    }

    fn swap(&self) -> bool {
        self.fstype == "swap"
    }
}

fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let value = (bytes[i + 1] - b'0') as u32 * 64
                + (bytes[i + 2] - b'0') as u32 * 8
                + (bytes[i + 3] - b'0') as u32;
            out.push(value as u8);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every active entry, with byte positions into `text`. Lines with fewer than
/// three fields are left alone, like comments.
pub fn parse(text: &str) -> Vec<Entry> {
    let mut entries = vec![];
    let mut start = 0;
    for raw in text.split_inclusive('\n') {
        let end = start + raw.trim_end_matches(['\n', '\r']).len();
        let line = &text[start..end];
        let mut fields = vec![];
        let mut field: Option<usize> = None;
        for (i, c) in line.char_indices().chain([(line.len(), ' ')]) {
            match (c.is_ascii_whitespace(), field) {
                (true, Some(s)) => {
                    fields.push(start + s..start + i);
                    field = None;
                }
                (false, None) => field = Some(i),
                _ => {}
            }
        }
        if fields.len() >= 3 && !text[fields[0].clone()].starts_with('#') {
            entries.push(Entry {
                line: start..end,
                source: text[fields[0].clone()].to_owned(),
                target: unescape(&text[fields[1].clone()]),
                fstype: text[fields[2].clone()].to_ascii_lowercase(),
                options: fields.get(3).cloned(),
                fstype_end: fields[2].end,
            });
        }
        start += raw.len();
    }
    entries
}

fn normalize(target: &str) -> &str {
    match target.trim_end_matches('/') {
        "" => "/",
        t => t,
    }
}

pub fn read(root: &Path) -> Result<Vec<u8>> {
    files::read_optional(&at(root, PATH)?)?.context("/etc/fstab is missing")
}

pub fn replace(root: &Path, expected: &[u8], new: &[u8]) -> Result<()> {
    ensure!(
        read(root)? == expected,
        "/etc/fstab changed while Wada was working. Review it and run wada prepare again"
    );
    files::replace(root, PATH, new)
}

/// What booting from a different ESP means for this system.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Boot {
    /// FAT mounts that hold the kernels or initramfs images.
    pub kernel_mounts: Vec<String>,
    pub warnings: Vec<String>,
}

fn kernel_images(dir: &Path, depth: u32) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let kind = entry.file_type().ok();
        if kind.is_some_and(|k| k.is_dir()) {
            depth > 0 && kernel_images(&entry.path(), depth - 1)
        } else {
            name.starts_with("vmlinuz")
                || name.starts_with("initramfs-")
                || name.starts_with("initrd")
                || (dir.ends_with("EFI/Linux") && name.ends_with(".efi"))
        }
    })
}

/// Finds FAT partitions at the usual ESP mount points, from fstab and from
/// the mounts in effect (systemd mounts an ESP that fstab does not list).
pub fn boot(root: &Path) -> Result<Boot> {
    let mut vfat = vec![];
    let fstab = String::from_utf8_lossy(&read(root)?).into_owned();
    let mounts = files::read_optional(&at(root, "/proc/mounts")?)?
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    for text in [&fstab, &mounts] {
        for entry in parse(text) {
            let target = normalize(&entry.target).to_owned();
            if entry.fstype == "vfat"
                && ESP_MOUNTS.contains(&target.as_str())
                && !vfat.contains(&target)
            {
                vfat.push(target);
            }
        }
    }
    vfat.sort();
    let mut boot = Boot::default();
    for target in vfat {
        if kernel_images(&at(root, &target)?, 3) {
            boot.warnings.push(format!(
                "Your kernels and initramfs images are on the FAT partition (EFI system partition) at {target}. The VM sees a private copy of the ESP with a new UUID, not this partition, so Wada leaves this mount alone: the VM stops in emergency mode rather than running with an empty {target}, where a kernel update would land in the wrong place and break the native boot. Booting this Linux in Wada's VM is not supported yet (task T42). Never update the kernel while it runs as a VM."
            ));
            boot.kernel_mounts.push(target);
        } else {
            boot.warnings.push(format!(
                "The EFI system partition is mounted at {target}. The VM sees a private copy with a new UUID, so this mount fails there and the boot stops in emergency mode (task T42). Your kernels are elsewhere, so you may add --guard {target}; then do not install boot loader updates while running as a VM."
            ));
        }
    }
    Ok(boot)
}

#[derive(Debug)]
pub struct FstabPlan {
    pub change: Option<Change>,
    pub notes: Vec<String>,
}

/// Adds the guard options to every Windows filesystem entry and to the
/// `guards` mount points. Never `/`, swap, or a mount holding the kernels.
pub fn plan(root: &Path, guards: &[String], kernel_mounts: &[String]) -> Result<FstabPlan> {
    let bytes = read(root)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("/etc/fstab is not UTF-8 text; Wada only edits UTF-8"))?;
    let entries = parse(&text);
    let mut notes = vec![];
    let mut chosen: Vec<&Entry> = vec![];
    for guard in guards {
        ensure!(
            guard.starts_with('/'),
            "--guard {guard}: give the mount point, such as /mnt/data"
        );
        let guard = normalize(guard);
        ensure!(
            guard != "/",
            "--guard /: the root filesystem is never made optional"
        );
        ensure!(
            !kernel_mounts.iter().any(|m| m == guard),
            "--guard {guard}: this mount holds your kernels; see the warning about the EFI system partition"
        );
        let matching = entries
            .iter()
            .filter(|e| normalize(&e.target) == guard)
            .collect::<Vec<_>>();
        let [entry] = matching.as_slice() else {
            bail!(
                "--guard {guard}: /etc/fstab has {} entries for this mount point, expected one",
                matching.len()
            );
        };
        ensure!(
            !entry.swap(),
            "--guard {guard}: swap entries are never changed"
        );
        chosen.push(entry);
    }
    for entry in &entries {
        if WINDOWS_TYPES.contains(&entry.fstype.as_str())
            && normalize(&entry.target) != "/"
            && !chosen.contains(&entry)
        {
            chosen.push(entry);
        }
    }
    chosen.sort_by_key(|e| e.line.start);

    let mut after = String::with_capacity(text.len() + 64 * chosen.len());
    let mut copied = 0;
    for entry in chosen {
        let options = entry.options(&text);
        let list = options.split(',').collect::<Vec<_>>();
        if list.contains(&"noauto") {
            notes.push(format!("{} is not mounted at boot (noauto)", entry.target));
            continue;
        }
        ensure!(
            !options.contains('"'),
            "the options of {} in /etc/fstab contain quotes, which Wada does not edit. Add {} by hand",
            entry.target,
            GUARD.join(",")
        );
        let missing = GUARD
            .into_iter()
            .filter(|g| {
                let key = g.split('=').next().unwrap_or(g);
                !list.iter().any(|o| o.split('=').next() == Some(key))
            })
            .collect::<Vec<_>>();
        if missing.is_empty() {
            notes.push(format!("{} is already optional", entry.target));
            continue;
        }
        let (at, insert) = match &entry.options {
            Some(range) => (range.end, format!(",{}", missing.join(","))),
            None => (entry.fstype_end, format!(" {}", missing.join(","))),
        };
        after.push_str(&text[copied..at]);
        after.push_str(&insert);
        copied = at;
    }
    after.push_str(&text[copied..]);
    let change = (after != text).then(|| Change::Fstab {
        before_sha256: files::sha256(text.as_bytes()),
        after_sha256: files::sha256(after.as_bytes()),
        before: text,
        after,
    });
    Ok(FstabPlan { change, notes })
}

/// Lines of `wrote` that are gone or differ (-) and new lines (+).
pub fn difference(wrote: &str, current: &str) -> String {
    let old = wrote.lines().collect::<Vec<_>>();
    let new = current.lines().collect::<Vec<_>>();
    let mut out = vec![];
    out.extend(
        old.iter()
            .filter(|l| !new.contains(l))
            .map(|l| format!("    - {l}")),
    );
    out.extend(
        new.iter()
            .filter(|l| !old.contains(l))
            .map(|l| format!("    + {l}")),
    );
    if out.is_empty() {
        out.push("    (only line order, blank lines or line endings differ)".into());
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prepare::linux::tests::Fake;

    const ARCH: &str = "# /etc/fstab: static file system information.\n\
        #\n\
        # <file system> <dir> <type> <options> <dump> <pass>\n\
        UUID=0a1b\t/         \text4  \trw,relatime\t0 1\n\
        \n\
        UUID=0C5E-1D2F  /boot   vfat    rw,relatime,fmask=0022,dmask=0022 0 2\n\
        UUID=4E6A0C3F6A0C2771 /mnt/win  ntfs3  defaults,uid=1000   0 0\n\
        /swapfile none swap defaults 0 0\n\
        UUID=9f9f /home ext4 defaults 0 2\n\
        LABEL=Data\t/mnt/My\\040Data\tntfs-3g\n\
        /dev/sdb1 /media/usb exfat noauto,user 0 0\n\
        UUID=77 /mnt/games ntfs nofail 0 0";

    fn planned(text: &str, guards: &[&str]) -> Result<(Option<String>, Vec<String>)> {
        let fake = Fake::new();
        fake.write(PATH, text);
        let guards = guards.iter().map(|g| g.to_string()).collect::<Vec<_>>();
        let plan = plan(fake.root(), &guards, &["/boot".into()])?;
        let after = plan.change.map(|c| match c {
            Change::Fstab { before, after, .. } => {
                assert_eq!(before, text);
                after
            }
            Change::File { .. } => unreachable!(),
        });
        Ok((after, plan.notes))
    }

    #[test]
    fn parses_fields_with_tabs_comments_and_escapes() {
        let entries = parse(ARCH);
        let targets = entries
            .iter()
            .map(|e| e.target.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            targets,
            [
                "/",
                "/boot",
                "/mnt/win",
                "none",
                "/home",
                "/mnt/My Data",
                "/media/usb",
                "/mnt/games"
            ]
        );
        assert_eq!(entries[2].options(ARCH), "defaults,uid=1000");
        assert_eq!(entries[5].options(ARCH), "defaults");
        assert_eq!(entries[5].fstype, "ntfs-3g");
    }

    #[test]
    fn guards_windows_mounts_and_keeps_every_other_byte() {
        let (after, notes) = planned(ARCH, &[]).unwrap();
        let after = after.unwrap();
        let expected = ARCH
            .replace(
                "defaults,uid=1000   0 0",
                "defaults,uid=1000,nofail,x-systemd.device-timeout=10s   0 0",
            )
            .replace(
                "/mnt/My\\040Data\tntfs-3g",
                "/mnt/My\\040Data\tntfs-3g nofail,x-systemd.device-timeout=10s",
            )
            .replace(
                "/mnt/games ntfs nofail 0 0",
                "/mnt/games ntfs nofail,x-systemd.device-timeout=10s 0 0",
            );
        assert_eq!(after, expected);
        assert!(
            notes
                .iter()
                .any(|n| n.contains("/media/usb is not mounted at boot"))
        );
    }

    #[test]
    fn keeps_trailing_newline_crlf_and_existing_timeouts() {
        let text =
            "UUID=1 / ext4 defaults 0 1\r\nUUID=2 /w ntfs ro,x-systemd.device-timeout=3 0 0\r\n";
        let (after, _) = planned(text, &[]).unwrap();
        assert_eq!(
            after.unwrap(),
            "UUID=1 / ext4 defaults 0 1\r\nUUID=2 /w ntfs ro,x-systemd.device-timeout=3,nofail 0 0\r\n"
        );
        let done = "UUID=2 /w ntfs nofail,x-systemd.device-timeout=10s 0 0\n";
        let (after, notes) = planned(done, &[]).unwrap();
        assert_eq!(after, None);
        assert_eq!(notes, ["/w is already optional"]);
    }

    #[test]
    fn guard_flag_root_swap_and_kernel_mounts() {
        let (after, _) = planned(ARCH, &["/home/"]).unwrap();
        let after = after.unwrap();
        assert!(
            after.contains("UUID=9f9f /home ext4 defaults,nofail,x-systemd.device-timeout=10s 0 2")
        );
        // `/`, swap and /boot are untouched.
        assert!(after.contains("UUID=0a1b\t/         \text4  \trw,relatime\t0 1\n"));
        assert!(after.contains("/swapfile none swap defaults 0 0\n"));
        assert!(after.contains("vfat    rw,relatime,fmask=0022,dmask=0022 0 2\n"));

        for (guard, message) in [
            ("/", "never made optional"),
            ("none", "give the mount point"),
            ("/mnt/absent", "0 entries"),
            ("/boot", "holds your kernels"),
        ] {
            let err = planned(ARCH, &[guard]).unwrap_err().to_string();
            assert!(err.contains(message), "{guard}: {err}");
        }
        let swap = "/dev/sda3 /swap swap defaults 0 0\n";
        assert!(
            planned(swap, &["/swap"])
                .unwrap_err()
                .to_string()
                .contains("swap")
        );
        let quoted = "UUID=2 /w ntfs context=\"a,b\" 0 0\n";
        assert!(
            planned(quoted, &[])
                .unwrap_err()
                .to_string()
                .contains("quotes")
        );
    }

    #[test]
    fn nothing_to_guard_and_non_utf8() {
        let text = "UUID=1 / ext4 defaults 0 1";
        assert_eq!(planned(text, &[]).unwrap().0, None);
        let fake = Fake::new();
        fs::write(fake.root().join("etc/fstab"), b"# caf\xe9\n").unwrap();
        assert!(plan(fake.root(), &[], &[]).is_err());
    }

    #[test]
    fn warns_about_an_esp_holding_kernels_or_not() {
        let fake = Fake::new();
        fake.write(PATH, ARCH);
        fake.write("/boot/vmlinuz-linux", "");
        let found = boot(fake.root()).unwrap();
        assert_eq!(found.kernel_mounts, ["/boot"]);
        assert!(found.warnings[0].contains("kernels and initramfs images are on the FAT"));

        let fake = Fake::new();
        fake.write(
            PATH,
            "UUID=1 / ext4 defaults 0 1\nUUID=AB /boot/efi vfat umask=0077 0 1\n",
        );
        fake.write("/boot/efi/EFI/ubuntu/shimx64.efi", "");
        fake.write("/boot/vmlinuz-6.8.0-45-generic", "");
        let found = boot(fake.root()).unwrap();
        assert!(found.kernel_mounts.is_empty());
        assert!(found.warnings[0].contains("--guard /boot/efi"));

        // An ESP that systemd mounted without an fstab entry, with UKIs.
        let fake = Fake::new();
        fake.write(PATH, "UUID=1 / ext4 defaults 0 1\n");
        fake.write("/proc/mounts", "/dev/nvme0n1p1 /efi vfat rw 0 0\n");
        fake.write("/efi/EFI/Linux/arch-linux.efi", "");
        assert_eq!(boot(fake.root()).unwrap().kernel_mounts, ["/efi"]);

        let fake = Fake::new();
        fake.write(PATH, "UUID=1 / ext4 defaults 0 1\n");
        assert_eq!(boot(fake.root()).unwrap(), Boot::default());
    }

    #[test]
    fn difference_lists_changed_lines() {
        let d = difference("a\nb\n", "a\nc\n");
        assert_eq!(d, "    - b\n    + c");
        assert!(difference("a\n", "a").contains("line endings"));
    }
}
