//! Whole-run tests on fake systems in temporary directories. Commands are
//! recorded, never run.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};

use super::*;

/// A fake system root.
pub struct Fake(tempfile::TempDir);

impl Fake {
    /// The directories every Linux has, and a root-only fstab.
    pub fn new() -> Self {
        let fake = Self(tempfile::tempdir().unwrap());
        for dir in [
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/run/systemd/system",
            "/var/lib",
            "/boot",
        ] {
            fake.dir(dir);
        }
        fake.write("/etc/fstab", "UUID=1 / ext4 defaults 0 1\n");
        fake
    }

    /// An Arch install: mkinitcpio with presets, kernels in /usr/lib/modules
    /// with virtio as modules, and the ESP at /boot holding the kernels.
    pub fn arch() -> Self {
        let fake = Self::new();
        fake.write(
            "/usr/bin/mkinitcpio",
            "#!/bin/bash\n_f_config=/etc/mkinitcpio.conf\n_d_config=\"${_f_config}.d\"\n",
        );
        fake.write(
            "/etc/mkinitcpio.conf",
            "MODULES=()\nHOOKS=(base systemd autodetect microcode modconf kms keyboard sd-vconsole block filesystems fsck)\n",
        );
        fake.write(
            "/etc/mkinitcpio.d/linux.preset",
            "#ALL_config=\"/etc/mkinitcpio.conf\"\nALL_kver=\"/boot/vmlinuz-linux\"\nPRESETS=('default')\n",
        );
        fake.kernel(
            "/usr/lib/modules",
            "6.12.1-arch1-1",
            &[],
            &initramfs::MODULES,
        );
        fake
    }

    pub fn root(&self) -> &Path {
        self.0.path()
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root().join(path.trim_start_matches('/'))
    }

    pub fn dir(&self, path: &str) {
        fs::create_dir_all(self.path(path)).unwrap();
    }

    pub fn write(&self, path: &str, contents: &str) {
        let full = self.path(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, contents).unwrap();
    }

    pub fn symlink(&self, path: &str, target: &str) {
        let full = self.path(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        symlink(target, full).unwrap();
    }

    pub fn kernel(&self, base: &str, release: &str, builtin: &[&str], loadable: &[&str]) {
        let dir = format!("{base}/{release}");
        let paths = |modules: &[&str], ext: &str| {
            modules
                .iter()
                .map(|m| match *m {
                    "virtio_blk" => format!("kernel/drivers/block/virtio_blk.ko{ext}"),
                    m => format!("kernel/drivers/virtio/{m}.ko{ext}"),
                })
                .collect::<Vec<_>>()
        };
        let mut builtin_list = paths(builtin, "");
        builtin_list.push("kernel/drivers/tty/vt/vt.ko".into());
        self.write(
            &format!("{dir}/modules.builtin"),
            &(builtin_list.join("\n") + "\n"),
        );
        let mut dep = paths(loadable, ".zst")
            .into_iter()
            .map(|p| format!("{p}: kernel/drivers/virtio/virtio_ring.ko.zst"))
            .collect::<Vec<_>>();
        dep.push("kernel/fs/ext4/ext4.ko.zst: kernel/fs/jbd2/jbd2.ko.zst".into());
        self.write(&format!("{dir}/modules.dep"), &(dep.join("\n") + "\n"));
    }

    /// Every entry under the root: kind, mode, and contents or link target.
    pub fn snapshot(&self) -> BTreeMap<PathBuf, (String, u32, Vec<u8>)> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, (String, u32, Vec<u8>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                let key = path.strip_prefix(base).unwrap().to_owned();
                let mode = meta.mode();
                if meta.is_symlink() {
                    let target = fs::read_link(&path).unwrap();
                    out.insert(
                        key,
                        (
                            "link".into(),
                            mode,
                            target.into_os_string().into_encoded_bytes(),
                        ),
                    );
                } else if meta.is_dir() {
                    out.insert(key, ("dir".into(), mode, vec![]));
                    walk(base, &path, out);
                } else {
                    out.insert(key, ("file".into(), mode, fs::read(&path).unwrap()));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(self.root(), self.root(), &mut out);
        out
    }

    pub fn read(&self, path: &str) -> String {
        fs::read_to_string(self.path(path)).unwrap()
    }
}

/// Records commands instead of running them. `fail` makes the n-th fail.
#[derive(Default)]
pub struct Recorder {
    pub commands: Vec<String>,
    pub virt: Option<String>,
    pub fail: Option<usize>,
}

impl System for Recorder {
    fn run(&mut self, argv: &[&str]) -> Result<()> {
        self.commands.push(argv.join(" "));
        ensure!(self.fail != Some(self.commands.len()), "injected failure");
        Ok(())
    }

    fn detect_virt(&mut self) -> Option<String> {
        self.virt.clone()
    }
}

const ARCH_FSTAB: &str = "# Static information about the filesystems.\n\
    UUID=0a1b\t/\text4\trw,relatime\t0 1\n\
    UUID=0C5E-1D2F\t/boot\tvfat\trw,relatime,fmask=0022,dmask=0022\t0 2\n\
    UUID=4E6A0C3F6A0C2771  /mnt/windows  ntfs3  uid=1000,gid=1000  0 0\n\
    UUID=9f9f /mnt/shared ext4 defaults 0 2\n\
    /swapfile none swap defaults 0 0\n";

/// Arch with a Windows mount, an extra guarded mount and hardware services.
fn prepared_arch() -> Fake {
    let fake = Fake::arch();
    fake.write("/etc/fstab", ARCH_FSTAB);
    fake.write("/boot/vmlinuz-linux", "kernel");
    fake.write("/usr/lib/systemd/system/thermald.service", "[Unit]\n");
    fake.write("/usr/lib/systemd/system/nvidia-suspend.service", "[Unit]\n");
    fake.write("/usr/lib/systemd/system/fprintd.service", "[Unit]\n");
    fake.symlink("/etc/systemd/system/fprintd.service", "/dev/null");
    fake.write(
        "/usr/lib/systemd/system/power-profiles-daemon.service",
        "[Unit]\n",
    );
    // The user's own drop-in directory for one of them.
    fake.write(
        "/etc/systemd/system/nvidia-suspend.service.d/local.conf",
        "[Unit]\n",
    );
    fake
}

fn guards() -> Vec<String> {
    vec!["/mnt/shared".into()]
}

fn request(apply: bool, undo: bool) -> Request {
    Request {
        apply,
        undo,
        legacy_display: false,
        yes: true,
        guards: if undo { vec![] } else { guards() },
    }
}

fn plain(apply: bool, undo: bool) -> Request {
    Request {
        guards: vec![],
        ..request(apply, undo)
    }
}

fn run(fake: &Fake, request: &Request, euid: u32, system: &mut Recorder) -> Result<String> {
    let mut out = vec![];
    let mut confirm = |_: &str| -> Result<bool> { panic!("--yes skips the prompt") };
    execute(fake.root(), request, euid, system, &mut confirm, &mut out)?;
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn plans_the_whole_arch_system() {
    let fake = prepared_arch();
    let plan = inspect(fake.root(), &guards()).unwrap();
    assert_eq!(plan.generator, Some(Generator::Mkinitcpio));
    assert!(plan.daemon_reload);
    assert_eq!(
        plan.commands(fake.root()),
        [
            &["systemctl", "daemon-reload"][..],
            &["mkinitcpio", "-P"][..]
        ]
    );
    let paths = plan
        .changes
        .iter()
        .map(|c| match c {
            Change::File { path, .. } => path.as_str(),
            Change::Fstab { .. } => "/etc/fstab",
        })
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            "/etc/mkinitcpio.conf.d/wada.conf",
            "/etc/fstab",
            "/etc/systemd/system/thermald.service.d/90-wada.conf",
            "/etc/systemd/system/nvidia-suspend.service.d/90-wada.conf",
        ]
    );
    assert!(plan.warnings[0].contains("FAT partition (EFI system partition) at /boot"));
    assert!(
        plan.notes
            .contains(&"fprintd.service is masked, so it never starts".into())
    );
}

#[test]
fn dry_run_changes_nothing_and_runs_nothing() {
    let fake = prepared_arch();
    let before = fake.snapshot();
    let mut system = Recorder::default();
    let out = run(&fake, &request(false, false), 1000, &mut system).unwrap();
    assert!(out.contains("Dry run"), "{out}");
    assert!(
        out.contains("Create /etc/mkinitcpio.conf.d/wada.conf: MODULES+=(virtio_pci virtio_blk)")
    );
    assert!(
        out.contains(
            "+ UUID=9f9f /mnt/shared ext4 defaults,nofail,x-systemd.device-timeout=10s 0 2"
        )
    );
    assert!(out.contains("Run mkinitcpio -P"));
    assert!(out.contains("WARNING: Your kernels"));
    assert_eq!(fake.snapshot(), before);
    assert!(system.commands.is_empty());
}

#[test]
fn apply_then_undo_restores_every_byte() {
    let fake = prepared_arch();
    let before = fake.snapshot();
    let mut system = Recorder::default();
    let out = run(&fake, &request(true, false), 0, &mut system).unwrap();
    assert!(out.contains("Prepared this Linux"), "{out}");
    assert_eq!(
        system.commands,
        ["systemctl daemon-reload", "mkinitcpio -P"]
    );

    assert!(
        fake.read("/etc/mkinitcpio.conf.d/wada.conf")
            .contains("MODULES+=(virtio_pci virtio_blk)")
    );
    let fstab = fake.read("/etc/fstab");
    assert_eq!(
        fstab,
        ARCH_FSTAB
            .replace(
                "uid=1000,gid=1000  0 0",
                "uid=1000,gid=1000,nofail,x-systemd.device-timeout=10s  0 0"
            )
            .replace(
                "ext4 defaults 0 2",
                "ext4 defaults,nofail,x-systemd.device-timeout=10s 0 2"
            )
    );
    assert_eq!(
        fake.read("/etc/systemd/system/thermald.service.d/90-wada.conf"),
        services::CONTENTS
    );
    assert!(
        !fake
            .root()
            .join("etc/systemd/system/fprintd.service.d")
            .exists()
    );
    let journal = journal::load(fake.root()).unwrap().unwrap();
    assert_eq!(journal.changes.len(), 4);
    assert_eq!(journal.ran, ["systemctl daemon-reload", "mkinitcpio -P"]);

    // A second apply and a fresh dry run both refuse while prepared.
    let err = run(&fake, &request(true, false), 0, &mut system).unwrap_err();
    assert!(err.to_string().contains("already prepared"));
    assert!(run(&fake, &request(false, false), 0, &mut system).is_err());

    system.commands.clear();
    let out = run(&fake, &request(false, true), 0, &mut system).unwrap();
    assert!(
        out.contains("Remove /etc/mkinitcpio.conf.d/wada.conf"),
        "{out}"
    );
    assert_eq!(
        system.commands,
        ["systemctl daemon-reload", "mkinitcpio -P"]
    );
    assert_eq!(fake.snapshot(), before);
    let err = run(&fake, &request(false, true), 0, &mut system).unwrap_err();
    assert!(err.to_string().contains("no Linux preparation journal"));
}

#[test]
fn undo_refuses_a_changed_file_and_changes_nothing() {
    let fake = prepared_arch();
    let mut system = Recorder::default();
    run(&fake, &request(true, false), 0, &mut system).unwrap();
    fake.write(
        "/etc/systemd/system/thermald.service.d/90-wada.conf",
        "[Unit]\nConditionVirtualization=no\nDescription=edited\n",
    );
    let changed = fake.snapshot();
    system.commands.clear();
    let err = format!(
        "{:#}",
        run(&fake, &request(false, true), 0, &mut system).unwrap_err()
    );
    assert!(
        err.contains("thermald.service.d/90-wada.conf changed after Wada wrote it"),
        "{err}"
    );
    assert_eq!(fake.snapshot(), changed);
    assert!(system.commands.is_empty());
}

#[test]
fn undo_refuses_a_changed_fstab_and_shows_the_difference() {
    let fake = prepared_arch();
    let mut system = Recorder::default();
    run(&fake, &request(true, false), 0, &mut system).unwrap();
    let edited = fake.read("/etc/fstab") + "UUID=55 /data xfs defaults 0 2\n";
    fake.write("/etc/fstab", &edited);
    let changed = fake.snapshot();
    let err = format!(
        "{:#}",
        run(&fake, &request(false, true), 0, &mut system).unwrap_err()
    );
    assert!(
        err.contains("/etc/fstab changed after Wada edited it"),
        "{err}"
    );
    assert!(err.contains("+ UUID=55 /data xfs defaults 0 2"), "{err}");
    assert_eq!(fake.snapshot(), changed);
}

#[test]
fn interrupted_apply_undoes_cleanly_at_every_point() {
    // A crash after saving the intent for each change, then a failure of
    // each command.
    for stop in 0..6 {
        let fake = prepared_arch();
        let before = fake.snapshot();
        let plan = inspect(fake.root(), &guards()).unwrap();
        let mut system = Recorder::default();
        if stop < plan.changes.len() {
            let lock = journal::lock(fake.root(), true).unwrap();
            let mut journal = Journal::new(&plan, lock.created);
            for change in &plan.changes[..stop] {
                journal.changes.push(change.clone());
                journal::save(fake.root(), &journal).unwrap();
                make(fake.root(), change).unwrap();
            }
            journal.changes.push(plan.changes[stop].clone());
            journal::save(fake.root(), &journal).unwrap();
            // The crash came while fstab's replacement was being written.
            if let Change::Fstab { after, .. } = &plan.changes[stop] {
                fake.write("/etc/.fstab.wada-tmp", &after[..10]);
            }
        } else {
            system.fail = Some(stop - plan.changes.len() + 1);
            assert!(apply(fake.root(), &plan, &mut system).is_err());
        }
        assert!(journal::exists(fake.root()).unwrap());
        let mut system = Recorder::default();
        run(&fake, &request(false, true), 0, &mut system).unwrap();
        assert_eq!(fake.snapshot(), before, "interrupted at {stop}");
        assert_eq!(
            system.commands,
            ["systemctl daemon-reload", "mkinitcpio -P"]
        );
    }
}

#[test]
fn undo_keeps_the_journal_when_a_command_fails() {
    let fake = prepared_arch();
    let before = fake.snapshot();
    let mut system = Recorder::default();
    run(&fake, &request(true, false), 0, &mut system).unwrap();
    let mut system = Recorder {
        fail: Some(2),
        ..Recorder::default()
    };
    assert!(run(&fake, &request(false, true), 0, &mut system).is_err());
    let journal = journal::load(fake.root()).unwrap().unwrap();
    assert!(journal.changes.is_empty());
    let mut system = Recorder::default();
    run(&fake, &request(false, true), 0, &mut system).unwrap();
    assert_eq!(fake.snapshot(), before);
}

#[test]
fn refuses_without_root_in_a_vm_or_with_a_journal() {
    let fake = prepared_arch();
    let mut system = Recorder::default();
    let before = fake.snapshot();
    for undo in [false, true] {
        let err = run(&fake, &request(!undo, undo), 1000, &mut system).unwrap_err();
        assert!(err.to_string().contains("Run as root"), "{err}");
    }
    system.virt = Some("kvm".into());
    let err = run(&fake, &request(true, false), 0, &mut system).unwrap_err();
    assert!(err.to_string().contains("running in a VM (kvm)"), "{err}");
    let out = run(&fake, &request(false, false), 1000, &mut system).unwrap();
    assert!(
        out.contains("--apply only works on its native boot"),
        "{out}"
    );
    assert_eq!(fake.snapshot(), before);
    assert!(system.commands.is_empty());
}

#[test]
fn refuses_a_system_without_systemd() {
    let fake = prepared_arch();
    fs::remove_dir(fake.root().join("run/systemd/system")).unwrap();
    let err = run(&fake, &request(false, false), 0, &mut Recorder::default()).unwrap_err();
    assert!(err.to_string().contains("does not run systemd"), "{err}");
}

#[test]
fn nothing_to_change_writes_no_journal() {
    let fake = Fake::new();
    fake.kernel(
        "/usr/lib/modules",
        "6.12.1-arch1-1",
        &initramfs::MODULES,
        &[],
    );
    let before = fake.snapshot();
    let mut system = Recorder::default();
    let out = run(&fake, &plain(true, false), 0, &mut system).unwrap();
    assert!(out.contains("Nothing to change"), "{out}");
    assert!(out.contains("built into every installed kernel"), "{out}");
    assert_eq!(fake.snapshot(), before);
    assert!(system.commands.is_empty());
}

#[test]
fn dracut_and_initramfs_tools_end_to_end() {
    let fake = Fake::new();
    fake.kernel(
        "/usr/lib/modules",
        "6.11.4-301.fc41.x86_64",
        &[],
        &initramfs::MODULES,
    );
    fake.write("/usr/bin/dracut", "");
    fake.write("/etc/dracut.conf", "");
    fake.write(
        "/etc/fstab",
        "UUID=1 / btrfs subvol=root 0 0\nUUID=AB /boot/efi vfat umask=0077 0 2\n",
    );
    fake.write("/boot/vmlinuz-6.11.4-301.fc41.x86_64", "");
    let before = fake.snapshot();
    let mut system = Recorder::default();
    run(&fake, &plain(true, false), 0, &mut system).unwrap();
    assert_eq!(system.commands, ["dracut --regenerate-all --force"]);
    assert!(
        fake.read("/etc/dracut.conf.d/90-wada.conf")
            .contains("add_drivers+=\" virtio_pci virtio_blk \"")
    );
    system.commands.clear();
    run(&fake, &plain(false, true), 0, &mut system).unwrap();
    assert_eq!(system.commands, ["dracut --regenerate-all --force"]);
    assert_eq!(fake.snapshot(), before);

    // Debian: MODULES=most covers the drivers; only fstab changes.
    let fake = Fake::new();
    fake.kernel("/lib/modules", "6.1.0-27-amd64", &[], &initramfs::MODULES);
    fake.write("/usr/sbin/update-initramfs", "");
    fake.write("/etc/initramfs-tools/initramfs.conf", "MODULES=most\n");
    fake.write(
        "/etc/fstab",
        "UUID=1 / ext4 errors=remount-ro 0 1\nUUID=2 /media/win ntfs-3g defaults 0 0\n",
    );
    let mut system = Recorder::default();
    run(&fake, &plain(true, false), 0, &mut system).unwrap();
    assert_eq!(system.commands, ["systemctl daemon-reload"]);
    let journal = journal::load(fake.root()).unwrap().unwrap();
    assert_eq!(journal.generator, None);
}

#[test]
fn limine_rebuilds_the_uki_on_apply_and_undo_without_presets() {
    let fake = Fake::arch();
    std::fs::remove_file(fake.root().join("etc/mkinitcpio.d/linux.preset")).unwrap();
    fake.write("/usr/bin/limine-mkinitcpio", "");
    let before = fake.snapshot();
    let mut system = Recorder::default();
    for request in [plain(false, false), plain(true, false), plain(false, true)] {
        let out = run(&fake, &request, 0, &mut system).unwrap();
        assert!(out.contains("Run limine-mkinitcpio"), "{out}");
        assert!(!out.contains("mkinitcpio -P"), "{out}");
    }
    assert_eq!(system.commands, ["limine-mkinitcpio", "limine-mkinitcpio"]);
    assert_eq!(fake.snapshot(), before);
}

#[test]
fn hyperv_files_apply_and_undo_with_a_shared_new_directory() {
    let fake = Fake::arch();
    fake.write(
        "/etc/mkinitcpio.conf.d/omarchy_hooks.conf",
        "HOOKS=(base udev keyboard autodetect block encrypt filesystems fsck)\n",
    );
    let mut loadable = initramfs::MODULES.to_vec();
    loadable.extend(hyperv::MODULES);
    fake.kernel("/usr/lib/modules", "6.12.1-arch1-1", &[], &loadable);
    fake.dir("/etc/udev");
    // Only the VMware fallback still needs a profile.
    fake.write("/usr/bin/Hyprland", "");
    let before = fake.snapshot();
    let plan = inspect(fake.root(), &[]).unwrap();
    let created = plan
        .changes
        .iter()
        .filter_map(|c| match c {
            Change::File {
                path, created_dir, ..
            } if path.starts_with("/etc/profile.d/") => Some(*created_dir),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(created, [true]);

    let mut system = Recorder::default();
    let out = run(&fake, &plain(false, false), 0, &mut system).unwrap();
    assert!(
        out.contains("Create /etc/mkinitcpio.conf.d/wada-hyperv.conf:\n      MODULES+=(hv_vmbus?"),
        "{out}"
    );
    assert!(!out.contains(hyperv::PROFILE));
    run(&fake, &plain(true, false), 0, &mut system).unwrap();
    assert_eq!(
        system.commands,
        ["systemctl daemon-reload", "mkinitcpio -P"]
    );
    assert_eq!(fake.read(hyperv::MOUNT), hyperv::MOUNT_CONTENTS);
    assert_eq!(fake.read(hyperv::UDEV_RULE), hyperv::UDEV_CONTENTS);
    assert!(!fake.path(hyperv::PROFILE).exists());
    assert!(
        fake.read(hyperv::MKINITCPIO_DROPIN)
            .contains("MODULES+=(hv_vmbus?")
    );

    system.commands.clear();
    run(&fake, &plain(false, true), 0, &mut system).unwrap();
    assert_eq!(
        system.commands,
        ["systemctl daemon-reload", "mkinitcpio -P"]
    );
    assert_eq!(fake.snapshot(), before);
}

#[test]
fn guest_can_retire_only_unmodified_journaled_display_files() {
    let fake = Fake::arch();
    fake.dir("/etc/profile.d");
    fake.dir("/usr/local/lib");
    fake.dir("/usr/local/share");
    let mut plan = inspect(fake.root(), &[]).unwrap();
    let original = plan.changes.clone();
    for path in [
        hyperv::PROFILE,
        hyperv::SESSION_SCRIPT,
        hyperv::SESSION_ENTRY,
    ] {
        plan.changes
            .push(files::plan(fake.root(), path, "old").unwrap().unwrap());
    }
    let mut system = Recorder::default();
    apply(fake.root(), &plan, &mut system).unwrap();
    system.commands.clear();
    system.virt = Some("microsoft".into());
    let request = Request {
        legacy_display: true,
        ..plain(false, true)
    };
    assert!(run(&fake, &request, 1000, &mut system).is_err());
    fake.write(hyperv::PROFILE, "edited");
    let before = fake.snapshot();
    assert!(run(&fake, &request, 0, &mut system).is_err());
    assert_eq!(before, fake.snapshot());
    fake.write(hyperv::PROFILE, "old");
    run(&fake, &request, 0, &mut system).unwrap();
    for path in [
        hyperv::PROFILE,
        hyperv::SESSION_SCRIPT,
        hyperv::SESSION_ENTRY,
    ] {
        assert!(!fake.path(path).exists());
    }
    assert_eq!(
        journal::load(fake.root()).unwrap().unwrap().changes,
        original
    );
    fake.write(hyperv::SESSION_ENTRY, "packaged");
    run(&fake, &request, 0, &mut system).unwrap();
    assert!(system.commands.is_empty());
    assert!(run(&fake, &plain(false, true), 0, &mut system).is_err());
    system.virt = None;
    run(&fake, &plain(false, true), 0, &mut system).unwrap();
    assert_eq!(fake.read(hyperv::SESSION_ENTRY), "packaged");
}
