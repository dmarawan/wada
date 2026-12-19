//! Linux as a Hyper-V VM: Hyper-V's drivers and mode B's hook in the
//! initramfs, which a host-only initramfs leaves out on real hardware, and
//! the GPU partition's libraries from the WADAGPU disk. Every file applies
//! only under Hyper-V. See docs/design/linux-prepare.md.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use super::Change;
use super::files::{self, at};
use super::initramfs::{self, Generator};

pub const MKINITCPIO_DROPIN: &str = "/etc/mkinitcpio.conf.d/wada-hyperv.conf";
pub const DRACUT_DROPIN: &str = "/etc/dracut.conf.d/90-wada-hyperv.conf";
pub const PROFILE: &str = "/etc/profile.d/wada-hyperv.sh";
pub const MOUNT: &str = "/etc/systemd/system/usr-lib-wsl.mount";
pub const UDEV_RULE: &str = "/etc/udev/rules.d/90-wada-gpu.rules";
/// Hyprland's own session entry, which uwsm finds after this one.
const HYPRLAND_ENTRY: &str = "/usr/share/wayland-sessions/hyprland.desktop";
pub const SESSION_ENTRY: &str = "/usr/local/share/wayland-sessions/hyprland.desktop";
pub const SESSION_SCRIPT: &str = "/usr/local/lib/wada/hyprland-session";

/// Hyper-V's drivers the initramfs needs. hv_vmbus and hv_storvsc find
/// mode A's disk; hv_sock carries mode B's; the rest drive the keyboard and
/// screen of a passphrase prompt.
pub const MODULES: [&str; 6] = [
    "hv_vmbus",
    "hv_storvsc",
    "hv_sock",
    "hyperv_keyboard",
    "hid_hyperv",
    "hyperv_drm",
];
const BOOT_MODULES: [&str; 2] = ["hv_vmbus", "hv_storvsc"];

const HOOK: &str = "wada-nbd";
const HOOK_FILES: [&str; 2] = [
    "/usr/lib/initcpio/install/wada-nbd",
    "/etc/initcpio/install/wada-nbd",
];
const GUEST: &str = "/usr/bin/wada-guest";
/// Hooks that look for the root disk or what holds it, so wada-nbd must
/// come first.
const ROOT_HOOKS: [&str; 6] = [
    "encrypt",
    "lvm2",
    "mdadm_udev",
    "btrfs",
    "resume",
    "filesystems",
];

const HEADER: &str =
    "# Written by wada prepare so Linux boots as a Hyper-V VM. Removed by wada prepare --undo.\n";

// mkinitcpio skips a module marked `?` that a kernel lacks, instead of
// failing that kernel's image. The hook goes in only while the wada-guest
// package provides it and only on a busybox initramfs, which is what its
// run script is for; a package installed later is picked up when pacman
// rebuilds the images.
pub fn mkinitcpio_contents(modules: &[&str]) -> String {
    let mut text = HEADER.to_owned();
    if !modules.is_empty() {
        let marked = modules.iter().map(|m| format!("{m}?")).collect::<Vec<_>>();
        text.push_str(&format!("MODULES+=({})\n", marked.join(" ")));
    }
    text.push_str(&format!(
        "if [[ -e {} || -e {} ]] &&\n    \
         [[ \" ${{HOOKS[*]}} \" == *\" udev \"* && \" ${{HOOKS[*]}} \" != *\" systemd \"* && \" ${{HOOKS[*]}} \" != *\" {HOOK} \"* ]]; then\n    \
         _wada_hooks=()\n    \
         for _wada_hook in \"${{HOOKS[@]}}\"; do\n        \
         case $_wada_hook in\n            \
         {}) [[ \" ${{_wada_hooks[*]}} \" == *\" {HOOK} \"* ]] || _wada_hooks+=({HOOK}) ;;\n        \
         esac\n        \
         _wada_hooks+=(\"$_wada_hook\")\n    \
         done\n    \
         [[ \" ${{_wada_hooks[*]}} \" == *\" {HOOK} \"* ]] || _wada_hooks+=({HOOK})\n    \
         HOOKS=(\"${{_wada_hooks[@]}}\")\n    \
         unset _wada_hooks _wada_hook\n\
         fi\n",
        HOOK_FILES[0],
        HOOK_FILES[1],
        ROOT_HOOKS.join(" | "),
    ));
    text
}

pub fn dracut_contents(modules: &[&str]) -> String {
    format!("{HEADER}add_drivers+=\" {} \"\n", modules.join(" "))
}

// Without dxgkrnl (/dev/dxg) or the WADAGPU disk, d3d12 would fail, so
// Mesa keeps its default. Hyprland inherits this too: on hyperv_drm, which
// has no render node, Mesa's software path draws through d3d12; how well is
// still to be measured.
pub const PROFILE_CONTENTS: &str = "# Written by wada prepare: under Hyper-V only, OpenGL apps draw on the host's\n\
    # GPU through dxgkrnl and Mesa's d3d12 driver, with the libraries Windows\n\
    # hands over on the WADAGPU disk. Removed by wada prepare --undo.\n\
    if [ \"$(systemd-detect-virt --vm 2>/dev/null)\" = microsoft ] && [ -e /dev/dxg ] &&\n    \
    [ -e /usr/lib/wsl/lib/libd3d12.so ]; then\n    \
    export GALLIUM_DRIVER=d3d12 LD_LIBRARY_PATH=/usr/lib/wsl/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\n\
    fi\n";

// /usr/lib/wsl is where WSL's libraries look for the driver store
// (drivers/<folder>) that dxgkrnl names. The disk is FAT32, so the mount
// options set the modes: libraries and nvidia-smi must be executable.
pub const MOUNT_CONTENTS: &str = "# Written by wada prepare: under Hyper-V, the host's GPU driver files, which\n\
    # Wada writes to the WADAGPU disk at each start. Removed by wada prepare --undo.\n\
    [Unit]\n\
    Description=GPU driver files from Windows (Wada)\n\
    ConditionVirtualization=microsoft\n\
    \n\
    [Mount]\n\
    What=/dev/disk/by-label/WADAGPU\n\
    Where=/usr/lib/wsl\n\
    Type=vfat\n\
    Options=ro,nodev,nosuid,uid=0,gid=0,fmask=0022,dmask=0022\n";

// Started when the disk appears, so a VM without it (no GPU) never waits
// for it at boot.
pub const UDEV_CONTENTS: &str = "# Written by wada prepare: mount the WADAGPU disk Wada attaches under Hyper-V.\n\
    # Removed by wada prepare --undo.\n\
    SUBSYSTEM==\"block\", ENV{ID_FS_LABEL}==\"WADAGPU\", ENV{ID_FS_TYPE}==\"vfat\", ENV{SYSTEMD_WANTS}+=\"usr-lib-wsl.mount\"\n";

// /usr/local/share comes before /usr/share in XDG_DATA_DIRS, so this entry
// shadows Hyprland's own, and uwsm starts the script for hyprland.desktop.
pub const SESSION_ENTRY_CONTENTS: &str = "# Written by wada prepare: Hyprland's session through Wada's script, which\n\
    # starts wada-hyprland in the Wada display window under Hyper-V and Hyprland\n\
    # everywhere else. Removed by wada prepare --undo.\n\
    [Desktop Entry]\n\
    Name=Hyprland\n\
    Comment=An intelligent dynamic tiling Wayland compositor\n\
    Exec=/bin/sh /usr/local/lib/wada/hyprland-session\n\
    Type=Application\n\
    DesktopNames=Hyprland\n";

// The probe asks the Wada window itself: wada-hyprland has no screen of its
// own, so without the window the desktop would be invisible. --version proves
// it still loads: built against other Hyprland libraries than the ones
// installed, it exits at once and takes the session with it (seen). Each
// check says why it failed, since the session's only trace is the journal.
// Hyprland on hyperv_drm crashes with d3d12 (seen), which an older profile.d
// script exported for the whole session, so the last branch drops it.
pub const SESSION_SCRIPT_CONTENTS: &str = r#"# Written by wada prepare: under Hyper-V with a GPU share and the Wada display
# window waiting, the session runs wada-hyprland, Hyprland built to draw
# headless on the host's GPU. Anywhere else it runs Hyprland as before.
# Removed by wada prepare --undo.
wsl=/usr/lib/wsl/lib
gpu_session() {
    [ "$(systemd-detect-virt --vm 2>/dev/null)" = microsoft ] &&
        [ -e /dev/disk/by-label/WADAGPU ] || return 1
    # Autologin can come before udev has loaded dxgkrnl and mounted the disk.
    i=0
    while { [ ! -e /dev/dxg ] || [ ! -e "$wsl/libd3d12.so" ]; } && [ "$i" -lt 20 ]; do
        sleep 0.5
        i=$((i + 1))
    done
    if [ ! -e /dev/dxg ]; then
        echo "wada: no /dev/dxg (is dxgkrnl-dkms installed?); starting Hyprland" >&2
    elif [ ! -e "$wsl/libd3d12.so" ]; then
        echo "wada: the GPU disk is not mounted at /usr/lib/wsl; starting Hyprland" >&2
    elif ! /usr/bin/wada-hyprland --version >/dev/null 2>&1; then
        echo "wada: wada-hyprland does not start (built for other Hyprland libraries?); starting Hyprland" >&2
    elif ! wada-display probe; then
        echo "wada: no Wada display window answered; starting Hyprland" >&2
    else
        return 0
    fi
    return 1
}
if gpu_session; then
    export GALLIUM_DRIVER=d3d12 LD_LIBRARY_PATH="$wsl${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    # Apps that uwsm starts take the user manager's environment.
    systemctl --user set-environment GALLIUM_DRIVER=d3d12 "LD_LIBRARY_PATH=$LD_LIBRARY_PATH"
    exec /usr/bin/wada-hyprland "$@"
fi
if [ "$GALLIUM_DRIVER" = d3d12 ]; then
    unset GALLIUM_DRIVER
    LD_LIBRARY_PATH=$(printf %s "$LD_LIBRARY_PATH" | sed "s#$wsl:\{0,1\}##")
    if [ -n "$LD_LIBRARY_PATH" ]; then export LD_LIBRARY_PATH; else unset LD_LIBRARY_PATH; fi
fi
exec /usr/bin/start-hyprland "$@"
"#;

pub fn is_wadas(path: &str) -> bool {
    [
        MKINITCPIO_DROPIN,
        DRACUT_DROPIN,
        PROFILE,
        MOUNT,
        UDEV_RULE,
        SESSION_ENTRY,
        SESSION_SCRIPT,
    ]
    .contains(&path)
}

#[derive(Debug, Default)]
pub struct HypervPlan {
    pub changes: Vec<Change>,
    pub generator: Option<Generator>,
    pub daemon_reload: bool,
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
}

fn present(root: &Path, path: &str) -> Result<bool> {
    Ok(std::fs::symlink_metadata(at(root, path)?).is_ok())
}

// mkinitcpio configuration is trusted shell code. Use one clean shell so
// conditional assignments and arrays survive across drop-ins. Only the
// final NUL-delimited result belongs on stdout.
fn effective_hooks(root: &Path) -> Result<(Vec<String>, Option<String>)> {
    let out = Command::new("/bin/bash")
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
        .env("LC_ALL", "C")
        .args([
            "--noprofile",
            "--norc",
            "-c",
            r#"
shopt -s nullglob
source "$1" >/dev/null || exit 1
_wada_later=
_wada_probing=no
for _wada_file in "$1.d"/*.conf; do
    [[ $_wada_file == "$2" || $_wada_file == "$3" ]] && continue
    # Probe whether a later assignment would discard Wada's hook,
    # even if it resets HOOKS to exactly the same list.
    if [[ $_wada_file > $2 && $_wada_probing == no ]]; then
        _wada_probing=yes
        HOOKS+=(wada-nbd)
    fi
    source "$_wada_file" >/dev/null || exit 1
    if [[ $_wada_probing == yes && -z $_wada_later && " ${HOOKS[*]} " != *" wada-nbd "* ]]; then
        _wada_later=/etc/mkinitcpio.conf.d/${_wada_file##*/}
    fi
done
printf '%s\0' "$_wada_later" "${HOOKS[@]}"
"#,
            "wada-prepare",
        ])
        .arg(at(root, "/etc/mkinitcpio.conf")?)
        .arg(at(root, MKINITCPIO_DROPIN)?)
        .arg(at(root, initramfs::MKINITCPIO_DROPIN)?)
        .output()?;
    ensure!(
        out.status.success(),
        "mkinitcpio configuration failed in bash"
    );
    let output = String::from_utf8(out.stdout)?;
    let (later, hooks) = output.split_once('\0').context("missing bash output")?;
    let hooks: Vec<_> = hooks
        .split_terminator('\0')
        .filter(|hook| !hook.is_empty() && *hook != "wada-nbd")
        .map(str::to_owned)
        .collect();
    ensure!(!hooks.is_empty(), "HOOKS is empty");
    Ok((hooks, (!later.is_empty()).then(|| later.to_owned())))
}

pub fn plan(root: &Path) -> Result<HypervPlan> {
    let mut plan = HypervPlan::default();
    let kernels = initramfs::kernels_with(root, &MODULES)?;
    let supported = kernels
        .iter()
        .any(|k| k.builtin.contains(&"hv_vmbus") || k.loadable.contains(&"hv_vmbus"));
    if !supported {
        plan.notes.push(
            "no installed kernel has Hyper-V's drivers (hv_vmbus), so Wada leaves Hyper-V out"
                .to_owned(),
        );
        return Ok(plan);
    }
    for kernel in &kernels {
        let missing = BOOT_MODULES
            .into_iter()
            .filter(|m| !kernel.builtin.contains(m) && !kernel.loadable.contains(m))
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            plan.warnings.push(format!(
                "kernel {} has no {}, so it cannot boot under Hyper-V",
                kernel.release,
                missing.join(" or ")
            ));
        }
    }
    // A driver some kernel has as a module and none lacks: dracut fails on a
    // missing driver, and one list serves both generators.
    let modules = MODULES
        .into_iter()
        .filter(|m| {
            kernels.iter().any(|k| k.loadable.contains(m))
                && kernels
                    .iter()
                    .all(|k| k.builtin.contains(m) || k.loadable.contains(m))
        })
        .collect::<Vec<_>>();

    match initramfs::detect(root) {
        Ok(Generator::Mkinitcpio) => mkinitcpio(root, &modules, &mut plan)?,
        Ok(Generator::Dracut) if modules.is_empty() => plan
            .notes
            .push("Hyper-V's drivers are built into every installed kernel".to_owned()),
        Ok(Generator::Dracut) => {
            if add(root, &mut plan, DRACUT_DROPIN, &dracut_contents(&modules), || {
                format!("{DRACUT_DROPIN} already adds Hyper-V's drivers for dracut")
            })? {
                plan.generator = Some(Generator::Dracut);
            }
        }
        Ok(Generator::InitramfsTools) => plan.notes.push(
            "Wada adds Hyper-V's drivers only for mkinitcpio and dracut; with initramfs-tools, check that MODULES=most includes them".to_owned(),
        ),
        Err(err) => plan.warnings.push(format!(
            "Hyper-V's drivers were not added to the initramfs: {err:#}"
        )),
    }

    let dxgkrnl = initramfs::kernels_with(root, &["dxgkrnl"])?;
    let without = dxgkrnl
        .iter()
        .filter(|k| k.builtin.is_empty() && k.loadable.is_empty())
        .map(|k| k.release.as_str())
        .collect::<Vec<_>>();
    if !without.is_empty() {
        plan.notes.push(format!(
            "no dxgkrnl for {}: the GPU works under Hyper-V once the dxgkrnl-dkms package is installed",
            without.join(", ")
        ));
    }

    // systemd reads a new unit file only on a reload.
    plan.daemon_reload = add(root, &mut plan, MOUNT, MOUNT_CONTENTS, || {
        "the WADAGPU disk already mounts on /usr/lib/wsl under Hyper-V".to_owned()
    })?;
    add(root, &mut plan, UDEV_RULE, UDEV_CONTENTS, || {
        "udev already mounts the WADAGPU disk when it appears".to_owned()
    })?;
    add(root, &mut plan, PROFILE, PROFILE_CONTENTS, || {
        "OpenGL apps already use d3d12 under Hyper-V".to_owned()
    })?;
    if at(root, HYPRLAND_ENTRY)?.exists() {
        add(
            root,
            &mut plan,
            SESSION_SCRIPT,
            SESSION_SCRIPT_CONTENTS,
            || "Wada's Hyprland session script is in place".to_owned(),
        )?;
        add(
            root,
            &mut plan,
            SESSION_ENTRY,
            SESSION_ENTRY_CONTENTS,
            || "Hyprland's session already goes through Wada's script".to_owned(),
        )?;
    }
    Ok(plan)
}

fn mkinitcpio(root: &Path, modules: &[&str], plan: &mut HypervPlan) -> Result<()> {
    if let Err(err) = initramfs::check_mkinitcpio(root) {
        plan.warnings.push(format!(
            "Hyper-V's drivers were not added to the initramfs: {err:#}"
        ));
        return Ok(());
    }
    match effective_hooks(root) {
        Ok((hooks, later)) => check_hooks(root, plan, &hooks, later)?,
        Err(err) => plan.warnings.push(format!(
            "Wada could not read HOOKS from the mkinitcpio configuration ({err:#}). Check that wada-nbd runs before Linux looks for its root disk."
        )),
    }
    if add(
        root,
        plan,
        MKINITCPIO_DROPIN,
        &mkinitcpio_contents(modules),
        || format!("{MKINITCPIO_DROPIN} already adds Hyper-V's drivers for mkinitcpio"),
    )? {
        plan.generator = Some(Generator::Mkinitcpio);
    }
    Ok(())
}

fn check_hooks(
    root: &Path,
    plan: &mut HypervPlan,
    hooks: &[String],
    later: Option<String>,
) -> Result<()> {
    let has = |name: &str| hooks.iter().any(|h| h == name);
    let installed = HOOK_FILES
        .into_iter()
        .map(|p| present(root, p))
        .collect::<Result<Vec<_>>>()?
        .contains(&true);
    if has("systemd") || !has("udev") {
        plan.warnings.push(
            "this initramfs is systemd-based (or has no udev hook), and Wada's wada-nbd hook works only in a busybox one (base udev ... encrypt filesystems). Hyper-V can still boot this Linux from a disk of its own, but not from a disk shared with Windows".to_owned(),
        );
    } else if let Some(source) = later {
        plan.warnings.push(format!(
            "{source} sets HOOKS after Wada's drop-in, so the wada-nbd hook would be left out. Hyper-V can still boot this Linux from a disk of its own, but not from a disk shared with Windows"
        ));
    } else if !installed || !present(root, GUEST)? {
        plan.notes.push(
            "Linux on a disk shared with Windows boots under Hyper-V once the wada package (with wada-guest and its wada-nbd hook) is installed".to_owned(),
        );
    }
    Ok(())
}

// Plans a Wada file, or notes it is already in place. True when planned.
fn add(
    root: &Path,
    plan: &mut HypervPlan,
    path: &str,
    contents: &str,
    done: impl FnOnce() -> String,
) -> Result<bool> {
    match files::plan(root, path, contents)? {
        Some(change) => {
            plan.changes.push(change);
            Ok(true)
        }
        None => {
            plan.notes.push(done());
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prepare::linux::tests::Fake;

    const OMARCHY_HOOKS: &str = "HOOKS=(base udev plymouth keyboard autodetect microcode modconf kms keymap consolefont block encrypt filesystems fsck btrfs-overlayfs)\n";

    // Arch with Omarchy's busybox initramfs and kernels that have Hyper-V's
    // drivers as modules.
    fn omarchy() -> Fake {
        let fake = Fake::arch();
        fake.write("/etc/mkinitcpio.conf.d/omarchy_hooks.conf", OMARCHY_HOOKS);
        let mut loadable = initramfs::MODULES.to_vec();
        loadable.extend(MODULES);
        fake.kernel("/usr/lib/modules", "6.12.1-arch1-1", &[], &loadable);
        fake.dir("/etc/udev");
        fake.dir("/etc/profile.d");
        fake.write(
            HYPRLAND_ENTRY,
            "[Desktop Entry]\nExec=/usr/bin/start-hyprland\n",
        );
        fake.dir("/usr/local/lib");
        fake.dir("/usr/local/share");
        fake
    }

    fn paths(plan: &HypervPlan) -> Vec<&str> {
        plan.changes
            .iter()
            .map(|c| match c {
                Change::File { path, .. } => path.as_str(),
                Change::Fstab { .. } => "/etc/fstab",
            })
            .collect()
    }

    fn contents<'a>(plan: &'a HypervPlan, wanted: &str) -> &'a str {
        plan.changes
            .iter()
            .find_map(|c| match c {
                Change::File { path, contents, .. } if path == wanted => Some(contents.as_str()),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn a_kernel_without_hyperv_drivers_gets_nothing() {
        let p = plan(Fake::arch().root()).unwrap();
        assert!(p.changes.is_empty() && p.generator.is_none() && !p.daemon_reload);
        assert!(p.notes[0].contains("leaves Hyper-V out"));
    }

    // Outside Hyper-V the script starts Hyprland, without the d3d12 setting
    // an older profile.d script exported.
    #[test]
    fn the_session_script_keeps_d3d12_away_from_hyprland() {
        let script = SESSION_SCRIPT_CONTENTS.replace("exec /usr/bin/start-hyprland", "exec env");
        let run = |ld: &str| {
            let out = Command::new("sh")
                .args(["-c", &script])
                .env("GALLIUM_DRIVER", "d3d12")
                .env("LD_LIBRARY_PATH", ld)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        let env = run("/usr/lib/wsl/lib:/opt/lib");
        assert!(!env.contains("GALLIUM_DRIVER="), "{env}");
        assert!(env.contains("\nLD_LIBRARY_PATH=/opt/lib\n"), "{env}");
        assert!(!run("/usr/lib/wsl/lib").contains("LD_LIBRARY_PATH="));
    }

    #[test]
    fn omarchy_gets_the_drivers_the_gpu_files_and_a_note_for_the_package() {
        let fake = omarchy();
        let p = plan(fake.root()).unwrap();
        assert_eq!(
            paths(&p),
            [
                MKINITCPIO_DROPIN,
                MOUNT,
                UDEV_RULE,
                PROFILE,
                SESSION_SCRIPT,
                SESSION_ENTRY
            ],
            "{p:?}"
        );
        assert_eq!(p.generator, Some(Generator::Mkinitcpio));
        assert!(p.daemon_reload);
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        let dropin = contents(&p, MKINITCPIO_DROPIN);
        assert!(dropin.contains(
            "\nMODULES+=(hv_vmbus? hv_storvsc? hv_sock? hyperv_keyboard? hid_hyperv? hyperv_drm?)\n"
        ));
        assert!(p.notes.iter().any(|n| n.contains("wada package")));
        assert!(p.notes.iter().any(|n| n.contains("dxgkrnl-dkms")));

        // With the package and dxgkrnl, nothing is left to mention.
        fake.write(HOOK_FILES[0], "");
        fake.write(GUEST, "");
        let mut loadable = initramfs::MODULES.to_vec();
        loadable.extend(MODULES);
        loadable.push("dxgkrnl");
        fake.kernel("/usr/lib/modules", "6.12.1-arch1-1", &[], &loadable);
        let p = plan(fake.root()).unwrap();
        assert!(p.notes.is_empty(), "{:?}", p.notes);

        // Files already in place are kept; anyone else's is refused.
        for change in &p.changes {
            if let Change::File { path, contents, .. } = change {
                fake.write(path, contents);
            }
        }
        let p = plan(fake.root()).unwrap();
        assert!(p.changes.is_empty() && p.generator.is_none() && !p.daemon_reload);
        assert_eq!(p.notes.len(), 6, "{:?}", p.notes);
        fake.write(PROFILE, "export GALLIUM_DRIVER=d3d12\n");
        assert!(plan(fake.root()).is_err());
    }

    #[test]
    fn omarchy_selects_the_busybox_hooks_and_rebuilds_the_array() {
        let fake = omarchy();
        fake.write("/etc/mkinitcpio.conf", "platform=x86_64\n");
        fake.write(
            "/etc/mkinitcpio.conf.d/00-omarchy-hooks.conf",
            r#"
case "$platform" in
    apple) HOOKS=(base systemd block filesystems) ;;
    *) HOOKS=(base udev kms block encrypt filesystems) ;;
esac
"#,
        );
        fake.write(
            "/etc/mkinitcpio.conf.d/omarchy_hooks.conf",
            r#"
echo "config output"
_omarchy_hooks=("${HOOKS[@]/kms/omarchy-kms}")
HOOKS=("${_omarchy_hooks[@]}")
"#,
        );
        assert!(plan(fake.root()).unwrap().warnings.is_empty());
        for path in [MKINITCPIO_DROPIN, initramfs::MKINITCPIO_DROPIN] {
            fake.write(path, "return 1\n");
        }
        let (hooks, later) = effective_hooks(fake.root()).unwrap();
        assert_eq!(
            hooks,
            [
                "base",
                "udev",
                "omarchy-kms",
                "block",
                "encrypt",
                "filesystems"
            ]
        );
        assert_eq!(later, None);
    }

    #[test]
    fn unreadable_hooks_do_not_imply_systemd() {
        let fake = omarchy();
        for failure in ["return 1", "HOOKS=(", "unset HOOKS"] {
            fake.write("/etc/mkinitcpio.conf.d/omarchy_hooks.conf", failure);
            let p = plan(fake.root()).unwrap();
            assert!(
                p.warnings
                    .iter()
                    .any(|w| w.contains("could not read HOOKS"))
            );
            assert!(!p.warnings.iter().any(|w| w.contains("systemd-based")));
            assert!(paths(&p).contains(&MKINITCPIO_DROPIN));
        }
    }

    #[test]
    fn a_systemd_initramfs_or_a_later_hooks_line_is_warned_about() {
        // Fake::arch's initramfs is systemd-based.
        let fake = Fake::arch();
        let mut loadable = initramfs::MODULES.to_vec();
        loadable.extend(MODULES);
        fake.kernel("/usr/lib/modules", "6.12.1-arch1-1", &[], &loadable);
        fake.dir("/etc/udev");
        let p = plan(fake.root()).unwrap();
        assert!(p.warnings[0].contains("systemd-based"), "{:?}", p.warnings);
        assert!(paths(&p).contains(&MKINITCPIO_DROPIN));

        let fake = omarchy();
        fake.write("/etc/mkinitcpio.conf.d/zz-local.conf", OMARCHY_HOOKS);
        fake.write("/etc/mkinitcpio.conf.d/zzz-extra.conf", "HOOKS+=(extra)\n");
        let p = plan(fake.root()).unwrap();
        assert!(
            p.warnings[0].contains("zz-local.conf sets HOOKS"),
            "{:?}",
            p.warnings
        );
        // An addition after Wada's drop-in keeps the hook.
        fake.write("/etc/mkinitcpio.conf.d/zz-local.conf", "HOOKS+=(resume)\n");
        assert!(plan(fake.root()).unwrap().warnings.is_empty());
    }

    #[test]
    fn a_kernel_missing_a_boot_driver_is_warned_about_and_the_driver_left_out() {
        let fake = omarchy();
        fake.kernel(
            "/usr/lib/modules",
            "6.6.60-1-lts",
            &[],
            &["virtio_pci", "virtio_blk", "hv_vmbus"],
        );
        let p = plan(fake.root()).unwrap();
        assert_eq!(
            p.warnings,
            ["kernel 6.6.60-1-lts has no hv_storvsc, so it cannot boot under Hyper-V"]
        );
        assert!(contents(&p, MKINITCPIO_DROPIN).contains("\nMODULES+=(hv_vmbus?)\n"));
    }

    #[test]
    fn dracut_gets_its_own_dropin_and_initramfs_tools_a_note() {
        let fake = Fake::new();
        fake.kernel("/usr/lib/modules", "6.11.4-301.fc41.x86_64", &[], &MODULES);
        fake.write("/usr/bin/dracut", "");
        fake.write("/etc/dracut.conf", "");
        fake.dir("/etc/udev");
        let p = plan(fake.root()).unwrap();
        assert_eq!(p.generator, Some(Generator::Dracut));
        assert!(contents(&p, DRACUT_DROPIN).ends_with(
            "\nadd_drivers+=\" hv_vmbus hv_storvsc hv_sock hyperv_keyboard hid_hyperv hyperv_drm \"\n"
        ));

        let fake = Fake::new();
        fake.kernel("/lib/modules", "6.1.0-27-amd64", &[], &MODULES);
        fake.write("/usr/sbin/update-initramfs", "");
        fake.write("/etc/initramfs-tools/initramfs.conf", "MODULES=most\n");
        fake.dir("/etc/udev");
        let p = plan(fake.root()).unwrap();
        assert!(p.generator.is_none());
        assert_eq!(paths(&p), [MOUNT, UDEV_RULE, PROFILE]);
        assert!(p.notes[0].contains("initramfs-tools"));
    }

    // Runs the drop-in the way mkinitcpio sources it and prints HOOKS.
    fn hooks_after(hooks: &str, installed: bool) -> String {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join("wada-nbd");
        if installed {
            std::fs::write(&hook, "").unwrap();
        }
        let dropin = mkinitcpio_contents(&["hv_vmbus"])
            .replace(HOOK_FILES[0], hook.to_str().unwrap())
            .replace(HOOK_FILES[1], "/nonexistent");
        let script = format!(
            "set -eu\n{hooks}\nMODULES=()\n{dropin}echo \"${{HOOKS[*]}}|${{MODULES[*]}}|${{_wada_hooks-unset}}\"\n"
        );
        let out = Command::new("bash").arg("-c").arg(script).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn the_hook_goes_before_the_first_hook_that_looks_for_root() {
        assert_eq!(
            hooks_after(OMARCHY_HOOKS, true),
            "base udev plymouth keyboard autodetect microcode modconf kms keymap consolefont block wada-nbd encrypt filesystems fsck btrfs-overlayfs|hv_vmbus?|unset"
        );
        assert_eq!(
            hooks_after("HOOKS=(base udev autodetect block lvm2 filesystems)", true),
            "base udev autodetect block wada-nbd lvm2 filesystems|hv_vmbus?|unset"
        );
        assert_eq!(
            hooks_after("HOOKS=(base udev block)", true),
            "base udev block wada-nbd|hv_vmbus?|unset"
        );
        // Not without the package, not twice, not on a systemd initramfs.
        assert_eq!(
            hooks_after(OMARCHY_HOOKS, false).split('|').next().unwrap(),
            OMARCHY_HOOKS
                .trim()
                .trim_start_matches("HOOKS=(")
                .trim_end_matches(')')
        );
        assert_eq!(
            hooks_after("HOOKS=(base udev wada-nbd encrypt filesystems)", true),
            "base udev wada-nbd encrypt filesystems|hv_vmbus?|unset"
        );
        assert_eq!(
            hooks_after("HOOKS=(base systemd udev sd-encrypt filesystems)", true),
            "base systemd udev sd-encrypt filesystems|hv_vmbus?|unset"
        );
    }
}
