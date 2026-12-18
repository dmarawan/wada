//! Hyprland in a VMware VM: Omarchy's shell and other GPU clients fail on
//! VMware's vmwgfx ("invalid arguments for wl_surface.attach", then no EGL
//! surface) and the desktop stays black. Drawing Qt Quick and OpenGL in
//! software works. The file applies only when `systemd-detect-virt` says
//! `vmware`, so the native boot and other VMs keep the GPU.

use std::path::Path;

use anyhow::Result;

use super::Change;
use super::files::{self, at};

pub const PATH: &str = "/etc/profile.d/wada-vmware.sh";

pub const CONTENTS: &str = "# Written by wada prepare: in VMware only, Qt Quick and OpenGL draw in\n\
    # software, since GPU clients fail on VMware's vmwgfx under Hyprland.\n\
    # Removed by wada prepare --undo.\n\
    if [ \"$(systemd-detect-virt --vm 2>/dev/null)\" = vmware ]; then\n    \
    export QT_QUICK_BACKEND=software LIBGL_ALWAYS_SOFTWARE=1\n\
    fi\n";

const HYPRLAND: [&str; 2] = ["/usr/bin/Hyprland", "/usr/bin/hyprland"];

pub fn is_wadas(path: &str) -> bool {
    path == PATH
}

#[derive(Debug, Default)]
pub struct GraphicsPlan {
    pub change: Option<Change>,
    pub notes: Vec<String>,
}

pub fn plan(root: &Path) -> Result<GraphicsPlan> {
    let mut plan = GraphicsPlan::default();
    let mut hyprland = false;
    for path in HYPRLAND {
        hyprland |= std::fs::symlink_metadata(at(root, path)?).is_ok();
    }
    if !hyprland {
        return Ok(plan);
    }
    match files::plan(root, PATH, CONTENTS)? {
        Some(change) => plan.change = Some(change),
        None => plan
            .notes
            .push("Hyprland already draws in software in VMware".to_owned()),
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prepare::linux::tests::Fake;

    #[test]
    fn only_a_system_with_hyprland_gets_the_file() {
        let fake = Fake::new();
        let p = plan(fake.root()).unwrap();
        assert!(p.change.is_none() && p.notes.is_empty());
        fake.write("/usr/bin/Hyprland", "");
        let p = plan(fake.root()).unwrap();
        assert!(matches!(
            &p.change,
            Some(Change::File { path, contents, .. }) if path == PATH && contents == CONTENTS
        ));
    }

    #[test]
    fn the_file_is_kept_when_it_is_wadas_and_refused_when_not() {
        let fake = Fake::new();
        fake.write("/usr/bin/Hyprland", "");
        fake.write(PATH, CONTENTS);
        let p = plan(fake.root()).unwrap();
        assert!(p.change.is_none());
        assert_eq!(p.notes, ["Hyprland already draws in software in VMware"]);
        fake.write(PATH, "export LIBGL_ALWAYS_SOFTWARE=1\n");
        assert!(plan(fake.root()).is_err());
    }

    #[test]
    fn the_file_only_acts_in_vmware() {
        let body: Vec<_> = CONTENTS.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            body,
            [
                "if [ \"$(systemd-detect-virt --vm 2>/dev/null)\" = vmware ]; then",
                "    export QT_QUICK_BACKEND=software LIBGL_ALWAYS_SOFTWARE=1",
                "fi",
            ]
        );
    }
}
