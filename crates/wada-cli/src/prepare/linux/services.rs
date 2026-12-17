//! Services that only drive real hardware the VM does not have. A drop-in
//! with `ConditionVirtualization=no` makes systemd skip them in any VM and
//! leaves them untouched on the native boot.

use std::fs;
use std::path::Path;

use anyhow::Result;

use super::Change;
use super::files::{self, at};

/// Each talks to hardware the VM lacks: thermald and auto-cpufreq to Intel
/// and other CPU power and thermal controls, TLP to laptop power hardware,
/// the nvidia units to an NVIDIA GPU, optimus-manager to a hybrid-GPU
/// switch, fprintd to a fingerprint reader. power-profiles-daemon is left
/// alone: it handles a VM by itself.
pub const UNITS: [&str; 10] = [
    "thermald.service",
    "tlp.service",
    "auto-cpufreq.service",
    "nvidia-persistenced.service",
    "nvidia-powerd.service",
    "nvidia-suspend.service",
    "nvidia-hibernate.service",
    "nvidia-resume.service",
    "optimus-manager.service",
    "fprintd.service",
];

const UNIT_DIRS: [&str; 3] = [
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/systemd/system",
];
pub const CONTENTS: &str = "# Written by wada prepare: this service needs hardware the VM does not have.\n\
    # Removed by wada prepare --undo.\n\
    [Unit]\n\
    ConditionVirtualization=no\n";

pub fn dropin(unit: &str) -> String {
    format!("/etc/systemd/system/{unit}.d/90-wada.conf")
}

pub fn is_dropin(path: &str) -> bool {
    UNITS.iter().any(|u| dropin(u) == path)
}

enum State {
    Missing,
    Masked,
    Present,
}

fn state(root: &Path, unit: &str) -> Result<State> {
    let mask = at(root, &format!("/etc/systemd/system/{unit}"))?;
    if fs::read_link(&mask).is_ok_and(|t| t == Path::new("/dev/null")) {
        return Ok(State::Masked);
    }
    for dir in UNIT_DIRS {
        if fs::symlink_metadata(at(root, &format!("{dir}/{unit}"))?).is_ok() {
            return Ok(State::Present);
        }
    }
    Ok(State::Missing)
}

#[derive(Debug)]
pub struct ServicesPlan {
    pub changes: Vec<Change>,
    pub notes: Vec<String>,
}

pub fn plan(root: &Path) -> Result<ServicesPlan> {
    let mut plan = ServicesPlan {
        changes: vec![],
        notes: vec![],
    };
    for unit in UNITS {
        match state(root, unit)? {
            State::Missing => {}
            State::Masked => plan
                .notes
                .push(format!("{unit} is masked, so it never starts")),
            State::Present => match files::plan(root, &dropin(unit), CONTENTS)? {
                Some(change) => plan.changes.push(change),
                None => plan.notes.push(format!("{unit} already skips VMs")),
            },
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prepare::linux::tests::Fake;

    fn paths(plan: &ServicesPlan) -> Vec<&str> {
        plan.changes
            .iter()
            .map(|c| match c {
                Change::File { path, .. } => path.as_str(),
                Change::Fstab { .. } => unreachable!(),
            })
            .collect()
    }

    #[test]
    fn plans_dropins_for_present_allowlisted_units() {
        let fake = Fake::new();
        fake.write("/usr/lib/systemd/system/thermald.service", "[Unit]\n");
        fake.write("/lib/systemd/system/tlp.service", "[Unit]\n");
        fake.write("/etc/systemd/system/auto-cpufreq.service", "[Unit]\n");
        fake.write(
            "/usr/lib/systemd/system/power-profiles-daemon.service",
            "[Unit]\n",
        );
        fake.write("/usr/lib/systemd/system/fprintd.service", "[Unit]\n");
        fake.symlink("/etc/systemd/system/fprintd.service", "/dev/null");
        let plan = plan(fake.root()).unwrap();
        assert_eq!(
            paths(&plan),
            [
                "/etc/systemd/system/thermald.service.d/90-wada.conf",
                "/etc/systemd/system/tlp.service.d/90-wada.conf",
                "/etc/systemd/system/auto-cpufreq.service.d/90-wada.conf",
            ]
        );
        assert_eq!(
            plan.notes,
            ["fprintd.service is masked, so it never starts"]
        );
        assert!(CONTENTS.ends_with("\n[Unit]\nConditionVirtualization=no\n"));
    }

    #[test]
    fn existing_dropins_are_kept_or_refused() {
        let fake = Fake::new();
        fake.write("/usr/lib/systemd/system/thermald.service", "[Unit]\n");
        fake.write(&dropin("thermald.service"), CONTENTS);
        let p = plan(fake.root()).unwrap();
        assert!(p.changes.is_empty());
        assert_eq!(p.notes, ["thermald.service already skips VMs"]);
        // The unit's directory exists for the user's own drop-in.
        fake.write(
            "/etc/systemd/system/thermald.service.d/override.conf",
            "[Service]\n",
        );
        fs::remove_file(
            fake.root()
                .join("etc/systemd/system/thermald.service.d/90-wada.conf"),
        )
        .unwrap();
        let p = plan(fake.root()).unwrap();
        assert!(matches!(
            p.changes.as_slice(),
            [Change::File {
                created_dir: false,
                ..
            }]
        ));
        fake.write(
            &dropin("thermald.service"),
            "[Unit]\nConditionVirtualization=!vm\n",
        );
        assert!(plan(fake.root()).is_err());
    }

    #[test]
    fn only_allowlisted_dropins_are_wadas() {
        assert!(is_dropin("/etc/systemd/system/tlp.service.d/90-wada.conf"));
        assert!(!is_dropin(
            "/etc/systemd/system/sshd.service.d/90-wada.conf"
        ));
        assert!(!UNITS.contains(&"power-profiles-daemon.service"));
    }
}
