use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum Driver {
    Viostor,
    NetKvm,
    /// virtio-serial, which carries the SPICE agent's clipboard and resizing (T45).
    VioSerial,
    /// The QXL display driver, for resolutions that follow the window (T45).
    Qxl,
}

/// Guest tools for the desktop display, staged when the media has them.
pub const GUEST_TOOLS: [Driver; 2] = [Driver::VioSerial, Driver::Qxl];

impl Driver {
    /// The INF, SYS and CAT file stem.
    pub fn name(self) -> &'static str {
        match self {
            Self::Viostor => "viostor",
            Self::NetKvm => "netkvm",
            Self::VioSerial => "vioser",
            Self::Qxl => "qxldod",
        }
    }

    /// The folder on the virtio-win media.
    pub fn folder(self) -> &'static str {
        match self {
            Self::VioSerial => "vioserial",
            other => other.name(),
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Viostor => "virtio storage",
            Self::NetKvm => "virtio network",
            Self::VioSerial => "virtio serial, for the SPICE agent",
            Self::Qxl => "QXL display",
        }
    }
}

/// The device a package must target: PCI hardware ID and setup class.
fn device(driver: Driver) -> (&'static str, &'static str) {
    match driver {
        Driver::Viostor => (
            r"pci\ven_1af4&dev_1042",
            "4d36e97b-e325-11ce-bfc1-08002be10318",
        ),
        Driver::NetKvm => (
            r"pci\ven_1af4&dev_1041",
            "4d36e972-e325-11ce-bfc1-08002be10318",
        ),
        Driver::VioSerial => (
            r"pci\ven_1af4&dev_1043",
            "4d36e97d-e325-11ce-bfc1-08002be10318",
        ),
        Driver::Qxl => (
            r"pci\ven_1b36&dev_0100",
            "4d36e968-e325-11ce-bfc1-08002be10318",
        ),
    }
}

/// A signed driver for other hardware must never be staged: the INF
/// (lowercased) must name the device's PCI ID, setup class, binary and x64.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "used by the Windows agent and tests")
)]
pub fn matches_device(driver: Driver, text: &str) -> bool {
    let (id, class) = device(driver);
    text.contains(class)
        && text.contains(id)
        && text.contains(&format!("{}.sys", driver.name()))
        && text.contains("ntamd64")
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Package {
    pub driver: Driver,
    pub inf_hash: String,
    pub sys_hash: String,
    pub cat_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Power {
    // Missing and DWORD 0 must round-trip differently.
    pub fast_startup: Option<u32>,
    pub enabled: Option<u32>,
    pub default_enabled: Option<u32>,
    pub file_type: Option<u32>,
    pub percent: Option<u32>,
    pub active_file_type: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub enum Change {
    // Stage and Boot are only planned for absent packages and service keys.
    Stage {
        package: Package,
        published: Option<String>,
    },
    Boot {
        storage: Package,
        image: Option<String>,
    },
    Power {
        before: Power,
        after: Option<Power>,
    },
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    pub changes: Vec<Change>,
}

/// `tools` holds the guest tools found on the media, in [`GUEST_TOOLS`] order.
pub fn plan(
    packages: [(Package, bool); 2],
    tools: Vec<(Package, bool)>,
    service_exists: bool,
    power: Power,
) -> Result<Log> {
    ensure!(
        !service_exists,
        "an existing viostor service requires manual review"
    );
    ensure!(packages[0].0.driver == Driver::Viostor && packages[1].0.driver == Driver::NetKvm);
    let mut order = GUEST_TOOLS.iter();
    ensure!(
        tools
            .iter()
            .all(|(p, _)| order.by_ref().any(|d| *d == p.driver)),
        "guest tools out of order"
    );
    let storage = packages[0].0.clone();
    let mut changes = vec![];
    for (package, present) in packages.into_iter().chain(tools) {
        if !present {
            changes.push(Change::Stage {
                package,
                published: None,
            });
        }
    }
    changes.push(Change::Boot {
        storage,
        image: None,
    });
    if power.fast_startup != Some(0) || power.enabled != Some(0) || power.active_file_type != 0 {
        changes.push(Change::Power {
            before: power,
            after: None,
        });
    }
    Ok(Log { changes })
}

impl Log {
    pub fn describe(&self, undo: bool) -> Vec<String> {
        let mut lines = self
            .changes
            .iter()
            .map(|step| match step {
                Change::Stage { package, published } => format!(
                    "{} {} ({}, INF SHA-256 {})",
                    if undo { "Remove" } else { "Stage signed" },
                    published.as_deref().unwrap_or(package.driver.name()),
                    package.driver.description(),
                    package.inf_hash
                ),
                Change::Boot { .. } => if undo {
                    "Remove the Wada-created viostor service"
                } else {
                    "Create boot-start viostor service (SCSI miniport, Start=0)"
                }
                .to_owned(),
                Change::Power { before, .. } => format!(
                    "{} Fast Startup and hibernation (original settings {before:?})",
                    if undo { "Restore" } else { "Disable" }
                ),
            })
            .collect::<Vec<_>>();
        if undo {
            lines.reverse();
        }
        lines
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let log: Self = serde_json::from_slice(bytes)?;
        ensure!(log.changes.len() <= 6, "invalid prepare log");
        Ok(log)
    }
}

pub trait Host {
    fn resolve(&self, _step: &mut Change) -> Result<()> {
        Ok(())
    }
    fn verify(&self, _step: &Change) -> Result<()> {
        Ok(())
    }
    fn save(&mut self, log: &Log) -> Result<()>;
    fn apply(&mut self, step: &mut Change) -> Result<()>;
    fn restore(&mut self, step: &Change) -> Result<()>;
}

// Save intent before mutation and the receipt (published name, observed
// power state) afterwards. Interrupted undo may retry its final step.
pub fn apply(host: &mut impl Host, plan: Log) -> Result<()> {
    let mut log = Log::default();
    for mut step in plan.changes {
        host.resolve(&mut step)?;
        log.changes.push(step.clone());
        host.save(&log)?;
        host.apply(&mut step)?;
        log.changes.pop();
        log.changes.push(step.clone());
        host.save(&log)?;
        host.verify(&step)?;
    }
    Ok(())
}

pub fn undo(host: &mut impl Host, mut log: Log) -> Result<()> {
    while let Some(step) = log.changes.last() {
        host.restore(step)?;
        log.changes.pop();
        host.save(&log)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(driver: Driver) -> Package {
        Package {
            driver,
            inf_hash: "abc".into(),
            sys_hash: "def".into(),
            cat_hash: "ghi".into(),
        }
    }

    fn initial() -> Power {
        Power {
            fast_startup: None,
            enabled: Some(1),
            default_enabled: None,
            file_type: Some(2),
            percent: Some(50),
            active_file_type: 2,
        }
    }

    fn steps() -> Log {
        plan(
            [
                (package(Driver::Viostor), false),
                (package(Driver::NetKvm), false),
            ],
            vec![
                (package(Driver::VioSerial), false),
                (package(Driver::Qxl), false),
            ],
            false,
            initial(),
        )
        .unwrap()
    }

    // Excerpts of virtio-win 0.1.302's INFs.
    const QXL: &str = r"classguid={4d36e968-e325-11ce-bfc1-08002be10318}
catalogfile=qxldod.cat
qxldod.sys = 1,,
%rhel%=rhel,ntamd64.6.2
%rhelqxl.devicedesc% = qxldod_inst, pci\ven_1b36&dev_0100&subsys_11001af4";
    const SERIAL: &str = r"classguid={4d36e97d-e325-11ce-bfc1-08002be10318}
catalogfile=vioser.cat
vioser.sys  = 1,,
%vendor%=virtioserial,ntamd64.10.0...16299
%virtioserial.devicedesc%=virtioserial_device, pci\ven_1af4&dev_1043";

    #[test]
    fn stages_only_packages_for_their_own_device() {
        assert!(matches_device(Driver::Qxl, QXL));
        assert!(matches_device(Driver::VioSerial, SERIAL));
        assert!(!matches_device(Driver::Qxl, SERIAL));
        assert!(!matches_device(Driver::VioSerial, QXL));
        assert!(!matches_device(Driver::NetKvm, SERIAL));
        assert!(!matches_device(
            Driver::Qxl,
            &QXL.replace("ntamd64", "ntx86")
        ));
        assert_eq!(
            (Driver::VioSerial.folder(), Driver::VioSerial.name()),
            ("vioserial", "vioser")
        );
    }

    #[test]
    fn preserves_existing_drivers_and_refuses_foreign_service() {
        let packages = [
            (package(Driver::Viostor), true),
            (package(Driver::NetKvm), true),
        ];
        assert!(plan(packages.clone(), vec![], true, initial()).is_err());
        let power = Power {
            fast_startup: Some(0),
            enabled: Some(0),
            active_file_type: 0,
            ..initial()
        };
        let p = plan(packages.clone(), vec![], false, power.clone()).unwrap();
        assert!(matches!(p.changes.as_slice(), [Change::Boot { .. }]));
        assert_eq!(p.describe(false).len(), 1);
        let tools = vec![(package(Driver::Qxl), false)];
        let p = plan(packages.clone(), tools, false, power.clone()).unwrap();
        assert!(matches!(
            p.changes.as_slice(),
            [Change::Stage { package, .. }, Change::Boot { .. }] if package.driver == Driver::Qxl
        ));
        let backwards = vec![
            (package(Driver::Qxl), false),
            (package(Driver::VioSerial), false),
        ];
        assert!(plan(packages.clone(), backwards, false, power.clone()).is_err());
        let twice = vec![(package(Driver::Qxl), false), (package(Driver::Qxl), false)];
        assert!(plan(packages, twice, false, power).is_err());
    }

    #[derive(Default)]
    struct Machine {
        log: Vec<u8>,
        writes: Vec<Change>,
        fail_at: Option<usize>,
    }

    impl Host for Machine {
        fn save(&mut self, log: &Log) -> Result<()> {
            self.log = serde_json::to_vec(log)?;
            Ok(())
        }
        fn apply(&mut self, step: &mut Change) -> Result<()> {
            assert_eq!(Log::decode(&self.log)?.changes.last(), Some(&*step));
            self.writes.push(step.clone());
            ensure!(self.fail_at != Some(self.writes.len()), "injected failure");
            Ok(())
        }
        fn restore(&mut self, step: &Change) -> Result<()> {
            assert_eq!(self.writes.pop().as_ref(), Some(step));
            Ok(())
        }
    }

    #[test]
    fn write_ahead_and_reverse_undo_at_every_step() {
        for interruption in 1..=7 {
            let mut machine = Machine {
                fail_at: Some(interruption),
                ..Machine::default()
            };
            assert_eq!(apply(&mut machine, steps()).is_ok(), interruption == 7);
            let log = Log::decode(&machine.log).unwrap();
            assert_eq!(log.changes, machine.writes);
            undo(&mut machine, log).unwrap();
            assert!(machine.writes.is_empty());
            assert!(Log::decode(&machine.log).unwrap().changes.is_empty());
        }
        assert!(Log::decode(b"{").is_err());
    }
}
