use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum Driver {
    Viostor,
    NetKvm,
}

impl Driver {
    pub fn name(self) -> &'static str {
        match self {
            Self::Viostor => "viostor",
            Self::NetKvm => "netkvm",
        }
    }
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

pub fn plan(packages: [(Package, bool); 2], service_exists: bool, power: Power) -> Result<Log> {
    ensure!(
        !service_exists,
        "an existing viostor service requires manual review"
    );
    ensure!(packages[0].0.driver == Driver::Viostor && packages[1].0.driver == Driver::NetKvm);
    let storage = packages[0].0.clone();
    let mut changes = vec![];
    for (package, present) in packages {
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
                    "{} {} (INF SHA-256 {})",
                    if undo { "Remove" } else { "Stage signed" },
                    published.as_deref().unwrap_or(package.driver.name()),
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
        ensure!(log.changes.len() <= 4, "invalid prepare log");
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
            false,
            initial(),
        )
        .unwrap()
    }

    #[test]
    fn preserves_existing_drivers_and_refuses_foreign_service() {
        let packages = [
            (package(Driver::Viostor), true),
            (package(Driver::NetKvm), true),
        ];
        assert!(plan(packages.clone(), true, initial()).is_err());
        let power = Power {
            fast_startup: Some(0),
            enabled: Some(0),
            active_file_type: 0,
            ..initial()
        };
        let p = plan(packages, false, power).unwrap();
        assert!(matches!(p.changes.as_slice(), [Change::Boot { .. }]));
        assert_eq!(p.describe(false).len(), 1);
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
        for interruption in 1..=5 {
            let mut machine = Machine {
                fail_at: Some(interruption),
                ..Machine::default()
            };
            assert_eq!(apply(&mut machine, steps()).is_ok(), interruption == 5);
            let log = Log::decode(&machine.log).unwrap();
            assert_eq!(log.changes, machine.writes);
            undo(&mut machine, log).unwrap();
            assert!(machine.writes.is_empty());
            assert!(Log::decode(&machine.log).unwrap().changes.is_empty());
        }
        assert!(Log::decode(b"{").is_err());
    }
}
