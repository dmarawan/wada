//! Only the staged, confirmed plan can reach dm. No table, device path
//! or external command comes from a socket request.
mod binding;
mod direct;
#[cfg(test)]
mod tests;

use super::{PRIVATE, Phase, Staged, policy, registry::Identity, survey};
use anyhow::{Context, Result, ensure};
use binding::Binding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use wada_core::firewall::{
    Device, ValidatedLayout,
    planner::{self, Loops, Plan, PrivateEsp},
};
use wada_core::ntfs::{WindowsState, windows_state};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Resources {
    loops: Vec<String>,
    table: String,
    output: Option<String>,
}

fn dm(args: &[&str]) -> Result<String> {
    let bin = if Path::new("/usr/sbin/dmsetup").try_exists()? {
        "/usr/sbin/dmsetup"
    } else {
        "/usr/bin/dmsetup"
    };
    let out = Command::new(bin)
        .env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .output()?;
    ensure!(
        out.status.success(),
        "dmsetup {}: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}
fn sys(d: Device) -> PathBuf {
    Path::new("/sys/dev/block").join(d.to_string())
}
fn field(d: Device, key: &str) -> Result<String> {
    let path = sys(d).join(key);
    Ok(fs::read_to_string(&path)
        .with_context(|| path.display().to_string())?
        .trim()
        .to_owned())
}
fn members(d: Device, key: &str) -> Result<BTreeSet<String>> {
    fs::read_dir(sys(d).join(key))?
        .map(|e| Ok(fs::read_to_string(e?.path().join("dev"))?.trim().to_owned()))
        .collect()
}
fn verify_fd(file: &File, d: Device) -> Result<()> {
    let m = file.metadata()?;
    ensure!(m.file_type().is_block_device() && survey::dev(m.rdev()) == d);
    Ok(())
}
fn geometry(d: Device, bytes: u64, l: u64, ro: bool) -> Result<()> {
    for (key, value) in [
        ("size", bytes / 512),
        ("queue/logical_block_size", l),
        ("ro", u64::from(ro)),
        ("alignment_offset", 0),
    ] {
        let actual = field(d, key)?;
        ensure!(
            actual == value.to_string(),
            "{d} {key} expected {value}, found {actual}"
        );
    }
    for child in fs::read_dir(sys(d))? {
        let child = child?;
        if child.file_type()?.is_dir() {
            ensure!(
                !child.path().join("partition").try_exists()?,
                "unexpected child partition"
            );
        }
    }
    Ok(())
}

fn node(d: Device) -> Result<PathBuf> {
    let path = sys(d).canonicalize()?;
    let path = Path::new("/dev").join(path.file_name().context("block name")?);
    let m = fs::symlink_metadata(&path)?;
    ensure!(m.file_type().is_block_device() && survey::dev(m.rdev()) == d);
    Ok(path)
}
fn probe(d: Device) -> Result<File> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW)
        .open(node(d)?)?;
    verify_fd(&f, d)?;
    Ok(f)
}

struct Info {
    device: Device,
    opens: u32,
    flags: String,
}
fn info(uuid: &str) -> Result<Info> {
    let data = dm(&[
        "info",
        "-c",
        "--noheadings",
        "--separator",
        ",",
        "-o",
        "uuid,name,major,minor,open,attr",
        "-u",
        uuid,
    ])?;
    let fields = data.split(',').map(str::trim).collect::<Vec<_>>();
    let [id, name, major, minor, opens, flags] = fields.as_slice() else {
        anyhow::bail!("invalid dm info {data}")
    };
    ensure!(*id == uuid && *name == uuid);
    let device = Device {
        major: major.parse()?,
        minor: minor.parse()?,
    };
    // Before the first resume some kernels expose only the control
    // interface. Check the kernel's UUID/name pair there for every state,
    // and require both identities in sysfs as soon as the table is live.
    ensure!(
        flags.len() == 4 && flags.is_ascii(),
        "invalid dm attributes {flags}"
    );
    if flags.starts_with('L') {
        ensure!(field(device, "dm/uuid")? == uuid && field(device, "dm/name")? == uuid);
    }
    Ok(Info {
        device,
        opens: opens.parse()?,
        flags: flags.to_string(),
    })
}

fn same_table(actual: &str, expected: &str) -> bool {
    let rows = |s: &str| {
        s.lines()
            .map(|l| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    };
    rows(actual) == rows(expected)
}

pub(super) struct Mapping {
    uuid: String,
    bindings: Vec<Binding>,
    created: bool,
    disk: Option<File>,
    guests: Vec<Device>,
    resources: Resources,
}

impl Mapping {
    pub fn acquire(stage: &mut Staged) -> Result<Self> {
        let c = &stage.record.consent;
        let esp = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(Path::new(PRIVATE).join(&c.esp))?;
        let mut map = Self::new(&c.dm_uuid);
        let survey = &stage.survey;
        let record = &mut stage.record;
        stage.lock.transition(record, Phase::Binding)?;
        map.build(
            &survey.layout,
            survey.private,
            [
                (
                    stage.primary.file(),
                    record.primary.clone().context("primary")?,
                ),
                (
                    stage.backup.file(),
                    record.backup.clone().context("backup")?,
                ),
                (&esp, survey.summary.esp.clone()),
            ],
            &survey.plan,
            |resources, phase| {
                record.resources = resources.clone();
                if phase == Phase::Binding {
                    stage.lock.save(record)
                } else {
                    stage.lock.transition(record, phase)
                }
            },
        )?;
        map.revalidate(stage)?;
        stage.lock.transition(&mut stage.record, Phase::Verified)?;
        Ok(map)
    }

    fn new(uuid: &str) -> Self {
        Self {
            uuid: uuid.into(),
            bindings: vec![],
            created: false,
            disk: None,
            guests: vec![],
            resources: Resources::default(),
        }
    }

    fn build(
        &mut self,
        layout: &ValidatedLayout,
        esp: PrivateEsp,
        files: [(&File, Identity); 3],
        preview: &Plan,
        mut save: impl FnMut(&Resources, Phase) -> Result<()>,
    ) -> Result<()> {
        let k = layout.kernel();
        let inst = layout.installation();
        let source_hash = direct::source(layout)?;
        let mut approved = inst.dedicated.clone();
        approved.push(inst.system);
        for p in &layout.table().partitions {
            if approved.contains(&p.unique_guid) {
                let dev = k
                    .partitions
                    .iter()
                    .find(|part| part.number == p.number)
                    .context("missing slot")?
                    .device;
                ensure!(members(dev, "holders")?.is_empty());
                drop(probe(dev)?);
                self.guests.push(dev);
            }
        }
        ensure!(approved.len() == self.guests.len());
        for (i, (file, id)) in files.into_iter().enumerate() {
            ensure!(
                !self.guests.contains(&survey::dev(id.device))
                    && survey::dev(id.device) != k.device
            );
            let binding = Binding::attach(file, &id, k.geometry.logical, i != 2)?;
            self.resources.loops.push(binding.device.to_string());
            self.bindings.push(binding);
            save(&self.resources, Phase::Binding)?;
        }
        policy::settle()?;
        for b in &self.bindings {
            policy::synthetic(&b.device.to_string())?;
        }
        let loops = Loops {
            primary: self.bindings[0].device,
            backup: self.bindings[1].device,
            esp: self.bindings[2].device,
        };
        let bound = planner::plan(layout, &approved, esp, loops)?;
        ensure!(preview.primary() == bound.primary() && preview.backup() == bound.backup());
        for row in bound.rows() {
            if let planner::Target::Guest { slot, device } = row.target {
                let part = k
                    .partitions
                    .iter()
                    .find(|p| p.number == slot)
                    .context("guest slot")?;
                ensure!(
                    part.device == device
                        && self.guests.contains(&device)
                        && row.start.checked_mul(512) == Some(part.offset_bytes)
                        && row.sectors.checked_mul(512) == Some(part.size_bytes),
                    "guest extent changed"
                );
            }
        }
        self.resources.table = bound.dm_table();
        self.check_targets()?;
        save(&self.resources, Phase::Binding)?;
        let id = &self.uuid;
        ensure!(id.starts_with("WADA-") && policy::identifier(id));
        dm(&["create", id, "--uuid", id, "--notable", "--mode", "0600"])?;
        self.created = true;
        let device = info(id)?.device;
        self.resources.output = Some(device.to_string());
        save(&self.resources, Phase::Binding)?;
        dm(&["load", "-u", id, "--table", &self.resources.table])?;
        ensure!(same_table(
            &dm(&["table", "--inactive", "-u", id])?,
            &self.resources.table
        ));
        save(&self.resources, Phase::Inactive)?;
        dm(&["resume", "-u", id])?;
        policy::settle()?;
        ensure!(info(id)?.device == device);
        policy::synthetic(&device.to_string())?;
        let file = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_EXCL | libc::O_DIRECT | libc::O_NOFOLLOW)
            .open(node(device)?)?;
        verify_fd(&file, device)?;
        self.disk = Some(file);
        save(&self.resources, Phase::Claimed)?;
        ensure!(
            source_hash == direct::source(layout)?,
            "source changed during activation"
        );
        self.verify(layout, preview)
    }

    fn inputs(&self) -> impl Iterator<Item = Device> + '_ {
        self.guests
            .iter()
            .copied()
            .chain(self.bindings.iter().map(|b| b.device))
    }
    fn check_targets(&self) -> Result<()> {
        let mut expected = self
            .inputs()
            .map(|d| d.to_string())
            .collect::<BTreeSet<_>>();
        for line in self.resources.table.lines() {
            let row = line.split_whitespace().collect::<Vec<_>>();
            match row.as_slice() {
                [_, _, "error"] => (),
                [_, _, "linear", dev, "0"] if expected.remove(*dev) => (),
                _ => anyhow::bail!("unapproved target"),
            }
        }
        ensure!(expected.is_empty());
        Ok(())
    }

    fn output(&self) -> Result<Device> {
        let current = info(&self.uuid)?;
        ensure!(Some(current.device.to_string()) == self.resources.output);
        ensure!(
            current.flags == "L--w" && current.opens == 1,
            "unexpected status {} opens {}",
            current.flags,
            current.opens
        );
        let active = dm(&["table", "-u", &self.uuid])?;
        ensure!(
            same_table(&active, &self.resources.table),
            "changed table {active}"
        );
        Ok(current.device)
    }

    pub fn disk(&self) -> Result<&File> {
        self.disk.as_ref().context("unclaimed map")
    }

    fn check_claims(&self, layout: &ValidatedLayout) -> Result<()> {
        let d = self.output()?;
        verify_fd(self.disk()?, d)?;
        policy::synthetic(&d.to_string())?;
        let g = layout.kernel().geometry;
        geometry(d, g.bytes, g.logical, false)?;
        ensure!(field(d, "queue/physical_block_size")? == g.physical.to_string());
        ensure!(members(d, "holders")?.is_empty());
        ensure!(members(d, "slaves")? == self.inputs().map(|dev| dev.to_string()).collect());
        for b in &self.bindings {
            b.verify()?;
            policy::synthetic(&b.device.to_string())?;
        }
        for input in self.inputs() {
            ensure!(
                members(input, "holders")? == BTreeSet::from([d.to_string()]),
                "unexpected holder of {input}"
            );
        }
        Ok(())
    }

    pub fn monitor(&self, stage: &Staged) -> Result<()> {
        self.check_claims(&stage.survey.layout)?;
        binding::unique(&self.bindings)?;
        ensure!(direct::source(&stage.survey.layout)? == stage.record.consent.plan.gpt_sha256);
        survey::running(stage)
    }

    fn verify(&self, layout: &ValidatedLayout, plan: &Plan) -> Result<()> {
        self.check_claims(layout)?;
        let g = layout.kernel().geometry;
        let mut view = direct::View {
            file: self.disk()?,
            position: 0,
            sector: g.logical.try_into()?,
        };
        for (start, bytes) in [
            (0, plan.primary()),
            (g.bytes - plan.backup().len() as u64, plan.backup()),
        ] {
            ensure!(
                wada_core::gpt::read_at(&mut view, start, bytes.len())? == bytes,
                "metadata drift"
            );
        }
        let part = layout
            .table()
            .partitions
            .iter()
            .find(|p| p.unique_guid == layout.installation().system)
            .context("Windows")?;
        let range = layout
            .kernel()
            .partitions
            .iter()
            .find(|p| p.number == part.number)
            .context("extent")?;
        ensure!(
            matches!(
                windows_state(&mut view, range.offset_bytes, range.size_bytes),
                WindowsState::Clean {
                    system_volume: true
                }
            ),
            "guest view is not clean"
        );
        Ok(())
    }

    pub fn revalidate(&self, stage: &Staged) -> Result<()> {
        binding::unique(&self.bindings)?;
        let holder = format!("dm-{}", self.output()?.minor);
        survey::revalidate(&stage.record, &holder)?;
        ensure!(
            direct::source(&stage.survey.layout)? == stage.record.consent.plan.gpt_sha256,
            "direct GPT mismatch"
        );
        self.verify(&stage.survey.layout, &stage.survey.plan)
    }

    pub fn release(mut self) -> Result<()> {
        self.disk()?.sync_all()?;
        self.output()?;
        self.cleanup()
    }

    fn cleanup(&mut self) -> Result<()> {
        self.disk.take();
        if self.created {
            self.created = false;
            let current = info(&self.uuid)?;
            ensure!(current.opens == 0);
            // Never reinterpret an unrecognised state as an empty map.
            ensure!(
                matches!(&current.flags.as_bytes()[..2], b"--" | b"-I" | b"L-"),
                "unexpected table state"
            );
            if sys(current.device).try_exists()? {
                ensure!(members(current.device, "holders")?.is_empty());
            }
            ensure!(Some(current.device.to_string()) == self.resources.output);
            for inactive in [false, true] {
                if current.flags.as_bytes().get(usize::from(inactive))
                    == Some(if inactive { &b'I' } else { &b'L' })
                {
                    let table = if inactive {
                        dm(&["table", "--inactive", "-u", &self.uuid])?
                    } else {
                        dm(&["table", "-u", &self.uuid])?
                    };
                    ensure!(
                        same_table(&table, &self.resources.table),
                        "refusing changed table"
                    );
                }
            }
            dm(&["remove", "-u", &self.uuid])?;
            policy::settle()?;
            ensure!(!sys(current.device).try_exists()?, "dm removal unverified");
        }
        while let Some(b) = self.bindings.pop() {
            let path = sys(b.device).join("loop/backing_file");
            drop(b);
            for _ in 0..100 {
                if !path.try_exists()? {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            ensure!(!path.try_exists()?, "loop is busy or reused");
        }
        Ok(())
    }
}
impl Drop for Mapping {
    fn drop(&mut self) {
        if let Err(e) = self.cleanup() {
            eprintln!("mapping requires quarantine: {e:#}");
        }
    }
}
