//! Native Linux preparation: the virtio drivers the VM's root disk needs go
//! into the initramfs, fstab mounts whose partitions the VM will not have
//! become optional, services that drive real hardware skip the VM,
//! Hyprland draws in software when the VM is VMware's, and under Hyper-V the
//! initramfs has its drivers and apps get the GPU partition.
//!
//! Every function takes the system's root directory. The real run uses `/`;
//! tests lay out a fake system in a temporary directory. Nothing is ever
//! written outside that root, and commands go through [`System`] so tests only
//! record them.

mod checks;
mod files;
mod fstab;
mod graphics;
mod hyperv;
mod initramfs;
mod journal;
mod services;
#[cfg(test)]
mod tests;

use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub use initramfs::Generator;
pub use journal::Journal;

/// What the person asked for on the command line.
pub struct Request {
    pub apply: bool,
    pub undo: bool,
    pub legacy_display: bool,
    pub yes: bool,
    pub guards: Vec<String>,
}

/// Programs Wada runs on the system it prepares.
pub trait System {
    /// Runs `argv` and fails unless it exits successfully.
    fn run(&mut self, argv: &[&str]) -> Result<()>;
    /// The VM type `systemd-detect-virt --vm` reports, if any.
    fn detect_virt(&mut self) -> Option<String>;
}

struct Native;

impl System for Native {
    fn run(&mut self, argv: &[&str]) -> Result<()> {
        let (program, args) = argv.split_first().context("empty command")?;
        let status = std::process::Command::new(program)
            .args(args)
            // A different config file would not read Wada's drop-in.
            .env_remove("MKINITCPIO_CONF")
            .status()
            .with_context(|| format!("starting {program}"))?;
        ensure!(status.success(), "{} failed ({status})", argv.join(" "));
        Ok(())
    }

    fn detect_virt(&mut self) -> Option<String> {
        let output = std::process::Command::new("systemd-detect-virt")
            .arg("--vm")
            .output()
            .ok()?;
        let kind = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        (output.status.success() && !kind.is_empty() && kind != "none").then_some(kind)
    }
}

/// One change to a file. Paths are absolute inside the prepared system.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    /// A new file only Wada writes. `created_dir`: its directory was missing
    /// too, so undo removes the directory if it is empty again.
    File {
        path: String,
        contents: String,
        sha256: String,
        created_dir: bool,
    },
    /// `/etc/fstab` with options added to some lines and every other byte kept.
    Fstab {
        before: String,
        before_sha256: String,
        after: String,
        after_sha256: String,
    },
}

impl Change {
    fn describe(&self, undo: bool) -> Vec<String> {
        match self {
            Self::File { path, contents, .. } => {
                let body = contents
                    .lines()
                    .filter(|l| !l.starts_with('#') && !l.starts_with('[') && !l.is_empty())
                    .collect::<Vec<_>>();
                if undo {
                    vec![format!("Remove {path}")]
                } else if body.len() <= 1 {
                    vec![format!("Create {path}: {}", body.join(" "))]
                } else {
                    let mut lines = vec![format!("Create {path}:")];
                    lines.extend(body.iter().map(|l| format!("    {l}")));
                    lines
                }
            }
            Self::Fstab { before, after, .. } => {
                let (from, to) = if undo {
                    (after, before)
                } else {
                    (before, after)
                };
                let mut lines = vec![format!(
                    "{} /etc/fstab:",
                    if undo { "Restore" } else { "Edit" }
                )];
                for (old, new) in from.split('\n').zip(to.split('\n')) {
                    if old != new {
                        lines.push(format!("    - {old}"));
                        lines.push(format!("    + {new}"));
                    }
                }
                lines
            }
        }
    }
}

/// Everything `--apply` would do, and what the person should know first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    pub changes: Vec<Change>,
    /// The initramfs generator to rerun, when a drop-in for it is planned.
    pub generator: Option<Generator>,
    pub daemon_reload: bool,
    /// Facts that need no change.
    pub notes: Vec<String>,
    /// Problems Wada does not fix but the person must know about.
    pub warnings: Vec<String>,
}

const DAEMON_RELOAD: &[&str] = &["systemctl", "daemon-reload"];

impl Plan {
    fn commands(&self, root: &Path) -> Vec<&'static [&'static str]> {
        let mut commands = vec![];
        if self.daemon_reload {
            commands.push(DAEMON_RELOAD);
        }
        if let Some(generator) = self.generator {
            commands.push(generator.regenerate(root));
        }
        commands
    }
}

/// Reads the system under `root` and works out the changes. Only reads.
pub fn inspect(root: &Path, guards: &[String]) -> Result<Plan> {
    // Both nofail's timeout and ConditionVirtualization are systemd's, and
    // apply and undo end with a systemd reload.
    ensure!(
        files::at(root, "/run/systemd/system")?.is_dir(),
        "this Linux does not run systemd. Wada can only prepare systemd systems"
    );
    let mut plan = Plan::default();
    let boot = fstab::boot(root)?;
    plan.warnings.extend(boot.warnings.iter().cloned());

    let initramfs = initramfs::plan(root)?;
    plan.notes.extend(initramfs.notes);
    if let Some(change) = initramfs.change {
        plan.changes.push(change);
        plan.generator = initramfs.generator;
    }

    let fstab = fstab::plan(root, guards, &boot.kernel_mounts)?;
    plan.notes.extend(fstab.notes);
    if let Some(change) = fstab.change {
        plan.changes.push(change);
        // systemd turns fstab into mount units only on a reload.
        plan.daemon_reload = true;
    }

    let services = services::plan(root)?;
    plan.notes.extend(services.notes);
    if !services.changes.is_empty() {
        plan.changes.extend(services.changes);
        plan.daemon_reload = true;
    }

    let graphics = graphics::plan(root)?;
    plan.notes.extend(graphics.notes);
    plan.changes.extend(graphics.change);

    let hyperv = hyperv::plan(root)?;
    plan.notes.extend(hyperv.notes);
    plan.warnings.extend(hyperv.warnings);
    plan.changes.extend(hyperv.changes);
    plan.generator = plan.generator.or(hyperv.generator);
    plan.daemon_reload |= hyperv.daemon_reload;
    files::share_dirs(&mut plan.changes);

    plan.warnings.extend(checks::hibernation(root));
    Ok(plan)
}

// Save the intent before each change, so an interrupted apply can be undone:
// undo accepts a recorded change that never happened.
pub fn apply(root: &Path, plan: &Plan, system: &mut impl System) -> Result<()> {
    let lock = journal::lock(root, true)?;
    ensure!(
        !journal::exists(root)?,
        "already prepared or interrupted. Run wada prepare --undo first"
    );
    let mut journal = Journal::new(plan, lock.created);
    for change in &plan.changes {
        journal.changes.push(change.clone());
        journal::save(root, &journal)?;
        make(root, change)?;
    }
    for command in plan.commands(root) {
        system.run(command)?;
        journal.ran.push(command.join(" "));
        journal::save(root, &journal)?;
    }
    Ok(())
}

fn make(root: &Path, change: &Change) -> Result<()> {
    match change {
        Change::File {
            path,
            contents,
            created_dir,
            ..
        } => files::create(root, path, contents.as_bytes(), *created_dir),
        Change::Fstab { before, after, .. } => {
            fstab::replace(root, before.as_bytes(), after.as_bytes())
        }
    }
}

// Every recorded change is checked before the first one is reversed.
pub fn undo(root: &Path, mut journal: Journal, system: &mut impl System) -> Result<()> {
    let _lock = journal::lock(root, false)?;
    ensure!(
        journal::load(root)?.as_ref() == Some(&journal),
        "the journal changed. Review the undo again"
    );
    let mut problems = vec![];
    for change in &journal.changes {
        if let Err(err) = verify_undo(root, change) {
            problems.push(format!("{err:#}"));
        }
    }
    ensure!(
        problems.is_empty(),
        "nothing was changed, because the system no longer matches what Wada wrote:\n  {}",
        problems.join("\n  ")
    );
    while let Some(change) = journal.changes.last() {
        match change {
            Change::File {
                path,
                sha256,
                created_dir,
                ..
            } => files::remove(root, path, sha256, *created_dir)?,
            Change::Fstab {
                before,
                after,
                after_sha256,
                ..
            } => {
                files::clean_temp(root, fstab::PATH)?;
                if files::sha256(&fstab::read(root)?) == *after_sha256 {
                    fstab::replace(root, after.as_bytes(), before.as_bytes())?;
                }
            }
        }
        journal.changes.pop();
        journal::save(root, &journal)?;
    }
    if journal.daemon_reload {
        system.run(DAEMON_RELOAD)?;
    }
    if let Some(generator) = journal.generator {
        system.run(generator.regenerate(root))?;
    }
    journal::delete(root, journal.created_dir)
}

fn verify_undo(root: &Path, change: &Change) -> Result<()> {
    match change {
        Change::File { path, sha256, .. } => files::check_removable(root, path, sha256),
        Change::Fstab {
            before_sha256,
            after,
            after_sha256,
            ..
        } => {
            let current = fstab::read(root)?;
            let hash = files::sha256(&current);
            if hash == *after_sha256 || hash == *before_sha256 {
                return Ok(());
            }
            bail!(
                "/etc/fstab changed after Wada edited it. Lines Wada wrote that are gone or differ (-) and lines that are new (+):\n{}",
                fstab::difference(after, &String::from_utf8_lossy(&current))
            )
        }
    }
}

// A package upgrade can happen inside the VM. Limit this exception to
// undoing three journaled file creations, never boot changes or commands.
// Reuse File's hash and directory checks rather than admitting a general
// delete operation or treating an unjournaled file as ours by name.
fn retire_display(
    root: &Path,
    request: &Request,
    confirm: &mut dyn FnMut(&str) -> Result<bool>,
    out: &mut dyn Write,
) -> Result<()> {
    ensure!(
        request.undo && !request.apply,
        "--legacy-display requires --undo"
    );
    let mut journal = journal::load(root)?.context("no Linux preparation journal to undo")?;
    let selected: Vec<_> = journal
        .changes
        .iter()
        .enumerate()
        .rev()
        .filter_map(|(i, c)| hyperv::legacy_display(c).then_some(i))
        .collect();
    if selected.is_empty() {
        writeln!(out, "No legacy display files to remove.")?;
        return Ok(());
    }
    for &i in &selected {
        for line in journal.changes[i].describe(true) {
            writeln!(out, "  {line}")?;
        }
    }
    if !request.yes && !confirm("UNDO")? {
        bail!("cancelled without changes");
    }
    let _lock = journal::lock(root, false)?;
    ensure!(
        journal::load(root)?.as_ref() == Some(&journal),
        "the journal changed. Review the undo again"
    );
    for &i in &selected {
        verify_undo(root, &journal.changes[i])?;
    }
    // Descending indices keep earlier entries stable. A crash before
    // save is retryable because undo also accepts an absent file.
    for i in selected {
        let Change::File {
            path,
            sha256,
            created_dir,
            ..
        } = journal.changes.remove(i)
        else {
            bail!("expected a display file");
        };
        files::remove(root, &path, &sha256, created_dir)?;
        journal::save(root, &journal)?;
    }
    writeln!(
        out,
        "Removed the old display files. Other preparation is unchanged."
    )?;
    Ok(())
}

/// The whole command: checks, plan, confirmation, then apply or undo.
pub fn execute(
    root: &Path,
    request: &Request,
    euid: u32,
    system: &mut impl System,
    confirm: &mut dyn FnMut(&str) -> Result<bool>,
    out: &mut dyn Write,
) -> Result<()> {
    let changing = request.apply || request.undo;
    if changing {
        ensure!(
            euid == 0,
            "--apply and --undo change system files. Run as root: sudo wada prepare ..."
        );
    }
    if request.legacy_display {
        return retire_display(root, request, confirm, out);
    }
    let vm = checks::virtualization(root, system);
    if let Some(kind) = &vm {
        ensure!(
            !changing,
            "this Linux is running in a VM ({kind}). Prepare it on its native boot"
        );
    }

    if request.undo {
        let journal = journal::load(root)?.context("no Linux preparation journal to undo")?;
        for change in journal.changes.iter().rev() {
            for line in change.describe(true) {
                writeln!(out, "  {line}")?;
            }
        }
        for command in journal.commands(root) {
            writeln!(out, "  Run {}", command.join(" "))?;
        }
        if !request.yes && !confirm("UNDO")? {
            bail!("cancelled without changes");
        }
        undo(root, journal, system).context("undo incomplete. Keep the journal and retry")?;
        writeln!(
            out,
            "Restored the files Wada changed and removed its journal."
        )?;
        return Ok(());
    }

    match journal::exists(root) {
        Ok(false) => {}
        Ok(true) => bail!("already prepared or interrupted. Run wada prepare --undo first"),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied && !changing => writeln!(
            out,
            "Note: only root can see whether Wada prepared this Linux before; --apply checks."
        )?,
        Err(err) => return Err(err).context("checking for an earlier preparation"),
    }
    let plan = inspect(root, &request.guards)?;
    for note in &plan.notes {
        writeln!(out, "  OK: {note}")?;
    }
    for warning in &plan.warnings {
        writeln!(out, "  WARNING: {warning}")?;
    }
    if plan.changes.is_empty() {
        writeln!(out, "Nothing to change.")?;
        return Ok(());
    }
    writeln!(out, "Changes:")?;
    for change in &plan.changes {
        for line in change.describe(false) {
            writeln!(out, "  {line}")?;
        }
    }
    for command in plan.commands(root) {
        writeln!(out, "  Run {}", command.join(" "))?;
    }
    if !request.apply {
        if vm.is_some() {
            writeln!(
                out,
                "This Linux is running in a VM now; --apply only works on its native boot."
            )?;
        }
        writeln!(
            out,
            "Dry run. Repeat with --apply as root to make these changes."
        )?;
        return Ok(());
    }
    if !request.yes && !confirm("APPLY")? {
        bail!("cancelled without changes");
    }
    ensure!(
        inspect(root, &request.guards)? == plan,
        "the system changed. Review a new plan"
    );
    apply(root, &plan, system)
        .context("preparation interrupted. Read the message above, then run wada prepare --undo")?;
    writeln!(
        out,
        "Prepared this Linux. Shut it down fully (never hibernate) before Windows boots it. To reverse, run wada prepare --undo."
    )?;
    Ok(())
}

pub fn run(request: Request) -> Result<()> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let mut confirm = |word: &str| -> Result<bool> {
        println!("Type {word} to confirm changes to this Linux installation.");
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        Ok(answer.trim() == word)
    };
    execute(
        Path::new("/"),
        &request,
        euid,
        &mut Native,
        &mut confirm,
        &mut io::stdout(),
    )
}
