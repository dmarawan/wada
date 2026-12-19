//! One-shot preparation of the running OS (Windows or Linux) so it can later
//! boot as Wada's VM. Never takes a disk or offline hive.
use std::path::PathBuf;

use clap::Args;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, test))]
mod plan;
#[cfg(windows)]
mod windows;

#[derive(Args)]
#[command(group(clap::ArgGroup::new("change").args(["apply", "undo"])))]
pub struct Options {
    /// Windows only, required there: root of the extracted virtio-win media
    /// with viostor and NetKVM.
    #[arg(long, value_name = "DIR", conflicts_with = "undo")]
    virtio_win: Option<PathBuf>,
    /// Linux only: also make this fstab mount optional, because its partition
    /// will be missing in the VM. Repeatable.
    #[arg(long, value_name = "MOUNTPOINT", conflicts_with = "undo")]
    guard: Vec<String>,
    /// Apply the displayed plan after confirmation. Default is read-only.
    #[arg(long)]
    apply: bool,
    /// Restore the recorded state from this machine's preparation log.
    #[arg(long)]
    undo: bool,
    /// Linux package migration only: undo just the old display files, even in a VM.
    #[cfg(target_os = "linux")]
    #[arg(long, requires = "undo")]
    legacy_display: bool,
    /// Explicitly confirm --apply or --undo without an interactive prompt.
    #[arg(long, requires = "change")]
    yes: bool,
}

// The flags of the other OS are refused here, before anything is read.
#[cfg(windows)]
pub fn run(opts: Options) -> anyhow::Result<()> {
    anyhow::ensure!(
        opts.guard.is_empty(),
        "--guard is for preparing a Linux installation"
    );
    anyhow::ensure!(
        opts.undo || opts.virtio_win.is_some(),
        "--virtio-win DIR is required to prepare Windows"
    );
    windows::run(opts)
}

#[cfg(target_os = "linux")]
pub fn run(opts: Options) -> anyhow::Result<()> {
    anyhow::ensure!(
        opts.virtio_win.is_none(),
        "--virtio-win is for preparing Windows. Linux needs no driver media"
    );
    linux::run(linux::Request {
        apply: opts.apply,
        undo: opts.undo,
        legacy_display: opts.legacy_display,
        yes: opts.yes,
        guards: opts.guard,
    })
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn run(_: Options) -> anyhow::Result<()> {
    anyhow::bail!("prepare runs natively in Windows or Linux")
}

#[cfg(test)]
mod tests {
    use crate::{Cli, Command};
    use clap::Parser;

    #[test]
    fn dry_by_default_and_no_implicit_confirmation() {
        let cli = Cli::try_parse_from(["wada", "prepare", "--virtio-win", "D:\\"]).unwrap();
        assert!(matches!(cli.command, Command::Prepare(o) if !o.apply && !o.undo && !o.yes));
        assert!(Cli::try_parse_from(["wada", "prepare", "--virtio-win", ".", "--yes"]).is_err());
        assert!(Cli::try_parse_from(["wada", "prepare", "--apply", "--undo"]).is_err());
        assert!(Cli::try_parse_from(["wada", "prepare", "--undo", "--yes"]).is_ok());
    }

    fn options(args: &[&str]) -> super::Options {
        let cli = Cli::try_parse_from([&["wada", "prepare"], args].concat()).unwrap();
        let Command::Prepare(options) = cli.command else {
            panic!("not prepare")
        };
        options
    }

    #[test]
    fn guard_is_repeatable_and_never_combines_with_undo() {
        let o = options(&["--guard", "/mnt/windows", "--guard", "/data", "--apply"]);
        assert_eq!(o.guard, ["/mnt/windows", "/data"]);
        assert!(o.apply && !o.yes && o.virtio_win.is_none());
        assert!(options(&[]).guard.is_empty());
        assert!(Cli::try_parse_from(["wada", "prepare", "--guard", "/d", "--undo"]).is_err());
        assert!(Cli::try_parse_from(["wada", "prepare", "--virtio-win", ".", "--undo"]).is_err());
        assert!(Cli::try_parse_from(["wada", "prepare", "--guard"]).is_err());
    }

    // Each OS refuses the other's flag before it looks at the system.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_refuses_virtio_win() {
        let err = super::run(options(&["--virtio-win", "/media", "--apply", "--yes"]));
        assert!(
            format!("{:#}", err.unwrap_err()).contains("--virtio-win is for preparing Windows")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_refuses_guard_and_needs_media() {
        let err = super::run(options(&["--virtio-win", "D:\\", "--guard", "/mnt"]));
        assert!(format!("{:#}", err.unwrap_err()).contains("--guard is for preparing a Linux"));
        let err = super::run(options(&["--apply", "--yes"]));
        assert!(format!("{:#}", err.unwrap_err()).contains("--virtio-win DIR is required"));
    }
}
