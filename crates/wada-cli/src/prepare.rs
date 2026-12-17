//! One-shot, native Windows preparation. Never takes a disk or offline hive.
use std::path::PathBuf;

use clap::Args;

#[cfg(any(windows, test))]
mod plan;
#[cfg(windows)]
mod windows;

#[derive(Args)]
#[command(group(clap::ArgGroup::new("change").args(["apply", "undo"])))]
pub struct Options {
    /// Root of the extracted virtio-win media with viostor and NetKVM.
    #[arg(
        long,
        value_name = "DIR",
        required_unless_present = "undo",
        conflicts_with = "undo"
    )]
    virtio_win: Option<PathBuf>,
    /// Apply the displayed plan after confirmation. Default is read-only.
    #[arg(long)]
    apply: bool,
    /// Restore the recorded state from this machine's preparation log.
    #[arg(long)]
    undo: bool,
    /// Explicitly confirm --apply or --undo without an interactive prompt.
    #[arg(long, requires = "change")]
    yes: bool,
}

#[cfg(windows)]
pub use windows::run;

#[cfg(not(windows))]
pub fn run(_: Options) -> anyhow::Result<()> {
    anyhow::bail!("prepare must run natively in Windows as an administrator")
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
}
