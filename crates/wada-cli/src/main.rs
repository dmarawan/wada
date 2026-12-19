//! The `wada` command.

mod prepare;
mod transfer_image;
mod vm;
#[cfg(windows)]
mod windows_vm;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use wada_core::doctor::{self, Report, Severity, Verdict};
use wada_core::host;
use wada_core::scan::{DiskScan, TableKind, Usage};

/// Wada: boot the other system of your dual boot as a VM.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Plan preparing this Windows or Linux to boot as the VM. Apply or undo only after confirmation.
    Prepare(prepare::Options),
    /// Pick the Windows to boot as a VM and record it for the Wada service. Run with sudo.
    Enroll(vm::EnrollOptions),
    /// Show the plan for booting the enrolled system as a VM, confirm, and start it.
    Start {
        /// The enrollment ID. Needed only if you have more than one.
        id: Option<String>,
        #[command(flatten)]
        options: vm::StartOptions,
    },
    /// Put a shortcut on the desktop that starts the enrolled Linux in one click. Windows
    /// host; run as administrator.
    Shortcut {
        /// The enrollment ID. Needed only if you have more than one.
        id: Option<String>,
        /// Open VMware full screen.
        #[arg(long)]
        full_screen: bool,
    },
    /// Show the running VM in a window, with sound, clipboard and USB devices you pick.
    View {
        /// The session ID. Defaults to the last one started here.
        session: Option<String>,
        /// Open the window full screen.
        #[arg(long)]
        full_screen: bool,
    },
    /// Show a VM session's phase.
    Status {
        /// The session ID. Defaults to the last one started here.
        session: Option<String>,
    },
    /// Ask the VM to shut down, then release the disk.
    Stop {
        /// The session ID. Defaults to the last one started here.
        session: Option<String>,
    },
    /// Check whether the other OS can be booted as a VM here. Only reads; changes nothing.
    Doctor {
        /// Scan this disk image instead of the computer's disks. Repeatable.
        #[arg(long = "image", value_name = "FILE")]
        images: Vec<PathBuf>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Used by Wada's Hyper-V script: write the GPU transfer disk as a fixed VHD.
    #[command(hide = true)]
    TransferImage {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        label: String,
        /// DEST=DIR: the directory's contents under DEST.
        #[arg(long)]
        tree: Vec<String>,
        /// DEST=FILE.
        #[arg(long)]
        file: Vec<String>,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("wada: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    match Cli::parse().command {
        Command::Prepare(options) => {
            prepare::run(options)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Enroll(options) => vm::enroll(options).map(|()| ExitCode::SUCCESS),
        Command::Start { id, options } => vm::start(id, options).map(|()| ExitCode::SUCCESS),
        Command::Shortcut { id, full_screen } => {
            vm::shortcut(id, full_screen).map(|()| ExitCode::SUCCESS)
        }
        Command::View {
            session,
            full_screen,
        } => vm::view(session, full_screen).map(|()| ExitCode::SUCCESS),
        Command::Status { session } => vm::status(session).map(|()| ExitCode::SUCCESS),
        Command::Stop { session } => vm::stop(session).map(|()| ExitCode::SUCCESS),
        Command::TransferImage {
            out,
            label,
            tree,
            file,
        } => {
            let items = tree
                .iter()
                .map(|a| transfer_image::Item::parse(a, true))
                .chain(file.iter().map(|a| transfer_image::Item::parse(a, false)))
                .collect::<Result<Vec<_>>>()?;
            transfer_image::write(&out, &label, &items)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor { images, json } => {
            let scan = if images.is_empty() {
                match host::scan_host() {
                    Ok(scan) => scan,
                    Err(err) => bail!(err),
                }
            } else {
                host::scan_images(&images)
            };
            let report = doctor::diagnose(host::host_info(), scan);
            if json {
                let text = serde_json::to_string_pretty(&report).context("writing JSON")?;
                println!("{text}");
            } else {
                print_report(&report);
            }
            Ok(match report.verdict {
                Verdict::Blocked => ExitCode::from(2),
                Verdict::Ready | Verdict::NothingToBoot => ExitCode::SUCCESS,
            })
        }
    }
}

fn print_report(report: &Report) {
    println!("Wada doctor (read-only: nothing on your disks was changed)\n");
    for disk in &report.disks {
        print_disk(disk);
    }

    if !report.systems.is_empty() {
        println!("Systems found:");
        for system in &report.systems {
            let mut notes = Vec::new();
            if system.running_here {
                notes.push("running now");
            }
            if system.encrypted {
                notes.push("encrypted");
            }
            let notes = if notes.is_empty() {
                String::new()
            } else {
                format!(" ({})", notes.join(", "))
            };
            println!(
                "  {:?} on {}{notes}",
                system.kind,
                system.volumes.join(", ")
            );
        }
        println!();
    }

    if !report.findings.is_empty() {
        println!("Findings:");
        for finding in &report.findings {
            let tag = match finding.severity {
                Severity::Ok => "OK   ",
                Severity::Info => "INFO ",
                Severity::Warn => "WARN ",
                Severity::Block => "BLOCK",
            };
            println!("  [{tag}] {}", finding.message);
            if let Some(hint) = &finding.hint {
                println!("          -> {hint}");
            }
        }
        println!();
    }

    println!(
        "{}",
        match report.verdict {
            Verdict::Ready =>
                "Verdict: nothing blocks booting it as a VM. Next: sudo wada enroll, then wada start.",
            Verdict::Blocked => "Verdict: blocked. Fix the BLOCK findings above first.",
            Verdict::NothingToBoot => "Verdict: no other system to boot was found.",
        }
    );
}

fn print_disk(disk: &DiskScan) {
    let table = match disk.table {
        TableKind::Gpt => "GPT",
        TableKind::Mbr => "MBR",
        TableKind::None => "no partition table",
        TableKind::Unreadable => "unreadable",
    };
    let size = disk.size.map(human_size).unwrap_or_default();
    let model = disk.model.as_deref().unwrap_or("");
    println!("Disk {}  {size}  {table}  {model}", disk.path);
    for part in &disk.partitions {
        let usage: Vec<String> = part
            .in_use
            .iter()
            .map(|u| match u {
                Usage::Mounted { at } => format!("mounted at {at}"),
                Usage::Swap => "swap on".to_owned(),
                Usage::HeldBy { device } => format!("held by {device}"),
            })
            .collect();
        println!(
            "  #{:<2} {:<19} {:<10} {:>10}  {}",
            part.number,
            part.role.label(),
            part.filesystem.to_string(),
            human_size(part.size),
            usage.join(", ")
        );
    }
    println!();
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
