//! The `wada` command.

mod prepare;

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
    /// Check whether the other OS can be booted as a VM here. Only reads; changes nothing.
    Doctor {
        /// Scan this disk image instead of the computer's disks. Repeatable.
        #[arg(long = "image", value_name = "FILE")]
        images: Vec<PathBuf>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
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
                "Verdict: nothing blocks booting it as a VM. (The boot step comes in phase 1.)",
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
