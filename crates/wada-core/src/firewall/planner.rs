//! Project a validated installation onto a disk of the same size. This module
//! only describes a table. Resolving and claiming its backing devices, checking
//! loop sizes and tracing backing files to safe storage belong to activation.

use std::collections::HashSet;
use std::fmt;

use thiserror::Error;

use super::{Device, ValidatedLayout};
use crate::gpt::{GptError, GptPartition, GptTable};
use crate::guid::{Guid, types};

pub(crate) mod encode;
#[cfg(test)]
mod tests;

const MIB: u64 = 1 << 20;
const SLOTS: u32 = 128;
const DM_SECTOR: u64 = 512;

#[derive(Debug, Clone, Copy)]
pub struct PrivateEsp {
    pub slot: u32,
    /// Stable per VM, distinct from every source identity.
    pub guid: Guid,
}

/// Proposed loop device numbers, supplied as data. Positions are fixed by
/// purpose and every linear target starts at offset zero in its own device.
#[derive(Debug, Clone, Copy)]
pub struct Loops {
    pub primary: Device,
    pub esp: Device,
    pub backup: Device,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Error,
    Primary(Device),
    Esp(Device),
    Guest { slot: u32, device: Device },
    Backup(Device),
}

/// Both fields count 512-byte sectors, including on 4Kn disks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub start: u64,
    pub sectors: u64,
    pub target: Target,
}

impl fmt::Display for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} ", self.start, self.sectors)?;
        let device = match self.target {
            Target::Error => return f.write_str("error"),
            Target::Primary(d) | Target::Esp(d) | Target::Backup(d) => d,
            Target::Guest { device, .. } => device,
        };
        write!(f, "linear {device} 0")
    }
}

pub struct Plan {
    rows: Vec<Row>,
    primary: Vec<u8>,
    backup: Vec<u8>,
}

impl Plan {
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn dm_table(&self) -> String {
        self.rows.iter().map(|row| format!("{row}\n")).collect()
    }

    /// First MiB, including the protective MBR.
    pub fn primary(&self) -> &[u8] {
        &self.primary
    }

    /// Last MiB, including the backup header at the very end.
    pub fn backup(&self) -> &[u8] {
        &self.backup
    }
}

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("approval must name exactly the recorded guest partitions once each")]
    Approval,
    #[error("wrong ESP slot or conflicting private ESP identity")]
    Esp,
    #[error("invalid or aliased backing device")]
    Device,
    #[error("the projection cannot preserve slots and extents with two private MiB")]
    Bounds,
    #[error("generated GPT differs from the requested view")]
    Mismatch,
    #[error("generated GPT failed validation: {0}")]
    Readback(#[from] GptError),
}

/// Require explicit approval for the entire recorded boot set. The physical
/// ESP is never approvable. T7 supplies the private FAT volume separately.
pub fn plan(
    layout: &ValidatedLayout,
    approved: &[Guid],
    esp: PrivateEsp,
    loops: Loops,
) -> Result<Plan, PlanError> {
    let kernel = layout.kernel();
    let installation = layout.installation();
    let source = layout.table();
    let mut guests = HashSet::from([installation.system]);
    guests.extend(&installation.dedicated);
    if guests.len() != approved.len() || approved.iter().any(|id| !guests.remove(id)) {
        return Err(PlanError::Approval);
    }
    let mut devices = HashSet::from([kernel.device]);
    devices.extend(kernel.partitions.iter().map(|p| p.device));
    for device in [loops.primary, loops.esp, loops.backup] {
        if device.major != 7 || !device.valid() || !devices.insert(device) {
            return Err(PlanError::Device);
        }
    }
    if esp.guid.is_zero()
        || esp.guid == source.disk_guid
        || source.partitions.iter().any(|p| p.unique_guid == esp.guid)
    {
        return Err(PlanError::Esp);
    }

    let geometry = kernel.geometry;
    let end = geometry
        .bytes
        .checked_sub(MIB)
        .filter(|&b| b > MIB)
        .ok_or(PlanError::Bounds)?;
    let mut view = GptTable {
        sector_size: source.sector_size,
        disk_guid: source.disk_guid,
        partitions: Vec::new(),
    };
    let mut rows = vec![row(0, MIB, Target::Primary(loops.primary))?];
    // Keep the GPT in slot order. Sort the mappings separately by byte offset.
    let mut visible = Vec::new();
    for p in &source.partitions {
        let (entry, target) = if p.unique_guid == installation.esp {
            if esp.slot != p.number {
                return Err(PlanError::Esp);
            }
            let entry = GptPartition {
                type_guid: types::EFI_SYSTEM,
                unique_guid: esp.guid,
                attributes: 0,
                name: "Wada EFI".into(),
                ..p.clone()
            };
            (entry, Target::Esp(loops.esp))
        } else if approved.contains(&p.unique_guid) {
            let part = kernel
                .partitions
                .iter()
                .find(|k| k.number == p.number)
                .ok_or(PlanError::Device)?;
            (
                p.clone(),
                Target::Guest {
                    slot: p.number,
                    device: part.device,
                },
            )
        } else {
            continue;
        };
        if !(1..=SLOTS).contains(&p.number) {
            return Err(PlanError::Bounds);
        }
        // Admission bounded both LBAs by D/L. Keep the exclusive end in
        // bytes until the last conversion to dm's fixed sector units.
        let start = p.offset(geometry.logical);
        let stop = (p.last_lba + 1) * geometry.logical;
        if start < MIB || stop > end {
            return Err(PlanError::Bounds);
        }
        visible.push((start, stop, target));
        view.partitions.push(entry);
    }
    visible.sort_unstable_by_key(|&(start, _, _)| start);
    visible.push((end, geometry.bytes, Target::Backup(loops.backup)));
    let mut cursor = MIB;
    for (start, stop, target) in visible {
        if start < cursor {
            return Err(PlanError::Bounds);
        }
        if cursor < start {
            rows.push(row(cursor, start, Target::Error)?);
        }
        rows.push(row(start, stop, target)?);
        cursor = stop;
    }
    let (primary, backup) = encode::metadata(&view, geometry)?;
    Ok(Plan {
        rows,
        primary,
        backup,
    })
}

fn row(start: u64, stop: u64, target: Target) -> Result<Row, PlanError> {
    if start >= stop || !start.is_multiple_of(DM_SECTOR) || !stop.is_multiple_of(DM_SECTOR) {
        return Err(PlanError::Bounds);
    }
    Ok(Row {
        start: start / DM_SECTOR,
        sectors: (stop - start) / DM_SECTOR,
        target,
    })
}
