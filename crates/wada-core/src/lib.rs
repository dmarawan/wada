//! Core of Wada: reads disks without changing them, works out which operating
//! systems live where, and decides whether one of them can safely be booted as
//! a virtual machine from the other.
//!
//! Nothing in this crate writes to a disk. See `AGENTS.md` for the safety rules.

pub mod bcd;
pub mod classify;
mod crc32;
pub mod doctor;
pub mod efi_boot;
pub mod fat;
pub mod firewall;
pub mod gpt;
pub mod guid;
pub mod host;
pub mod ntfs;
pub mod probe;
pub mod scan;

#[cfg(test)]
mod testutil;
