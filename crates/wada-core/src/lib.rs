//! Core of Wada: reads disks without changing them, works out which operating
//! systems live where, and decides whether one of them can safely be booted as
//! a virtual machine from the other.
//!
//! The NBD server writes only through a caller-supplied backend. See `AGENTS.md`.

pub mod bcd;
pub mod classify;
mod crc32;
pub mod display;
pub mod doctor;
pub mod efi_boot;
pub mod fat;
pub mod firewall;
pub mod gpt;
pub mod guid;
pub mod host;
pub mod limine;
pub mod nbd;
pub mod ntfs;
pub mod pe;
pub mod probe;
pub mod scan;
pub mod vhdx;

#[cfg(test)]
mod testutil;
