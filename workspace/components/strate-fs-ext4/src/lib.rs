//! EXT4 filesystem component for Strat9-OS
//!
//! Thin re-export of the `ext4_rs` implementation used by the EXT4 strate.
//! The Strat9 block-device adapter (backed by `SYS_VOLUME_*`) lives in the
//! strate binary, next to the IPC protocol it serves.

#![no_std]

pub use ext4_rs::{BlockDevice, Errno, Ext4, Ext4Error, InodeFileType};
