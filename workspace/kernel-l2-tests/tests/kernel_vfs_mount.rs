//! L2 : mount table path canonicalization and longest-prefix resolution.
//!
//! Includes the real kernel `vfs/mount.rs` with minimal host shims for the
//! process/scheme/error types.
#![allow(dead_code)]
extern crate alloc;

use alloc::sync::Arc;

pub mod process {
    pub type Pid = u32;
}

pub mod syscall {
    pub mod error {
        pub use kernel_l2_tests::syscall::error::*;
    }
}

pub mod scheme {
    pub use kernel_l2_tests::vfs::scheme::*;
}

pub mod silo {
    pub fn current_net_namespace_key() -> u32 {
        0
    }
}

pub mod vfs {
    pub mod netns_scheme {
        pub fn scheme() -> crate::scheme::DynScheme {
            alloc::sync::Arc::new(crate::DummyScheme)
        }
    }
    pub mod cgroupfs {
        pub fn scheme() -> crate::scheme::DynScheme {
            alloc::sync::Arc::new(crate::DummyScheme)
        }
    }
}

#[path = "../../kernel/src/vfs/mount.rs"]
mod mount;

use mount::MountTable;
use scheme::{DirEntry, FileFlags, FileStat, OpenFlags, OpenResult, Scheme};

struct DummyScheme;

impl Scheme for DummyScheme {
    fn open(&self, _path: &str, _flags: OpenFlags) -> Result<OpenResult, syscall::error::SyscallError> {
        Err(syscall::error::SyscallError::NotImplemented)
    }
    fn read(
        &self,
        _file_id: u64,
        _offset: u64,
        _buf: &mut [u8],
    ) -> Result<usize, syscall::error::SyscallError> {
        Err(syscall::error::SyscallError::NotImplemented)
    }
    fn write(
        &self,
        _file_id: u64,
        _offset: u64,
        _buf: &[u8],
    ) -> Result<usize, syscall::error::SyscallError> {
        Err(syscall::error::SyscallError::NotImplemented)
    }
    fn close(&self, _file_id: u64) -> Result<(), syscall::error::SyscallError> {
        Ok(())
    }
    fn stat(&self, _file_id: u64) -> Result<FileStat, syscall::error::SyscallError> {
        Err(syscall::error::SyscallError::NotImplemented)
    }
    fn readdir(&self, _file_id: u64) -> Result<alloc::vec::Vec<DirEntry>, syscall::error::SyscallError> {
        Err(syscall::error::SyscallError::NotImplemented)
    }
}

fn scheme() -> scheme::DynScheme {
    Arc::new(DummyScheme)
}

#[test]
fn resolve_canonicalizes_dotdot_before_prefix_match() {
    let mut table = MountTable::new();
    table.mount("/", scheme(), None).unwrap();
    table.mount("/dev", scheme(), None).unwrap();
    table.mount("/dev/pts", scheme(), None).unwrap();

    let (_, rel) = table.resolve("/dev/pts/3").unwrap();
    assert_eq!(rel, "3");

    // `..` must not keep the `/dev` mount prefix selected.
    let (_, rel) = table.resolve("/dev/../etc/passwd").unwrap();
    assert_eq!(rel, "etc/passwd");

    let (_, rel) = table.resolve("//dev//pts/./3").unwrap();
    assert_eq!(rel, "3");

    let (_, rel) = table.resolve("/dev/..").unwrap();
    assert_eq!(rel, "");
}

#[test]
fn mount_prefix_and_unmount_are_canonicalized() {
    let mut table = MountTable::new();
    table.mount("/dev/", scheme(), None).unwrap();
    assert!(table.mount("/dev", scheme(), None).is_err());
    assert_eq!(table.len(), 1);
    assert_eq!(table.owner_of("/dev/"), Some(None));
    table.unmount("/dev/").unwrap();
    assert!(table.is_empty());
}

#[test]
fn relative_mount_paths_are_rejected() {
    let mut table = MountTable::new();
    assert!(table.mount("relative", scheme(), None).is_err());
    assert!(table.resolve("relative").is_err());
}
