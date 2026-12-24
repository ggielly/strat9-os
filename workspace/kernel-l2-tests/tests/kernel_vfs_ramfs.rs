//! L2 : kernel RAM filesystem scheme (permissions, truncate, accounting).
//!
//! Includes the real kernel `vfs/ramfs_scheme.rs` with minimal host shims
//! for caller credentials and the VFS scheme types.
extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::AtomicU32;
use std::cell::Cell;

pub mod sync {
    pub use kernel_l2_tests::sync::*;
}

pub mod syscall {
    pub mod error {
        pub use kernel_l2_tests::syscall::error::*;
    }
    pub mod time {
        pub use kernel_l2_tests::syscall::time::*;
    }
}

pub mod process {
    use super::{Arc, AtomicU32, Cell};
    use std::thread_local;

    pub struct FakeProcess {
        pub umask: AtomicU32,
    }
    pub struct Task {
        pub uid: AtomicU32,
        pub gid: AtomicU32,
        pub process: FakeProcess,
    }

    thread_local! {
        static CREDS: Cell<(u32, u32, u32)> = const { Cell::new((0, 0, 0)) };
    }

    pub fn set_creds(uid: u32, gid: u32, umask: u32) {
        CREDS.with(|c| c.set((uid, gid, umask)));
    }

    pub fn current_task_clone() -> Option<Arc<Task>> {
        let (uid, gid, umask) = CREDS.with(|c| c.get());
        Some(Arc::new(Task {
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            process: FakeProcess {
                umask: AtomicU32::new(umask),
            },
        }))
    }

    pub fn reset() {
        set_creds(0, 0, 0);
    }
}

pub mod vfs {
    pub mod scheme {
        pub use kernel_l2_tests::vfs::scheme::*;
    }
}

#[path = "../../kernel/src/vfs/ramfs_scheme.rs"]
pub mod ramfs_scheme;

use process::set_creds;
use ramfs_scheme::RamfsScheme;
use vfs::scheme::{FileFlags, OpenFlags, Scheme};

fn creds_guard() -> impl Drop {
    process::reset();
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            process::reset();
        }
    }
    Guard
}

#[test]
fn open_without_create_truncates_existing_file() {
    let _g = creds_guard();
    let fs = RamfsScheme::new();
    fs.create_file("f", 0o644).unwrap();
    let r = fs.open("f", OpenFlags::WRITE | OpenFlags::CREATE).unwrap();
    fs.write(r.file_id, 0, b"hello").unwrap();
    fs.close(r.file_id).unwrap();

    // POSIX O_TRUNC works even without O_CREAT.
    let r = fs.open("f", OpenFlags::WRITE | OpenFlags::TRUNCATE).unwrap();
    assert_eq!(r.size, Some(0));
    assert_eq!(fs.size(r.file_id).unwrap(), 0);
    fs.close(r.file_id).unwrap();
}

#[test]
fn open_directory_and_write_flags_are_validated() {
    let _g = creds_guard();
    let fs = RamfsScheme::new();
    fs.create_file("file", 0o644).unwrap();
    fs.create_directory("dir", 0o755).unwrap();

    assert_eq!(
        fs.open("file", OpenFlags::READ | OpenFlags::DIRECTORY)
            .unwrap_err(),
        syscall::error::SyscallError::NotADirectory
    );
    assert_eq!(
        fs.open("dir", OpenFlags::WRITE | OpenFlags::DIRECTORY)
            .unwrap_err(),
        syscall::error::SyscallError::IsADirectory
    );
    let d = fs
        .open("dir", OpenFlags::READ | OpenFlags::DIRECTORY)
        .unwrap();
    assert!(d.flags.contains(FileFlags::DIRECTORY));
    fs.close(d.file_id).unwrap();
}

#[test]
fn create_directory_duplicate_is_eexist_but_ensure_dir_is_idempotent() {
    let _g = creds_guard();
    let fs = RamfsScheme::new();
    fs.create_directory("x", 0o755).unwrap();
    assert_eq!(
        fs.create_directory("x", 0o755).unwrap_err(),
        syscall::error::SyscallError::AlreadyExists
    );
    fs.ensure_dir("x");
    fs.ensure_dir("x/y");
}

#[test]
fn non_root_permission_and_sticky_bit_checks() {
    let _g = creds_guard();
    let fs = RamfsScheme::new();
    set_creds(0, 0, 0);
    fs.create_directory("tmp", 0o1777).unwrap();

    set_creds(1000, 1000, 0o022);
    let r = fs
        .open("tmp/a", OpenFlags::CREATE | OpenFlags::WRITE)
        .unwrap();
    let ino = r.file_id;
    fs.write(ino, 0, b"secret").unwrap();
    fs.close(ino).unwrap();

    // Another non-root user cannot unlink a sticky-dir entry owned by 1000.
    set_creds(2000, 2000, 0o022);
    assert_eq!(
        fs.unlink("tmp/a").unwrap_err(),
        syscall::error::SyscallError::PermissionDenied
    );
    assert_eq!(
        fs.open("tmp/a", OpenFlags::WRITE).unwrap_err(),
        syscall::error::SyscallError::PermissionDenied
    );
    // Read is permitted by mode 0644.
    let r = fs.open("tmp/a", OpenFlags::READ).unwrap();
    fs.close(r.file_id).unwrap();

    // Owner can remove it.
    set_creds(1000, 1000, 0o022);
    fs.unlink("tmp/a").unwrap();
}

#[test]
fn per_file_size_cap_is_enforced_without_allocation() {
    let _g = creds_guard();
    let fs = RamfsScheme::new();
    let r = fs.open("big", OpenFlags::CREATE | OpenFlags::WRITE).unwrap();
    assert_eq!(
        fs.truncate(r.file_id, (1u64 << 30) + 1).unwrap_err(),
        syscall::error::SyscallError::OutOfMemory
    );
    assert_eq!(fs.size(r.file_id).unwrap(), 0);
    fs.close(r.file_id).unwrap();
}
