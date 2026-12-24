//! L2 : PTY scheme refcounts and directory stream offsets.
#![allow(dead_code)]
extern crate alloc;

pub mod sync {
    pub use kernel_l2_tests::sync::*;
}
pub mod syscall {
    pub mod error {
        pub use kernel_l2_tests::syscall::error::*;
    }
}
pub mod scheme {
    pub use kernel_l2_tests::vfs::scheme::*;
}
pub mod mount {
    use super::{scheme::DynScheme, syscall::error::SyscallError};
    pub fn mount(
        _prefix: &str,
        _scheme: DynScheme,
        _owner: Option<u32>,
    ) -> Result<(), SyscallError> {
        Ok(())
    }
}

#[path = "../../kernel/src/vfs/pty_scheme.rs"]
mod pty_scheme;

use pty_scheme::PtyScheme;
use scheme::{OpenFlags, Scheme};

#[test]
fn pty_slave_refcount_and_root_offset() {
    let pty = PtyScheme::new();
    let root = pty
        .open("", OpenFlags::READ | OpenFlags::DIRECTORY)
        .unwrap();
    let master = pty.open("new", OpenFlags::READ).unwrap();
    let slave1 = pty.open("0", OpenFlags::READ).unwrap();
    let slave2 = pty.open("0", OpenFlags::READ).unwrap();

    // Root directory listing honors the read offset (does not repeat).
    let mut first = [0u8; 2];
    let n = pty.read(root.file_id, 0, &mut first).unwrap();
    assert_eq!(n, 2);
    assert_eq!(&first, b"0\n");
    let mut next = [0u8; 2];
    assert_eq!(pty.read(root.file_id, 2, &mut next).unwrap(), 0);

    // Both slave handles stay usable after closing the first one.
    pty.write(master.file_id, 0, b"hi").unwrap();
    pty.close(slave1.file_id).unwrap();
    let mut buf = [0u8; 2];
    assert_eq!(pty.read(slave2.file_id, 0, &mut buf).unwrap(), 2);
    assert_eq!(&buf, b"hi");

    pty.close(master.file_id).unwrap();
    pty.close(slave2.file_id).unwrap();
    assert!(pty.open("0", OpenFlags::READ).is_err());
}
