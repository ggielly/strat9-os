/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */

//! Mirror of kernel/src/vfs : scheme protocol core + router.
#[path = "../../../kernel/src/vfs/scheme.rs"]
pub mod scheme;
#[path = "../../../kernel/src/vfs/file.rs"]
pub mod file;
#[path = "../../../kernel/src/vfs/fd.rs"]
pub mod fd;
#[path = "../../../kernel/src/vfs/pipe.rs"]
pub mod pipe;
/// Shim for kernel/src/vfs/mount.rs (runtime mount table needs full VFS).
pub mod mount {
    use alloc::sync::Arc;
    use crate::syscall::error::SyscallError;
    use crate::vfs::scheme::DynScheme;

    /// Host stand-in: the runtime mount table is out of scope; tests must
    /// not rely on mounts succeeding.
    pub fn mount(
        _path: &str,
        _scheme: crate::vfs::scheme::DynScheme,
        _owner: Option<crate::process::Pid>,
    ) -> Result<(), SyscallError> {
        Ok(())
    }
}

/// Host bulk buffers preserve the VFS scheme API without page-table mappings.
pub mod bulk {
    use crate::sync::SpinLock;

    pub const BULK_SIZE: usize = 32 * 1024;

    pub struct BulkHandle {
        buf: SpinLock<alloc::vec::Vec<u8>>,
    }

    impl BulkHandle {
        pub fn new(_server: &crate::process::Task, size: usize) -> Result<Self, &'static str> {
            Ok(Self {
                buf: SpinLock::new(alloc::vec![0; size]),
            })
        }

        pub fn server_base(&self) -> u64 {
            self.buf.lock().as_ptr() as u64
        }

        pub fn size(&self) -> usize {
            self.buf.lock().len()
        }

        pub fn copy_to(&self, dest: &mut [u8]) -> usize {
            let buf = self.buf.lock();
            let n = dest.len().min(buf.len());
            dest[..n].copy_from_slice(&buf[..n]);
            n
        }

        pub fn copy_from(&self, src: &[u8]) -> usize {
            let mut buf = self.buf.lock();
            let n = src.len().min(buf.len());
            buf[..n].copy_from_slice(&src[..n]);
            n
        }
    }
}

#[path = "../../../kernel/src/vfs/scheme_router.rs"]
pub mod scheme_router;

pub use scheme::{DynScheme, IpcScheme, KernelScheme};
pub use scheme_router::*;
