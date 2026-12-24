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

//! Syscall error codes for Strat9-OS.
//!
//! Errors are returned as negative values in RAX, matching Linux errno conventions.
//! The dispatcher converts `SyscallError` to a negative i64 stored in RAX as u64.

use num_enum::{IntoPrimitive, TryFromPrimitive};

#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive, IntoPrimitive, thiserror::Error)]
#[must_use]
#[repr(i64)]
pub enum SyscallError {
    #[error("Operation not permitted")]
    PermissionDenied = -1,
    #[error("No such file or directory")]
    NotFound = -2,
    #[error("No such process")]
    NoSuchProcess = -3,
    #[error("Interrupted system call")]
    Interrupted = -4,
    #[error("Input/output error")]
    IoError = -5,
    #[error("Argument list too long")]
    ArgumentListTooLong = -7,
    #[error("Exec format error")]
    ExecFormatError = -8,
    #[error("Bad file descriptor")]
    BadHandle = -9,
    #[error("No child processes")]
    NoChildren = -10,
    #[error("Resource temporarily unavailable")]
    Again = -11,
    #[error("Cannot allocate memory")]
    OutOfMemory = -12,
    #[error("Permission denied")]
    AccessDenied = -13,
    #[error("Bad address")]
    Fault = -14,
    #[error("Device or resource busy")]
    Busy = -16,
    #[error("File exists")]
    AlreadyExists = -17,
    #[error("Invalid cross-device link")]
    CrossDevice = -18,
    #[error("Invalid argument")]
    InvalidArgument = -22,
    #[error("Not a typewriter")]
    NotATty = -25,
    #[error("Not a directory")]
    NotADirectory = -20,
    #[error("Is a directory")]
    IsADirectory = -21,
    #[error("No space left on device")]
    NoSpace = -28,
    #[error("Broken pipe")]
    Pipe = -32,
    #[error("Result too large")]
    Range = -34,
    #[error("File name too long")]
    NameTooLong = -36,
    #[error("Function not implemented")]
    NotImplemented = -38,
    #[error("Too many levels of symbolic links")]
    Loop = -40,
    #[error("Directory not empty")]
    NotEmpty = -39,
    #[error("Not supported")]
    /// Linux `ENOTSUP`/`EOPNOTSUPP` is 95; the userspace ABI table uses the
    /// Linux value, so the kernel error must carry the same number (it used to
    /// be -52, which reached userspace as an unknown errno).
    NotSupported = -95,
    #[error("Message too long")]
    MessageSize = -90,
    #[error("No buffer space available")]
    QueueFull = -105,
    #[error("Connection timed out")]
    TimedOut = -110,
    #[error("Operation canceled")]
    Canceled = -125,
    #[error("Too many open files")]
    TooManyFiles = -24,
    #[error("Socket operation on non-socket")]
    NotASocket = -88,
    #[error("Network is unreachable")]
    NetworkUnreachable = -101,
    #[error("Transport endpoint is not connected")]
    NotConnected = -107,
    #[error("Connection refused")]
    ConnectionRefused = -111,
    #[error("Address already in use")]
    AddrInUse = -98,
}

impl SyscallError {
    /// Converts this to raw.
    #[inline]
    pub fn to_raw(self) -> u64 {
        (self as i64) as u64
    }

    /// Builds this from code.
    pub fn from_code(code: i64) -> Self {
        Self::try_from(code).unwrap_or(SyscallError::InvalidArgument)
    }

    /// Returns whether retryable.
    #[inline]
    pub fn is_retryable(self) -> bool {
        matches!(self, SyscallError::Interrupted | SyscallError::Again)
    }

    /// Performs the name operation.
    #[inline]
    pub fn name(self) -> &'static str {
        match self {
            SyscallError::PermissionDenied => "EPERM",
            SyscallError::NotFound => "ENOENT",
            SyscallError::NoSuchProcess => "ESRCH",
            SyscallError::Interrupted => "EINTR",
            SyscallError::IoError => "EIO",
            SyscallError::ArgumentListTooLong => "E2BIG",
            SyscallError::ExecFormatError => "ENOEXEC",
            SyscallError::BadHandle => "EBADF",
            SyscallError::NoChildren => "ECHILD",
            SyscallError::Again => "EAGAIN",
            SyscallError::OutOfMemory => "ENOMEM",
            SyscallError::AccessDenied => "EACCES",
            SyscallError::Fault => "EFAULT",
            SyscallError::Busy => "EBUSY",
            SyscallError::AlreadyExists => "EEXIST",
            SyscallError::CrossDevice => "EXDEV",
            SyscallError::InvalidArgument => "EINVAL",
            SyscallError::NotADirectory => "ENOTDIR",
            SyscallError::IsADirectory => "EISDIR",
            SyscallError::NotATty => "ENOTTY",
            SyscallError::NoSpace => "ENOSPC",
            SyscallError::Pipe => "EPIPE",
            SyscallError::Range => "ERANGE",
            SyscallError::NameTooLong => "ENAMETOOLONG",
            SyscallError::NotImplemented => "ENOSYS",
            SyscallError::Loop => "ELOOP",
            SyscallError::NotEmpty => "ENOTEMPTY",
            SyscallError::NotSupported => "ENOTSUP",
            SyscallError::MessageSize => "EMSGSIZE",
            SyscallError::QueueFull => "ENOBUFS",
            SyscallError::TimedOut => "ETIMEDOUT",
            SyscallError::Canceled => "ECANCELED",
            SyscallError::TooManyFiles => "EMFILE",
            SyscallError::NotASocket => "ENOTSOCK",
            SyscallError::NetworkUnreachable => "ENETUNREACH",
            SyscallError::NotConnected => "ENOTCONN",
            SyscallError::ConnectionRefused => "ECONNREFUSED",
            SyscallError::AddrInUse => "EADDRINUSE",
        }
    }
}

//  From impls for kernel-internal error types ====================================================================================================

impl From<core::str::Utf8Error> for SyscallError {
    /// Performs the from operation.
    #[inline]
    fn from(_: core::str::Utf8Error) -> Self {
        SyscallError::InvalidArgument
    }
}

impl From<crate::ostd::util::Error> for SyscallError {
    /// Performs the from operation.
    fn from(err: crate::ostd::util::Error) -> Self {
        use crate::ostd::util::Error;
        match err {
            Error::OutOfMemory => SyscallError::OutOfMemory,
            Error::InvalidArgument => SyscallError::InvalidArgument,
            Error::NotFound => SyscallError::NotFound,
            Error::AlreadyExists => SyscallError::AlreadyExists,
            Error::PermissionDenied => SyscallError::PermissionDenied,
            Error::Busy => SyscallError::Again,
            Error::PageFault => SyscallError::Fault,
            Error::ArchError(_) => SyscallError::IoError,
        }
    }
}

impl From<crate::ostd::mm::MapError> for SyscallError {
    /// Performs the from operation.
    fn from(err: crate::ostd::mm::MapError) -> Self {
        use crate::ostd::mm::MapError;
        match err {
            MapError::OutOfBounds => SyscallError::InvalidArgument,
            MapError::NotOwner => SyscallError::PermissionDenied,
            MapError::AlreadyMapped => SyscallError::AlreadyExists,
            MapError::InvalidAddress => SyscallError::InvalidArgument,
            MapError::OutOfMemory => SyscallError::OutOfMemory,
            MapError::ArchError(_) => SyscallError::IoError,
        }
    }
}

impl From<crate::hardware::storage::virtio_block::BlockError> for SyscallError {
    /// Performs the from operation.
    fn from(err: crate::hardware::storage::virtio_block::BlockError) -> Self {
        use crate::hardware::storage::virtio_block::BlockError;
        match err {
            BlockError::IoError => SyscallError::IoError,
            BlockError::InvalidSector => SyscallError::InvalidArgument,
            BlockError::BufferTooSmall => SyscallError::InvalidArgument,
            BlockError::NotReady => SyscallError::Again,
        }
    }
}

impl From<crate::ipc::port::IpcError> for SyscallError {
    /// Performs the from operation.
    fn from(err: crate::ipc::port::IpcError) -> Self {
        use crate::ipc::port::IpcError;
        match err {
            IpcError::PortNotFound => SyscallError::NotFound,
            IpcError::NotOwner => SyscallError::PermissionDenied,
            IpcError::PortDestroyed => SyscallError::Pipe,
            IpcError::WouldBlock => SyscallError::Again,
            IpcError::TimedOut => SyscallError::TimedOut,
            IpcError::Interrupted => SyscallError::Interrupted,
        }
    }
}

impl From<net_core::NetError> for SyscallError {
    /// Performs the from operation.
    fn from(err: net_core::NetError) -> Self {
        use net_core::NetError;
        match err {
            NetError::NoPacket => SyscallError::Again,
            NetError::TxQueueFull => SyscallError::QueueFull,
            NetError::BufferTooSmall => SyscallError::InvalidArgument,
            NetError::NotReady => SyscallError::Again,
            NetError::LinkDown => SyscallError::IoError,
            NetError::DeviceNotFound => SyscallError::NotImplemented,
        }
    }
}

impl From<crate::ipc::channel::ChannelError> for SyscallError {
    /// Performs the from operation.
    fn from(err: crate::ipc::channel::ChannelError) -> Self {
        use crate::ipc::channel::ChannelError;
        match err {
            ChannelError::WouldBlock => SyscallError::Again,
            ChannelError::TimedOut => SyscallError::TimedOut,
            ChannelError::Disconnected => SyscallError::Pipe,
            ChannelError::Interrupted => SyscallError::Interrupted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_errors_follow_linux_negative_errno_encoding() {
        assert_eq!(SyscallError::PermissionDenied.to_raw() as i64, -1);
        assert_eq!(SyscallError::NotFound.to_raw() as i64, -2);
        assert_eq!(SyscallError::BadHandle.to_raw() as i64, -9);
        assert_eq!(SyscallError::Fault.to_raw() as i64, -14);
        assert_eq!(SyscallError::InvalidArgument.to_raw() as i64, -22);
        assert_eq!(SyscallError::Pipe.to_raw() as i64, -32);
        assert_eq!(SyscallError::NotImplemented.to_raw() as i64, -38);
        assert_eq!(SyscallError::NotSupported.to_raw() as i64, -95);
        assert_eq!(SyscallError::TimedOut.to_raw() as i64, -110);
    }

    #[test]
    fn from_code_round_trips_and_rejects_unknown() {
        assert_eq!(SyscallError::from_code(-2), SyscallError::NotFound);
        assert_eq!(SyscallError::from_code(-95), SyscallError::NotSupported);
        assert_eq!(
            SyscallError::from_code(-12345),
            SyscallError::InvalidArgument
        );
    }
}
