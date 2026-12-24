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

//! L2 : Kernel pipes (verbatim code): FIFO semantics, EOF, EPIPE, EAGAIN,
//! ring wraparound, and the PipeScheme registry.
//!
//! Blocking paths are avoided (single-threaded host); non-blocking variants
//! pin the WouldBlock/EPIPE/EOF contracts. If a test accidentally blocks,
//! the fake `process::block_current_task` panics loudly.

use std::sync::Arc;

use kernel_l2_tests::{
    sync::SpinLock,
    syscall::error::SyscallError as SyscallErrorAlias,
    vfs::pipe::{Pipe, PipeScheme, MAX_ACTIVE_PIPES, PIPE_BUF_SIZE},
};

// ===========================================================================
// Basic data plane
// ===========================================================================

#[test]
fn pipe_write_then_read_fifo() {
    let p = Pipe::new();
    assert_eq!(p.write(b"hello", true), Ok(5));
    let mut buf = [0u8; 5];
    assert_eq!(p.read(&mut buf, true), Ok(5));
    assert_eq!(&buf, b"hello");
}

#[test]
fn pipe_partial_reads_consume_in_order() {
    let p = Pipe::new();
    p.write(b"abcdef", true).unwrap();

    let mut buf = [0u8; 2];
    assert_eq!(p.read(&mut buf, true), Ok(2));
    assert_eq!(&buf, b"ab");
    assert_eq!(p.read(&mut buf, true), Ok(2));
    assert_eq!(&buf, b"cd");
    // Partial tail: only what's available.
    assert_eq!(p.read(&mut buf, true), Ok(2));
    assert_eq!(&buf, b"ef");
    assert_eq!(p.read(&mut buf, true), Err(SyscallErrorAlias::Again));
}

#[test]
fn pipe_empty_read_nonblocking_is_eagain() {
    let p = Pipe::new();
    let mut buf = [0u8; 4];
    assert!(matches!(
        p.read(&mut buf, true),
        Err(SyscallErrorAlias::Again)
    ));
}

#[test]
fn pipe_empty_write_is_noop() {
    let p = Pipe::new();
    assert_eq!(p.write(b"", true), Ok(0));
}

// ===========================================================================
// Ring wraparound at capacity
// ===========================================================================

#[test]
fn pipe_ring_positions_wrap_modulo_capacity() {
    let p = Pipe::new();
    let chunk = vec![0xA7u8; 1024];

    // Fill completely, drain completely : twice : to force both positions
    // through the modulo boundary.
    for _ in 0..(PIPE_BUF_SIZE / chunk.len()) {
        assert_eq!(p.write(&chunk, true), Ok(chunk.len()));
    }
    assert!(matches!(p.write(b"x", true), Err(SyscallErrorAlias::Again)));

    let mut buf = vec![0u8; PIPE_BUF_SIZE];
    assert_eq!(p.read(&mut buf, true), Ok(PIPE_BUF_SIZE));
    assert!(buf.iter().all(|&b| b == 0xA7));

    for _ in 0..(PIPE_BUF_SIZE / chunk.len()) {
        assert_eq!(p.write(&chunk, true), Ok(chunk.len()));
    }
    let mut buf2 = vec![0u8; PIPE_BUF_SIZE];
    assert_eq!(p.read(&mut buf2, true), Ok(PIPE_BUF_SIZE));
    assert!(buf2.iter().all(|&b| b == 0xA7), "wraparound corrupted data");
}

// ===========================================================================
// Lifecycle: EOF on writer close, EPIPE on reader close
// ===========================================================================

#[test]
fn pipe_close_writer_gives_eof_not_eagain() {
    let p = Pipe::new();
    p.close_write();
    let mut buf = [0u8; 4];
    // Empty + write-closed → Ok(0) = EOF, even in blocking mode.
    assert_eq!(p.read(&mut buf, false), Ok(0));
}

#[test]
fn pipe_drain_survives_writer_close() {
    let p = Pipe::new();
    p.write(b"last bytes", true).unwrap();
    p.close_write();
    let mut buf = [0u8; 32];
    assert_eq!(p.read(&mut buf, false), Ok(10));
    assert_eq!(&buf[..10], b"last bytes");
    assert_eq!(p.read(&mut buf, false), Ok(0)); // then EOF
}

#[test]
fn pipe_close_reader_makes_write_fail_with_epipe() {
    let p = Pipe::new();
    assert!(
        p.close_read(),
        "first close_read must report the transition"
    );
    let r = p.write(b"data", true);
    assert!(matches!(r, Err(SyscallErrorAlias::Pipe)));
}

// ===========================================================================
// PipeScheme registry
// ===========================================================================

#[test]
fn pipe_scheme_creates_distinct_pipes() {
    let scheme: SpinLock<PipeScheme> = SpinLock::new(PipeScheme::new());
    let (id1, p1) = scheme.lock().create_pipe();
    let (id2, p2) = scheme.lock().create_pipe();
    assert_ne!(id1, id2);
    assert!(!Arc::ptr_eq(&p1, &p2));

    // Pipes are independent channels.
    p1.write(b"one", true).unwrap();
    p2.write(b"two", true).unwrap();
    let mut buf = [0u8; 3];
    p1.read(&mut buf, true).unwrap();
    assert_eq!(&buf, b"one");
    p2.read(&mut buf, true).unwrap();
    assert_eq!(&buf, b"two");
}

#[test]
fn pipe_nonblocking_flag_propagates_to_scheme() {
    use kernel_l2_tests::vfs::scheme::{OpenFlags, Scheme};

    let scheme = PipeScheme::new();
    let (read_id, _pipe) = scheme.create_pipe();
    // Without the flag the read would block on the empty pipe.
    scheme.set_flags(read_id, OpenFlags::NONBLOCK).unwrap();
    let mut buf = [0u8; 4];
    assert!(matches!(
        scheme.read(read_id, 0, &mut buf),
        Err(SyscallErrorAlias::Again)
    ));
}
#[test]
fn pipe_scheme_rejects_flags_on_unknown_handle() {
    use kernel_l2_tests::vfs::scheme::{OpenFlags, Scheme};
    let scheme = PipeScheme::new();
    assert!(matches!(
        scheme.set_flags(0xdead_beef, OpenFlags::NONBLOCK),
        Err(SyscallErrorAlias::BadHandle)
    ));
}
#[test]
fn pipe_scheme_caps_active_pipe_count() {
    let scheme = PipeScheme::new();
    for _ in 0..MAX_ACTIVE_PIPES {
        assert!(scheme.try_create_pipe().is_ok());
    }
    assert!(matches!(
        scheme.try_create_pipe(),
        Err(SyscallErrorAlias::OutOfMemory)
    ));
}

#[test]
fn pipe_nonblocking_partial_write_returns_count() {
    let p = Pipe::new();
    let fill = vec![0x11u8; PIPE_BUF_SIZE - 2];
    assert_eq!(p.write(&fill, true), Ok(PIPE_BUF_SIZE - 2));
    // Only two bytes fit: the non-blocking write must report them instead
    // of discarding the partial transfer with EAGAIN.
    assert_eq!(p.write(b"abcd", true), Ok(2));

    let mut buf = vec![0u8; PIPE_BUF_SIZE];
    assert_eq!(p.read(&mut buf, true), Ok(PIPE_BUF_SIZE));
}
