//! `poll` / `ppoll` / `pselect6` emulation for socket fds.
//!
//! The kernel's `poll` only validates fds: every open fd is reported ready
//! and the timeout is ignored.  For socket fds the shim therefore computes
//! readiness itself from /net state (see [`crate::socket::socket_revents`])
//! and implements the timeout by sleeping between probes.  Arrays without
//! any socket fd are handed to the kernel unchanged.

use core::ptr;

use strat9_abi::syscall::SYS_POLL;

use crate::{
    errno::{EBADF, EFAULT, EINTR, EINVAL},
    raw3, socket,
    socket::{
        next_delay, now_ms, sleep_ms, timed_out, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
        POLLPRI,
    },
};

/// `struct pollfd` as expected by the kernel ABI.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

/// Highest fd count poll accepts (mirrors the kernel's limit).
const MAX_POLL_FDS: usize = 1024;
/// `FD_SETSIZE` of musl on Linux.
const FD_SETSIZE: usize = 1024;

/// Convert a timespec to a poll timeout in milliseconds (rounded up).
///
/// Returns `None` for an invalid (negative or out-of-range nanoseconds)
/// timespec.
fn timespec_to_ms(sec: i64, nsec: i64) -> Option<i32> {
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return None;
    }
    let ms = sec
        .saturating_mul(1000)
        .saturating_add((nsec + 999_999) / 1_000_000);
    Some(ms.min(i32::MAX as i64) as i32)
}

fn any_socket(fds: usize, nfds: usize) -> bool {
    for i in 0..nfds {
        // SAFETY: caller-provided pollfd array.
        let p = unsafe { ptr::read_unaligned((fds as *const PollFd).add(i)) };
        if p.fd >= 0 && socket::is_socket(p.fd) {
            return true;
        }
    }
    false
}

/// `poll(2)`: `timeout_ms` is -1 for infinite, 0 for immediate.
pub(crate) fn poll(fds: usize, nfds: usize, timeout_ms: i32) -> i64 {
    if nfds > MAX_POLL_FDS {
        return -EINVAL;
    }
    if nfds > 0 && fds == 0 {
        return -EFAULT;
    }
    if nfds == 0 {
        // POSIX: poll with no fds is a plain sleep. The kernel ignores the
        // timeout, so implement it here.
        if timeout_ms < 0 {
            loop {
                let s = sleep_ms(1000);
                if s == -EINTR {
                    return -EINTR;
                }
            }
        }
        if timeout_ms > 0 {
            let s = sleep_ms(timeout_ms as u64);
            if s == -EINTR {
                return -EINTR;
            }
        }
        return 0;
    }
    if !any_socket(fds, nfds) {
        // No socket involved: keep the kernel's behaviour exactly.
        return raw3(SYS_POLL, fds, nfds, timeout_ms as isize as usize);
    }
    let start = now_ms();
    let mut delay = 1u64;
    loop {
        let mut ready = 0i64;
        for i in 0..nfds {
            // SAFETY: caller-provided pollfd array.
            let mut p = unsafe { ptr::read_unaligned((fds as *const PollFd).add(i)) };
            p.revents = socket::eval_fd(p.fd, p.events);
            if p.revents != 0 {
                ready += 1;
            }
            // SAFETY: writing back revents in place.
            unsafe { ptr::write_unaligned((fds as *mut PollFd).add(i), p) };
        }
        if ready > 0 || timeout_ms == 0 {
            return ready;
        }
        if timeout_ms > 0 && timed_out(start, timeout_ms as u32) {
            return 0;
        }
        let s = sleep_ms(delay);
        if s == -EINTR {
            return -EINTR;
        }
        delay = next_delay(delay);
    }
}

/// `ppoll(2)`: `ts` is a user `struct timespec` pointer (0 = infinite).
pub(crate) fn ppoll(fds: usize, nfds: usize, ts: usize) -> i64 {
    let timeout = if ts == 0 {
        -1
    } else {
        // SAFETY: caller-provided timespec.
        let sec = unsafe { ptr::read_unaligned(ts as *const i64) };
        // SAFETY: second field of the same timespec.
        let nsec = unsafe { ptr::read_unaligned((ts as *const i64).add(1)) };
        match timespec_to_ms(sec, nsec) {
            Some(ms) => ms,
            None => return -EINVAL,
        }
    };
    poll(fds, nfds, timeout)
}

fn bit_mask(bit: usize) -> u8 {
    1u8 << (bit % 8)
}

fn fdset_get(set: usize, fd: usize) -> bool {
    if set == 0 || fd >= FD_SETSIZE {
        return false;
    }
    // SAFETY: caller-provided fd_set covers FD_SETSIZE bits.
    let byte = unsafe { ptr::read((set as *const u8).add(fd / 8)) };
    byte & bit_mask(fd) != 0
}

fn fdset_set(set: usize, fd: usize) {
    if set == 0 || fd >= FD_SETSIZE {
        return;
    }
    // SAFETY: caller-provided fd_set.
    unsafe {
        let p = (set as *mut u8).add(fd / 8);
        let byte = ptr::read(p);
        ptr::write(p, byte | bit_mask(fd));
    }
}

fn fdset_zero(set: usize, bits: usize) {
    if set == 0 {
        return;
    }
    // SAFETY: caller-provided fd_set covers `bits` bits.
    unsafe { ptr::write_bytes(set as *mut u8, 0, bits.div_ceil(8)) };
}

/// Map a pollfd's revents onto select's read/write/except sets.
fn select_sets(events: i16, revents: i16) -> (bool, bool, bool) {
    let read = events & POLLIN != 0 && revents & (POLLIN | POLLHUP | POLLERR) != 0;
    let write = events & POLLOUT != 0 && revents & (POLLOUT | POLLERR) != 0;
    let except = events & POLLPRI != 0 && revents & POLLPRI != 0;
    (read, write, except)
}

/// `pselect6(2)` (also what musl's `select` calls on x86_64).
pub(crate) fn pselect6(
    nfds: usize,
    rfds: usize,
    wfds: usize,
    efds: usize,
    ts: usize,
    _sigmask: usize,
) -> i64 {
    if nfds > FD_SETSIZE {
        return -EINVAL;
    }
    let timeout = if ts == 0 {
        -1
    } else {
        // SAFETY: caller-provided timespec.
        let sec = unsafe { ptr::read_unaligned(ts as *const i64) };
        // SAFETY: second field of the same timespec.
        let nsec = unsafe { ptr::read_unaligned((ts as *const i64).add(1)) };
        match timespec_to_ms(sec, nsec) {
            Some(ms) => ms,
            None => return -EINVAL,
        }
    };
    // Worst case one entry per fd; 8 KiB of stack.
    let mut pfds = [PollFd {
        fd: -1,
        events: 0,
        revents: 0,
    }; FD_SETSIZE];
    let mut n = 0usize;
    for fd in 0..nfds {
        let r = fdset_get(rfds, fd);
        let w = fdset_get(wfds, fd);
        let x = fdset_get(efds, fd);
        if !(r || w || x) {
            continue;
        }
        let mut events = 0i16;
        if r {
            events |= POLLIN;
        }
        if w {
            events |= POLLOUT;
        }
        if x {
            events |= POLLPRI;
        }
        pfds[n] = PollFd {
            fd: fd as i32,
            events,
            revents: 0,
        };
        n += 1;
    }
    let r = poll(pfds.as_mut_ptr() as usize, n, timeout);
    if r < 0 {
        return r;
    }
    // Linux select reports EBADF for any invalid fd.
    for p in &pfds[..n] {
        if p.revents & POLLNVAL != 0 {
            return -EBADF;
        }
    }
    fdset_zero(rfds, nfds);
    fdset_zero(wfds, nfds);
    fdset_zero(efds, nfds);
    if r == 0 {
        return 0;
    }
    let mut count = 0i64;
    for p in &pfds[..n] {
        if p.revents == 0 {
            continue;
        }
        let (rd, wr, ex) = select_sets(p.events, p.revents);
        if rd {
            fdset_set(rfds, p.fd as usize);
        }
        if wr {
            fdset_set(wfds, p.fd as usize);
        }
        if ex {
            fdset_set(efds, p.fd as usize);
        }
        count += 1;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timespec_rounding() {
        assert_eq!(timespec_to_ms(0, 0), Some(0));
        assert_eq!(timespec_to_ms(0, 1), Some(1));
        assert_eq!(timespec_to_ms(0, 999_999), Some(1));
        assert_eq!(timespec_to_ms(1, 0), Some(1000));
        assert_eq!(timespec_to_ms(1, 500_000), Some(1001));
        assert_eq!(timespec_to_ms(-1, 0), None);
        assert_eq!(timespec_to_ms(0, -1), None);
        assert_eq!(timespec_to_ms(0, 1_000_000_000), None);
        assert_eq!(timespec_to_ms(i64::MAX, 0), Some(i32::MAX));
    }

    #[test]
    fn fdset_bits() {
        assert_eq!(bit_mask(0), 1);
        assert_eq!(bit_mask(7), 128);
        assert_eq!(bit_mask(8), 1);
    }

    #[test]
    fn select_maps_revents() {
        // Readable: POLLIN, EOF (HUP) and errors wake readers.
        assert_eq!(select_sets(POLLIN, POLLIN), (true, false, false));
        assert_eq!(select_sets(POLLIN, POLLHUP), (true, false, false));
        assert_eq!(select_sets(POLLIN, POLLERR), (true, false, false));
        assert_eq!(select_sets(POLLIN, POLLOUT), (false, false, false));
        // Writable: POLLOUT and errors.
        assert_eq!(select_sets(POLLOUT, POLLOUT), (false, true, false));
        assert_eq!(select_sets(POLLOUT, POLLERR), (false, true, false));
        // Exceptional condition only when requested.
        assert_eq!(select_sets(POLLPRI, POLLPRI), (false, false, true));
        assert_eq!(select_sets(POLLIN, POLLPRI), (false, false, false));
    }
}
