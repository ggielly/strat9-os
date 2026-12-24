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

use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};
use strat9_syscall::call;

/// One-shot yield used to cooperatively return `Poll::Pending` from blocking
/// EAGAIN loops so picoserve's timeout selectors can run.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: core::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

async fn yield_now() {
    YieldOnce(false).await;
}

const EAGAIN: usize = 11;

pub struct Strat9Runtime;

/// Implements noop raw waker.
fn noop_raw_waker() -> RawWaker {
    /// Implements noop.
    fn noop(_: *const ()) {}
    /// Implements clone.
    fn clone(_: *const ()) -> RawWaker {
        noop_raw_waker()
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    RawWaker::new(core::ptr::null(), &VTABLE)
}

// ---------------------------------------------------------------------------
// Error type compatible with embedded-io
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct IoError(pub usize);

impl core::fmt::Display for IoError {
    /// Implements fmt.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IoError({})", self.0)
    }
}

impl core::error::Error for IoError {}

impl embedded_io_async::Error for IoError {
    /// Implements kind.
    fn kind(&self) -> embedded_io_async::ErrorKind {
        embedded_io_async::ErrorKind::Other
    }
}

// ---------------------------------------------------------------------------
// Read / Write halves operating on a raw fd
// ---------------------------------------------------------------------------

pub struct TcpReadHalf {
    fd: usize,
}

pub struct TcpWriteHalf {
    fd: usize,
}

impl embedded_io_async::ErrorType for TcpReadHalf {
    type Error = IoError;
}

impl embedded_io_async::ErrorType for TcpWriteHalf {
    type Error = IoError;
}

impl embedded_io_async::Read for TcpReadHalf {
    /// Implements read.
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
        loop {
            match call::read(self.fd, buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.to_errno() == EAGAIN => {
                    yield_now().await;
                }
                Err(e) => return Err(IoError(e.to_errno())),
            }
        }
    }
}

impl embedded_io_async::Write for TcpWriteHalf {
    /// Implements write.
    async fn write(&mut self, buf: &[u8]) -> Result<usize, IoError> {
        loop {
            match call::write(self.fd, buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.to_errno() == EAGAIN => {
                    yield_now().await;
                }
                Err(e) => return Err(IoError(e.to_errno())),
            }
        }
    }

    /// Implements flush.
    async fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Socket adapter for picoserve
// ---------------------------------------------------------------------------

pub struct TcpSocket {
    fd: usize,
}

impl TcpSocket {
    /// Creates a new instance.
    pub fn new(fd: usize) -> Self {
        Self { fd }
    }
}

impl picoserve::io::Socket<Strat9Runtime> for TcpSocket {
    type Error = IoError;
    type ReadHalf<'a> = TcpReadHalf;
    type WriteHalf<'a> = TcpWriteHalf;

    /// Implements split.
    fn split(&mut self) -> (TcpReadHalf, TcpWriteHalf) {
        (TcpReadHalf { fd: self.fd }, TcpWriteHalf { fd: self.fd })
    }

    async fn abort<T: picoserve::time::Timer<Strat9Runtime>>(
        self,
        _timeouts: &picoserve::Timeouts,
        _timer: &mut T,
    ) -> Result<(), picoserve::Error<IoError>> {
        let _ = call::close(self.fd);
        Ok(())
    }

    async fn shutdown<T: picoserve::time::Timer<Strat9Runtime>>(
        self,
        _timeouts: &picoserve::Timeouts,
        _timer: &mut T,
    ) -> Result<(), picoserve::Error<IoError>> {
        let _ = call::close(self.fd);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Timer adapter for picoserve
// ---------------------------------------------------------------------------

pub struct Strat9Timer;

impl picoserve::time::Timer<Strat9Runtime> for Strat9Timer {
    /// Implements delay cooperatively: yields to the other `select` branch
    /// instead of blocking inside poll (which would starve request reads).
    async fn delay(&self, duration: picoserve::time::Duration) {
        let timeout_ns = duration.as_millis().saturating_mul(1_000_000);
        let start = crate::net::clock_gettime_ns();
        let deadline = start.saturating_add(timeout_ns);
        let max_spins = duration
            .as_millis()
            .saturating_mul(64)
            .saturating_add(1_024);
        let mut spins = 0u64;
        while crate::net::clock_gettime_ns() < deadline && spins < max_spins {
            spins = spins.saturating_add(1);
            yield_now().await;
        }
    }

    async fn run_with_timeout<F: Future>(
        &self,
        duration: picoserve::time::Duration,
        future: F,
    ) -> Result<F::Output, picoserve::time::TimeoutError> {
        let timeout_ns = duration.as_millis().saturating_mul(1_000_000);
        let start = crate::net::clock_gettime_ns();
        let deadline = start.saturating_add(timeout_ns);
        let max_polls = duration
            .as_millis()
            .saturating_mul(64)
            .saturating_add(1_024);
        let mut fut = pin!(future);

        // SAFETY: no-op raw waker is valid for manual cooperative polling.
        let waker = unsafe { Waker::from_raw(noop_raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        let mut polls = 0u64;

        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(v) => return Ok(v),
                Poll::Pending => {
                    polls = polls.saturating_add(1);
                    if crate::net::clock_gettime_ns() >= deadline || polls >= max_polls {
                        return Err(picoserve::time::TimeoutError);
                    }
                    if polls % 32 == 0 {
                        crate::net::sleep_ms(1);
                    } else {
                        let _ = call::sched_yield();
                    }
                }
            }
        }
    }
}
