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
    fmt,
    sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
};
use spin::Mutex;
use uart_16550::backend::PioBackend;
use uart_16550::{ByteSendError, Uart16550};
/// COM1 base port.
const COM1: u16 = 0x3F8;
const fn com1_uart() -> Uart16550<PioBackend> {
    // SAFETY: COM1 is the standard x86 UART port and is exclusively owned by
    // this kernel for the whole lifetime of the system.
    match unsafe { Uart16550::new_port(COM1) } {
        Ok(uart) => uart,
        Err(_) => panic!("invalid COM1 base port"),
    }
}
/// Global serial port instance
static SERIAL1: Mutex<Uart16550<PioBackend>> = Mutex::new(com1_uart());

/// fmt::Write adapter that applies the same terminal translation as the
/// queued writer (CRLF newlines and backspace-space-backspace).
struct PortWriter<'a>(&'a mut Uart16550<PioBackend>);
impl PortWriter<'_> {
    fn put(&mut self, byte: u8) -> fmt::Result {
        loop {
            match self.0.try_send_byte(byte) {
                Ok(()) => return Ok(()),
                Err(ByteSendError::NoCapacity) => core::hint::spin_loop(),
                Err(_) => return Err(fmt::Error),
            }
        }
    }
}
impl fmt::Write for PortWriter<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            match byte {
                b'\n' => {
                    self.put(b'\r')?;
                    self.put(b'\n')?;
                }
                8 | 127 => {
                    self.put(8)?;
                    self.put(b' ')?;
                    self.put(8)?;
                }
                byte => self.put(byte)?,
            }
        }
        Ok(())
    }
}

// Normal runtime output is bounded and asynchronous. Boot/panic keep their
// synchronous path; a slow or disconnected UART must not stall the console.
const TX_CHUNK_LEN: usize = 256;
const TX_QUEUE_LEN: usize = 256;
#[derive(Clone, Copy)]
struct TxChunk {
    bytes: [u8; TX_CHUNK_LEN],
    len: usize,
}
impl TxChunk {
    const EMPTY: Self = Self {
        bytes: [0; TX_CHUNK_LEN],
        len: 0,
    };
}
#[expect(
    deprecated,
    reason = "bounded diagnostics allow drops and delayed dequeue"
)]
static TX_QUEUE: heapless::mpmc::Queue<TxChunk, TX_QUEUE_LEN> = heapless::mpmc::Queue::new();
static ASYNC_OUTPUT: AtomicBool = AtomicBool::new(false);
static TX_FORMAT: Mutex<()> = Mutex::new(());
static TX_DROPPED: AtomicUsize = AtomicUsize::new(0);

struct QueuedWriter {
    chunk: TxChunk,
}
impl QueuedWriter {
    fn flush(&mut self) -> fmt::Result {
        if self.chunk.len != 0 {
            let chunk = core::mem::replace(&mut self.chunk, TxChunk::EMPTY);
            if TX_QUEUE.enqueue(chunk).is_err() {
                TX_DROPPED.fetch_add(1, Ordering::Relaxed);
                return Err(fmt::Error);
            }
        }
        Ok(())
    }
    fn byte(&mut self, byte: u8) -> fmt::Result {
        self.chunk.bytes[self.chunk.len] = byte;
        self.chunk.len += 1;
        if self.chunk.len == TX_CHUNK_LEN {
            self.flush()?;
        }
        Ok(())
    }
}
impl fmt::Write for QueuedWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            // Match PortWriter's terminal translation.
            match byte {
                b'\n' => {
                    self.byte(b'\r')?;
                    self.byte(b'\n')?;
                }
                8 | 127 => {
                    self.byte(8)?;
                    self.byte(b' ')?;
                    self.byte(8)?;
                }
                byte => self.byte(byte)?,
            }
        }
        Ok(())
    }
}

/// Number of runtime output chunks/format attempts dropped under saturation.
pub fn dropped_output() -> usize {
    TX_DROPPED.load(Ordering::Relaxed)
}

/// Drain bounded bursts without waiting for the UART or yielding under its lock.
pub extern "C" fn serial_task_main() -> ! {
    let mut chunk = TxChunk::EMPTY;
    let mut offset = 0;
    ASYNC_OUTPUT.store(true, Ordering::Release);
    loop {
        let mut did_work = false;
        let mut waiting_uart = false;
        if !PANIC_IN_PROGRESS.load(Ordering::Relaxed) {
            if let Some(mut port) = SERIAL1.try_lock() {
                for _ in 0..TX_CHUNK_LEN {
                    if offset == chunk.len {
                        match TX_QUEUE.dequeue() {
                            Some(next) => {
                                chunk = next;
                                offset = 0;
                                did_work = true;
                            }
                            None => break,
                        }
                    }
                    if port.try_send_byte(chunk.bytes[offset]).is_err() {
                        waiting_uart = true;
                        break;
                    }
                    offset += 1;
                    did_work = true;
                }
            }
        }
        if did_work || waiting_uart {
            crate::process::yield_task();
        } else {
            // No queued bytes: sleep 10 ms instead of polling
            // the TX queue continuously.
            crate::process::sleep_current_task_ticks(crate::arch::timer::TIMER_HZ / 100);
        }
    }
}

/// Fixed-size buffer for kernel cmdline (up to 2KB).
///
/// SAFETY: Written once during early boot (single-threaded, IRQs disabled),
/// then published via `CMDLINE_READY` (Release/Acquire) and read-only.
struct CmdlineBuf(core::cell::UnsafeCell<[u8; 2048]>);
// SAFETY: see invariant above; only early-boot single-threaded writes occur.
unsafe impl Sync for CmdlineBuf {}
static CMDLINE_BUF: CmdlineBuf = CmdlineBuf(core::cell::UnsafeCell::new([0; 2048]));
static CMDLINE_LEN: AtomicUsize = AtomicUsize::new(0);
static CMDLINE_READY: AtomicBool = AtomicBool::new(false);

/// Flag indicating if the kernel is in a panic state.
/// When true, serial output bypasses all locks to ensure messages are displayed.
static PANIC_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static BOOT_LOG_PREFIX_ENABLED: AtomicBool = AtomicBool::new(false);
static SERIAL_AT_LINE_START: AtomicBool = AtomicBool::new(true);

/// Raw spinlock for `_print_force` to prevent multi-core character interleaving.
/// Uses a ticket-style test-and-set: 0 = free, 1 = locked.
///
/// **Interrupt safety**: `force_lock_acquire` saves and disables IRQs before
/// spinning, and `force_lock_release` restores them. This prevents a nested
/// timer IRQ on the same CPU from trying to acquire `FORCE_LOCK` while it is
/// already held by an outer `serial_force_println!` call, which would deadlock.
static FORCE_LOCK: AtomicU8 = AtomicU8::new(0);

#[inline(always)]
fn force_lock_acquire() -> u64 {
    // Disable IRQs before spinning to prevent a timer IRQ on this CPU from
    // re-entering _print_force while FORCE_LOCK is held (nested IRQ deadlock).
    let saved = crate::arch::x86_64::save_flags_and_cli();
    while FORCE_LOCK
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    saved
}

#[inline(always)]
fn force_lock_release(saved_flags: u64) {
    FORCE_LOCK.store(0, Ordering::Release);
    // Restore RFLAGS (re-enables IRQs if they were enabled before the acquire).
    crate::arch::x86_64::restore_flags(saved_flags);
}

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_RED: &str = "\x1b[31m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_VIOLET: &str = "\x1b[35m";
const TOKEN_BUF_CAP: usize = 64;

/// Signal that the kernel has entered an emergency panic state.
/// Write one raw byte to COM1 (used by debug breadcrumbs).
pub fn putc(byte: u8) {
    // SAFETY: COM1 port writes are always safe in kernel context.
    unsafe {
        core::arch::asm!("out 0xe9, al", in("al") byte, options(nomem, nostack));
    }
}

pub fn enter_emergency_mode() {
    PANIC_IN_PROGRESS.store(true, Ordering::SeqCst);
}

/// Enable or disable Linux-style boot timestamps at the beginning of each line.
pub fn set_boot_log_prefix_enabled(enabled: bool) {
    BOOT_LOG_PREFIX_ENABLED.store(enabled, Ordering::SeqCst);
    SERIAL_AT_LINE_START.store(true, Ordering::SeqCst);
}

/// Returns whether token char.
#[inline]
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Returns whether hex word.
#[inline]
fn is_hex_word(s: &str) -> bool {
    if s.len() <= 2 {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes[0] != b'0' || (bytes[1] != b'x' && bytes[1] != b'X') {
        return false;
    }
    bytes[2..].iter().all(|b| b.is_ascii_hexdigit())
}

struct AnsiStylingWriter<'a, W: fmt::Write> {
    inner: &'a mut W,
    in_escape: bool,
    token_buf: [u8; TOKEN_BUF_CAP],
    token_len: usize,
    token_passthrough: bool,
}

impl<'a, W: fmt::Write> AnsiStylingWriter<'a, W> {
    /// Creates a new instance.
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            in_escape: false,
            token_buf: [0u8; TOKEN_BUF_CAP],
            token_len: 0,
            token_passthrough: false,
        }
    }

    /// Performs the flush token operation.
    fn flush_token(&mut self) -> fmt::Result {
        if self.token_len == 0 {
            return Ok(());
        }
        let token = unsafe { core::str::from_utf8_unchecked(&self.token_buf[..self.token_len]) };
        if token == "PASS" {
            self.inner.write_str(ANSI_GREEN)?;
            self.inner.write_str(token)?;
            self.inner.write_str(ANSI_RESET)?;
        } else if token == "FAIL" {
            self.inner.write_str(ANSI_RED)?;
            self.inner.write_str(token)?;
            self.inner.write_str(ANSI_RESET)?;
        } else if is_hex_word(token) {
            self.inner.write_str(ANSI_VIOLET)?;
            self.inner.write_str(token)?;
            self.inner.write_str(ANSI_RESET)?;
        } else {
            self.inner.write_str(token)?;
        }
        self.token_len = 0;
        Ok(())
    }

    /// Writes byte raw.
    fn write_byte_raw(&mut self, b: u8) -> fmt::Result {
        self.inner.write_char(b as char)
    }

    /// Performs the finish operation.
    fn finish(&mut self) -> fmt::Result {
        self.flush_token()
    }
}

impl<W: fmt::Write> fmt::Write for AnsiStylingWriter<'_, W> {
    /// Writes str.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if self.in_escape {
                self.write_byte_raw(b)?;
                if (b as char).is_ascii_alphabetic() {
                    self.in_escape = false;
                }
                continue;
            }

            if b == 0x1b {
                self.flush_token()?;
                self.token_passthrough = false;
                self.in_escape = true;
                self.write_byte_raw(b)?;
                continue;
            }

            if is_token_char(b) {
                if self.token_passthrough {
                    self.write_byte_raw(b)?;
                    continue;
                }
                if self.token_len < TOKEN_BUF_CAP {
                    self.token_buf[self.token_len] = b;
                    self.token_len += 1;
                } else {
                    self.flush_token()?;
                    self.token_passthrough = true;
                    self.write_byte_raw(b)?;
                }
            } else {
                self.flush_token()?;
                self.token_passthrough = false;
                self.write_byte_raw(b)?;
            }
        }
        Ok(())
    }
}

struct BootPrefixWriter<'a, W: fmt::Write> {
    inner: &'a mut W,
    line_start: bool,
    prefix_enabled: bool,
}

impl<'a, W: fmt::Write> BootPrefixWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            line_start: SERIAL_AT_LINE_START.load(Ordering::Relaxed),
            prefix_enabled: BOOT_LOG_PREFIX_ENABLED.load(Ordering::Relaxed),
        }
    }

    fn write_prefix(&mut self) -> fmt::Result {
        if !self.prefix_enabled {
            return Ok(());
        }
        let elapsed_us = crate::arch::x86_64::boot_timestamp::elapsed_us();
        let secs = elapsed_us / 1_000_000;
        let micros = elapsed_us % 1_000_000;
        write!(self.inner, "[{:>5}.{:06}] ", secs, micros)
    }

    fn finish(&mut self) {
        SERIAL_AT_LINE_START.store(self.line_start, Ordering::Relaxed);
    }
}

impl<W: fmt::Write> fmt::Write for BootPrefixWriter<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            if self.line_start && ch != '\n' {
                self.write_prefix()?;
                self.line_start = false;
            }
            self.inner.write_char(ch)?;
            if ch == '\n' {
                self.line_start = true;
            }
        }
        Ok(())
    }
}

/// Initialize the serial port
pub fn init() {
    // Configure COM1 as 8N1 @ 115200 in polled mode (no FIFO, no IRQs).
    //
    // We avoid `Uart16550::init()` here: its default setup enables
    // the FIFO and the RX interrupt (IER=1 + MCR OUT2), which on QEMU leaves
    // `LineStsFlags::OUTPUT_EMPTY` (THRE) never asserted, so every `send`
    // spins forever in `retry_until_ok!`. Polled 8N1 matches the bootloader's
    // working configuration and keeps THRE polling functional.
    const COM1: u16 = 0x3F8;
    let outb = |port: u16, val: u8| unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack));
    };
    outb(COM1 + 1, 0x00); // IER  = 0 : disable interrupts
    outb(COM1 + 3, 0x80); // LCR  = DLAB
    outb(COM1 + 0, 0x01); // DLL  = 1 -> 115200 baud
    outb(COM1 + 1, 0x00); // DLM  = 0
    outb(COM1 + 3, 0x03); // LCR  = 8N1, DLAB=0
    outb(COM1 + 2, 0x00); // FCR  = 0 : no FIFO
    outb(COM1 + 4, 0x03); // MCR  = DTR+RTS (no OUT2 => no IRQ to CPU)
}

/// Parse kernel cmdline from UEFI bootloader boot arguments.
///
/// `ptr` is a pointer to a null-terminated C string provided by the bootloader.
/// `len` is the length of the cmdline string (including the null terminator).
///
/// This function:
/// - Stores the cmdline globally for `/proc/cmdline` access.
/// - Detects `console=ttyS0,baud` parameters and logs the configuration.
pub unsafe fn parse_cmdline(ptr: u64, len: u64) {
    if ptr == 0 || len == 0 {
        return;
    }

    // Bound the scan by the bootloader-supplied length: do not trust the
    // buffer to be NUL-terminated within `len` bytes.
    let raw_len = (len as usize).min(64 * 1024);
    let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, raw_len) };
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(raw_len);
    let cmdline = core::str::from_utf8(&bytes[..end]).unwrap_or("");
    let mut copy_len = cmdline.len().min(2047);
    while copy_len > 0 && !cmdline.is_char_boundary(copy_len) {
        copy_len -= 1;
    }

    // SAFETY: Single-threaded early boot, IRQs disabled. No concurrent access.
    let buf_ptr = unsafe { &mut *CMDLINE_BUF.0.get() };
    buf_ptr[..copy_len].copy_from_slice(&cmdline.as_bytes()[..copy_len]);
    CMDLINE_LEN.store(copy_len, Ordering::Release);
    CMDLINE_READY.store(true, Ordering::Release);

    // Parse console parameters.
    let cmdline_str = &cmdline[..copy_len];

    let mut has_serial_console = false;
    let mut baud: Option<u32> = None;

    let mut pos = 0;
    while pos < cmdline_str.len() {
        while pos < cmdline_str.len() && cmdline_str.as_bytes()[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= cmdline_str.len() {
            break;
        }
        let start = pos;
        while pos < cmdline_str.len() && !cmdline_str.as_bytes()[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let token = &cmdline_str[start..pos];

        if let Some(value) = token.strip_prefix("console=") {
            if value.starts_with("ttyS0") {
                has_serial_console = true;
                if let Some((_, baud_str)) = value.split_once(',') {
                    if let Ok(b) = baud_str.parse::<u32>() {
                        baud = Some(b);
                    }
                }
            }
        }
    }

    if has_serial_console {
        if let Some(b) = baud {
            crate::serial_force_println!("[cmdline] console=ttyS0,{}", b);
        } else {
            crate::serial_force_println!("[cmdline] console=ttyS0 (115200 baud)");
        }
    } else {
        crate::serial_force_println!("[cmdline] no serial console detected");
    }
}

/// Returns the stored kernel cmdline for `/proc/cmdline`.
pub fn get_cmdline() -> &'static str {
    if !CMDLINE_READY.load(Ordering::Acquire) {
        return "";
    }
    let len = CMDLINE_LEN.load(Ordering::Acquire).min(2048);
    // SAFETY: CMDLINE_READY (Release/Acquire) guarantees the prefix was
    // written as valid UTF-8 and is immutable afterwards.
    let buf = unsafe { &*CMDLINE_BUF.0.get() };
    unsafe { core::str::from_utf8_unchecked(&buf[..len]) }
}

/// Print to serial port
#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    use core::fmt::Write;

    // Gate all serial output at the function body level.
    if !crate::debug_cfg::SERIAL_ENABLED {
        return;
    }

    // Check if we are in emergency panic mode.
    if PANIC_IN_PROGRESS.load(Ordering::Relaxed) {
        // SAFETY: In emergency mode, we bypass the mutex to ensure output.
        let mut uart = com1_uart();
        let mut port = PortWriter(&mut uart);
        let mut tee = crate::log_ring::TeeWriter::new(&mut port);
        let _ = tee.write_fmt(args);
        // Panic path: never spin on the ring lock.
        let _ = crate::log_ring::try_push(tee.captured());
        return;
    }

    // In quiet mode, suppress all normal serial output.
    if crate::debug_cfg::is_quiet() {
        return;
    }

    if ASYNC_OUTPUT.load(Ordering::Acquire) {
        // Nonblocking even if interrupted while another formatter is active.
        let Some(_format_guard) = TX_FORMAT.try_lock() else {
            TX_DROPPED.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut queued = QueuedWriter {
            chunk: TxChunk::EMPTY,
        };
        let mut tee = crate::log_ring::TeeWriter::new(&mut queued);
        {
            let mut prefix_writer = BootPrefixWriter::new(&mut tee);
            let mut writer = AnsiStylingWriter::new(&mut prefix_writer);
            let _ = writer.write_fmt(args);
            let _ = writer.finish();
            prefix_writer.finish();
        }
        // Best-effort: logging must never block or panic on the ring.
        let _ = crate::log_ring::try_push(tee.captured());
        drop(tee);
        let _ = queued.flush();
        return;
    }

    // Early boot: no worker exists yet. Wait for another CPU's line rather than
    // drop ours, but stay bounded: a fault raised while this CPU already holds
    // the port must not self-deadlock.
    let mut port = None;
    for _ in 0..EARLY_PRINT_SPINS {
        port = SERIAL1.try_lock();
        if port.is_some() {
            break;
        }
        core::hint::spin_loop();
    }
    if let Some(mut port) = port {
        let mut writer_port = PortWriter(&mut port);
        let mut tee = crate::log_ring::TeeWriter::new(&mut writer_port);
        {
            let mut prefix_writer = BootPrefixWriter::new(&mut tee);
            let mut writer = AnsiStylingWriter::new(&mut prefix_writer);
            let _ = writer.write_fmt(args);
            let _ = writer.finish();
            prefix_writer.finish();
        }
        let _ = crate::log_ring::try_push(tee.captured());
    }
}

/// Bound on waiting for the port in early boot (far longer than one line).
const EARLY_PRINT_SPINS: u32 = 10_000_000;

/// Print to serial port bypassing the shared mutex.
///
/// Uses a dedicated raw spinlock (with IRQs disabled) so that multiple CPUs
/// cannot interleave their output at the character level, and so that a timer
/// IRQ firing on the same CPU while this function is in progress cannot cause
/// a deadlock by trying to re-acquire `FORCE_LOCK`.
#[doc(hidden)]
pub fn _print_force(args: fmt::Arguments) {
    use core::fmt::Write;

    // Gate all serial output at the function body level.
    if !crate::debug_cfg::SERIAL_ENABLED {
        return;
    }

    // Check if we are in emergency panic mode.
    if PANIC_IN_PROGRESS.load(Ordering::Relaxed) {
        // SAFETY: In emergency mode, we bypass the lock to ensure output.
        let mut uart = com1_uart();
        let mut port = PortWriter(&mut uart);
        let _ = port.write_fmt(args);
        return;
    }

    // Acquire the raw force-lock (saves + clears IF, then spins until free).
    let saved_flags = force_lock_acquire();
    // SAFETY: We hold `FORCE_LOCK` with IRQs disabled, giving exclusive UART access.
    let mut uart = com1_uart();
    let mut port = PortWriter(&mut uart);
    let mut tee = crate::log_ring::TeeWriter::new(&mut port);
    {
        let mut prefix_writer = BootPrefixWriter::new(&mut tee);
        let _ = prefix_writer.write_fmt(args);
        prefix_writer.finish();
    }
    let _ = crate::log_ring::try_push(tee.captured());
    // Release lock and restore RFLAGS (re-enables IRQs if they were on before).
    force_lock_release(saved_flags);
}

/// Print to serial port
#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        if $crate::debug_cfg::SERIAL_ENABLED {
            $crate::arch::x86_64::serial::_print(format_args!($($arg)*))
        }
    };
}

/// Print to serial port with newline
#[macro_export]
macro_rules! serial_println {
    () => ($crate::serial_print!("\n"));
    ($($arg:tt)*) => {
        if $crate::debug_cfg::SERIAL_ENABLED {
            $crate::arch::x86_64::serial::_print(format_args!("{}\n", format_args!($($arg)*)))
        }
    };
}

/// Print to serial port with newline, bypassing the shared mutex.
#[macro_export]
macro_rules! serial_force_println {
    () => {
        if $crate::debug_cfg::SERIAL_ENABLED {
            $crate::arch::x86_64::serial::_print_force(format_args!("\n"))
        }
    };
    ($($arg:tt)*) => {
        if $crate::debug_cfg::SERIAL_ENABLED {
            $crate::arch::x86_64::serial::_print_force(format_args!("{}\n", format_args!($($arg)*)))
        }
    };
}
