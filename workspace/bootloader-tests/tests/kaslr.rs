//! Host regression cases for the kernel KASLR offset derivation.
//!
//! `kaslr.rs` is compiled verbatim with small deterministic shims for the
//! entropy pool and timestamp counter.
#![allow(dead_code, unused_imports)]

use core::fmt::Write as _;
use std::sync::Mutex;

static LOG: Mutex<String> = Mutex::new(String::new());

pub fn record(args: core::fmt::Arguments<'_>) {
    let mut log = LOG.lock().unwrap();
    let _ = log.write_fmt(args);
    log.push('\n');
}

#[macro_export]
macro_rules! serial_println {
    ($($arg:tt)*) => {{
        $crate::record(format_args!($($arg)*));
    }};
}

pub mod entropy {
    use core::sync::atomic::{AtomicU8, Ordering};
    static BASE: AtomicU8 = AtomicU8::new(0);

    pub fn fill_random(buf: &mut [u8]) {
        let base = BASE.fetch_add(1, Ordering::Relaxed);
        for (index, byte) in buf.iter_mut().enumerate() {
            *byte = base.wrapping_add(index as u8);
        }
    }
}

pub mod arch {
    use core::sync::atomic::{AtomicU64, Ordering};
    static TSC: AtomicU64 = AtomicU64::new(0x1234_5678_9ABC_DEF0);

    pub fn rdtsc() -> u64 {
        TSC.fetch_add(1000, Ordering::Relaxed)
    }
}

pub mod process {
    pub mod elf {
        pub const USER_STACK_PAGES: usize = 16;
    }
}

#[path = "../../kernel/src/kaslr.rs"]
mod kaslr;

#[test]
fn init_uses_entropy_pool_and_never_logs_offsets() {
    kaslr::init();

    // First fill_random call returns bytes 0..16.
    let seed: [u8; 16] = core::array::from_fn(|index| index as u8);
    let mmap_raw = u32::from_le_bytes([seed[0], seed[1], seed[2], seed[3]]);
    let mmap_off = (u64::from(mmap_raw) & 0x0FFF_FFFF) & !0xFFF;
    let stack_off = u64::from(seed[4]) << 12;
    let pie_off = (u64::from(seed[5]) & 0x0F) << 21;

    assert_eq!(kaslr::mmap_base(), 0x0000_0000_6000_0000 + mmap_off);
    assert_eq!(kaslr::stack_base(), 0x0000_7FFF_F000_0000 + stack_off);
    assert_eq!(kaslr::pie_base(), 0x0000_0001_0000_0000 + pie_off);
    assert_eq!(mmap_off % 4096, 0);
    assert!(mmap_off < 256 * 1024 * 1024);
    assert_eq!(stack_off % 4096, 0);
    assert!(stack_off < 1024 * 1024);
    assert_eq!(pie_off % (2 * 1024 * 1024), 0);
    assert!(pie_off < 32 * 1024 * 1024);

    let log = LOG.lock().unwrap().clone();
    assert!(log.contains("[KASLR]"), "missing boot log: {log:?}");
    assert!(!log.contains("mmap_base_off"), "offsets leaked: {log:?}");
    assert!(!log.contains("stack_off"), "offsets leaked: {log:?}");
    assert!(!log.contains("pie_off"), "offsets leaked: {log:?}");
    assert!(!log.contains("0x"), "offsets leaked: {log:?}");

    for _ in 0..64 {
        let stack = kaslr::draw_stack_jitter();
        assert_eq!(stack % 4096, 0);
        assert!(stack <= 255 * 4096);
        let pie = kaslr::draw_pie_jitter();
        assert_eq!(pie % (2 * 1024 * 1024), 0);
        assert!(pie <= 31 * 2 * 1024 * 1024);
    }
    assert_eq!(kaslr::stack_top_for(0x1000, 16), 0x1000 + 16 * 4096);
}
