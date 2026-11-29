//! Host stand-in for the kernel `arch` module.

pub mod percpu;

/// Fake RFLAGS save: reports nothing was saved (the fake guardian ignores it).
#[inline]
pub fn save_flags_and_cli() -> u64 {
    0
}

/// Fake RFLAGS restore: no-op on the host.
#[inline]
pub fn restore_flags(_flags: u64) {}
