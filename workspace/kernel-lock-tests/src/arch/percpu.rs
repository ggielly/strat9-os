//! Host stand-in for per-CPU accessors.

/// Single fake CPU on the host.
pub fn current_cpu_index() -> usize {
    0
}
