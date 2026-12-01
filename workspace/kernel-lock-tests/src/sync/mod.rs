//! Host stand-in for the kernel `sync` module.

pub mod guardian;
#[path = "../../../kernel/src/sync/rwlock.rs"]
pub mod rwlock;
pub use rwlock::RwLock;

/// Fake IRQ token for the host build.
pub struct IrqDisabledToken;
