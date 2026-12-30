//! Kernel device models exercised by the guest virtio contract test.
//!
//! Keep this module file-backed: `#[path]` inside an inline `mod kernel {}`
//! is resolved relative to `tests/kernel/`, not relative to this test crate.

#[path = "../../../kernel/src/s9vm/state.rs"]
pub mod state;
#[path = "../../../kernel/src/s9vm/virtio.rs"]
pub mod virtio;
#[path = "../../../kernel/src/s9vm/virtio_balloon.rs"]
pub mod virtio_balloon;
#[path = "../../../kernel/src/s9vm/virtio_blk.rs"]
pub mod virtio_blk;
#[path = "../../../kernel/src/s9vm/virtio_console.rs"]
pub mod virtio_console;
#[path = "../../../kernel/src/s9vm/virtio_net.rs"]
pub mod virtio_net;
#[path = "../../../kernel/src/s9vm/virtio_rng.rs"]
pub mod virtio_rng;
#[path = "../../../kernel/src/s9vm/virtio_vsock.rs"]
pub mod virtio_vsock;
