//! Host regression cases for virtio-blk bounce-frame layout.
#![allow(dead_code)]
extern crate alloc;

#[macro_export]
macro_rules! serial_println {
    ($($arg:tt)*) => {{
        if false {
            let _ = format_args!($($arg)*);
        }
    }};
}

pub mod block_device {
    pub trait BlockDevice {
        fn read_block(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), ()>;
        fn block_size(&self) -> u64;
    }
}

pub mod sync {
    pub struct Token;
    pub fn with_irqs_disabled<R>(f: impl FnOnce(Token) -> R) -> R {
        f(Token)
    }
}

pub mod memory {
    use crate::sync::Token;

    #[derive(Clone, Copy)]
    pub struct PhysAddr(u64);
    impl PhysAddr {
        pub fn as_u64(self) -> u64 {
            self.0
        }
    }
    pub struct Frame {
        pub start_address: PhysAddr,
    }

    pub fn allocate_phys_contiguous(_token: Token, _order: u8) -> Result<Frame, ()> {
        Err(())
    }
    pub fn phys_to_virt(phys: u64) -> u64 {
        phys
    }
    pub fn allocate_frame(_token: Token) -> Result<Frame, ()> {
        Err(())
    }
    pub fn free_frame(_token: Token, _frame: Frame) {}
}

#[path = "../../kernel/src/boot/virtio_blk.rs"]
mod virtio_blk;

#[test]
fn status_byte_follows_header_and_data_inside_the_bounce_frame() {
    assert_eq!(virtio_blk::bounce_layout(0), Some((16, 16)));
    assert_eq!(virtio_blk::bounce_layout(512), Some((16, 528)));
    assert_eq!(virtio_blk::bounce_layout(4079), Some((16, 4095)));
    assert_eq!(virtio_blk::bounce_layout(4080), None);
    assert_eq!(virtio_blk::bounce_layout(4081), None);
    assert_eq!(virtio_blk::bounce_layout(usize::MAX), None);
}
