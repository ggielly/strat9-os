#![no_std]
#![crate_type = "lib"]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[used]
static EXPECTED: u64 = 0x1122_3344_5566_7788;

#[no_mangle]
pub extern "C" fn init() -> i32 {
    let value = unsafe { core::ptr::read_volatile(&EXPECTED) };
    if value == 0x1122_3344_5566_7788 { 0 } else { 1 }
}
