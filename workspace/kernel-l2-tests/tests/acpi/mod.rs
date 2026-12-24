// Host test mirror of the ACPI table parsers (verbatim kernel modules).
#![allow(dead_code)]
use core::sync::atomic::{AtomicUsize, Ordering};

pub const MAX_ACPI_TABLE_LEN: usize = 1 << 20;
pub static TABLE_PTR: AtomicUsize = AtomicUsize::new(0);

pub fn set_table_ptr(ptr: Option<usize>) {
    TABLE_PTR.store(ptr.unwrap_or(0), Ordering::SeqCst);
}

pub fn get_table<T>(_signature: &[u8; 4]) -> Option<&'static T> {
    let p = TABLE_PTR.load(Ordering::SeqCst) as *const T;
    if p.is_null() {
        return None;
    }
    let sdt = unsafe { &*(p as *const sdt::Sdt) };
    if (sdt.length as usize) < core::mem::size_of::<T>() {
        return None;
    }
    Some(unsafe { &*p })
}

pub fn find_table(_signature: &[u8; 4]) -> Option<*const sdt::Sdt> {
    let p = TABLE_PTR.load(Ordering::SeqCst) as *const sdt::Sdt;
    if p.is_null() { None } else { Some(p) }
}

#[path = "../../../kernel/src/acpi/sdt.rs"]
pub mod sdt;
#[path = "../../../kernel/src/acpi/madt.rs"]
pub mod madt;
#[path = "../../../kernel/src/acpi/ivrs.rs"]
pub mod ivrs;
#[path = "../../../kernel/src/acpi/slit.rs"]
pub mod slit;
