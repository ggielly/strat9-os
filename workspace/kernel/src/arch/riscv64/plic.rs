//! Platform-Level Interrupt Controller (PLIC) support for QEMU `virt`.
//!
//! QEMU `virt` instantiates a standard RISC-V PLIC (spec 1.0.0) whose
//! register blocks are, relative to the PLIC base found in the DTB:
//!
//! | Offset   | Block                                    |
//! |----------|------------------------------------------|
//! | 0x000000 | priority: one 32-bit word per source     |
//! | 0x001000 | pending bits (read-only)                 |
//! | 0x002000 | enable bits, 0x80 bytes per context      |
//! | 0x200000 | context blocks, 0x1000 bytes per context |
//!
//! Each context block has a threshold word at +0 and a claim/complete
//! word at +4. A source is delivered to a context when its priority is
//! non-zero, strictly greater than the context threshold, and greater
//! than the priority of any other pending source for that context.
//!
//! # Context mapping
//!
//! QEMU `virt` creates two PLIC contexts per hart: the M-mode context
//! first, then the S-mode context, i.e. `2 * hart_id` and
//! `2 * hart_id + 1`. Strat9-OS runs in S-mode under OpenSBI, so the
//! S-mode context `2 * hart_id + 1` is the one that must be programmed.
//! This matches how the `riscv,plic0` device-tree binding numbers
//! `interrupts-extended` entries.
//!
//! # Dispatch
//!
//! `handle_interrupt` (called from the trap handler on scause 9) claims
//! every pending source, invokes the handler registered for it, then
//! completes it. Registering a handler before enabling the source in the
//! PLIC guarantees no interrupt is dispatched to an unregistered slot.

use core::{
    arch::asm,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

/// Priority register for source `irq` (one 32-bit word per source).
const PLIC_PRIORITY_OFFSET: u64 = 0x0000_0000;
/// Enable bits: 32 sources per word, 0x80 bytes per context.
const PLIC_ENABLE_OFFSET: u64 = 0x0000_2000;
const PLIC_ENABLE_CONTEXT_STRIDE: u64 = 0x80;
/// Per-context block: threshold at +0, claim/complete at +4.
const PLIC_CONTEXT_OFFSET: u64 = 0x0020_0000;
const PLIC_CONTEXT_STRIDE: u64 = 0x1000;
const PLIC_CONTEXT_THRESHOLD: u64 = 0x0;
const PLIC_CONTEXT_CLAIM: u64 = 0x4;

/// QEMU `virt` exposes two contexts per hart: M-mode then S-mode.
const PLIC_CONTEXTS_PER_HART: u32 = 2;
/// Index of the S-mode context inside a hart's context pair.
const PLIC_SMODE_CONTEXT: u32 = 1;

/// Maximum number of interrupt sources addressable by the PLIC.
pub const PLIC_MAX_SOURCES: u32 = 1024;
/// PLIC contexts are a finite resource; bound register arithmetic.
const PLIC_MAX_CONTEXTS: u32 = 15_872;
/// Upper bound on sources serviced in a single dispatch pass, so a
/// misbehaving device cannot monopolize the trap handler.
const MAX_CLAIMS_PER_PASS: usize = 32;

/// S-mode external interrupt enable bit in `sie`.
const SIE_SEIE: usize = 1 << 9;

/// PLIC interrupt handler: receives the source number and the context
/// value supplied at registration time (for drivers, usually the MMIO
/// base address of the device).
pub type IrqHandler = fn(u32, usize);

static BASE: AtomicU64 = AtomicU64::new(0);
static CONTEXT: AtomicU64 = AtomicU64::new(u64::MAX);
static HANDLERS: [AtomicUsize; PLIC_MAX_SOURCES as usize] =
    [const { AtomicUsize::new(0) }; PLIC_MAX_SOURCES as usize];
static HANDLER_CONTEXTS: [AtomicUsize; PLIC_MAX_SOURCES as usize] =
    [const { AtomicUsize::new(0) }; PLIC_MAX_SOURCES as usize];
static DISPATCHED: AtomicU64 = AtomicU64::new(0);

/// S-mode PLIC context for a hart: QEMU `virt` numbers contexts
/// M-mode first, then S-mode (`2 * hart + 1`).
pub fn s_mode_context(hart_id: usize) -> u32 {
    hart_id as u32 * PLIC_CONTEXTS_PER_HART + PLIC_SMODE_CONTEXT
}

/// Initialize the PLIC for the S-mode context of `hart_id`.
pub fn init(base: u64, hart_id: usize) -> Result<(), &'static str> {
    init_context(base, s_mode_context(hart_id))
}

/// Initialize the PLIC for an explicit context number.
///
/// The context threshold is reset to 0 so every enabled source with a
/// non-zero priority can be delivered, and S-mode external interrupts
/// are unmasked in `sie`.
pub fn init_context(base: u64, context: u32) -> Result<(), &'static str> {
    if base == 0 {
        return Err("PLIC base is null");
    }
    if context >= PLIC_MAX_CONTEXTS {
        return Err("PLIC context out of range");
    }
    if base
        .checked_add(PLIC_CONTEXT_OFFSET + context as u64 * PLIC_CONTEXT_STRIDE + 4)
        .is_none()
    {
        return Err("PLIC base address overflow");
    }
    BASE.store(base, Ordering::Release);
    CONTEXT.store(context as u64, Ordering::Release);
    set_threshold(0);
    unsafe {
        asm!("csrs sie, {0}", in(reg) SIE_SEIE, options(nostack));
    }
    Ok(())
}

/// Context currently programmed, if any.
pub fn context() -> Option<u32> {
    let context = CONTEXT.load(Ordering::Acquire);
    (context != u64::MAX).then_some(context as u32)
}

/// Set the priority threshold for the current context. Sources with a
/// priority lower than or equal to it are masked.
pub fn set_threshold(threshold: u32) {
    if let (Some(base), Some(context)) = (base(), context()) {
        if let Some(address) = context_address(base, context, PLIC_CONTEXT_THRESHOLD) {
            write32_addr(address, threshold);
        }
    }
}

fn context_address(base: u64, context: u32, offset: u64) -> Option<u64> {
    if context >= PLIC_MAX_CONTEXTS {
        return None;
    }
    base.checked_add(PLIC_CONTEXT_OFFSET)?
        .checked_add(context as u64 * PLIC_CONTEXT_STRIDE)?
        .checked_add(offset)
}

/// Enable an interrupt source with the given priority (must be non-zero).
pub fn enable(irq: u32, priority: u32) -> Result<(), &'static str> {
    let base = base().ok_or("PLIC not initialized")?;
    let context = context().ok_or("PLIC context not initialized")?;
    if irq == 0 || irq >= PLIC_MAX_SOURCES {
        return Err("PLIC source out of range");
    }
    if priority == 0 {
        return Err("PLIC priority must be non-zero to enable a source");
    }
    let priority_addr = base
        .checked_add(PLIC_PRIORITY_OFFSET)
        .and_then(|v| v.checked_add(irq as u64 * 4))
        .ok_or("PLIC address overflow")?;
    write32_addr(priority_addr, priority);
    let enable_offset = PLIC_ENABLE_OFFSET
        .checked_add(context as u64 * PLIC_ENABLE_CONTEXT_STRIDE)
        .and_then(|v| v.checked_add((irq / 32) as u64 * 4))
        .ok_or("PLIC address overflow")?;
    let enable_addr = base
        .checked_add(enable_offset)
        .ok_or("PLIC address overflow")?;
    let value = read32_addr(enable_addr);
    write32_addr(enable_addr, value | (1 << (irq % 32)));
    Ok(())
}

/// Backwards-compatible alias for [`enable`]; errors are ignored.
pub fn enable_source(irq: u32, priority: u32) {
    let _ = enable(irq, priority);
}

/// Disable an interrupt source.
pub fn disable(irq: u32) {
    let (Some(base), Some(context)) = (base(), context()) else {
        return;
    };
    if irq == 0 || irq >= PLIC_MAX_SOURCES {
        return;
    }
    let Some(enable_addr) = PLIC_ENABLE_OFFSET
        .checked_add(context as u64 * PLIC_ENABLE_CONTEXT_STRIDE)
        .and_then(|v| v.checked_add((irq / 32) as u64 * 4))
        .and_then(|v| base.checked_add(v))
    else {
        return;
    };
    let value = read32_addr(enable_addr);
    write32_addr(enable_addr, value & !(1 << (irq % 32)));
}

/// Register the handler invoked for `irq`.
///
/// `context` is passed back to the handler untouched (drivers use it to
/// carry their MMIO base address). The handler must be registered
/// before the source is enabled in the PLIC.
pub fn register_handler(irq: u32, handler: IrqHandler, context: usize) -> Result<(), &'static str> {
    if irq == 0 || irq >= PLIC_MAX_SOURCES {
        return Err("PLIC source out of range");
    }
    let slot = irq as usize;
    // Publish the context before the handler pointer: a dispatcher that
    // observes the new handler must also observe its matching context.
    let previous_context = HANDLER_CONTEXTS[slot].swap(context, Ordering::AcqRel);
    if HANDLERS[slot]
        .compare_exchange(0, handler as usize, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        HANDLER_CONTEXTS[slot].store(previous_context, Ordering::Release);
        return Err("PLIC handler already registered");
    }
    Ok(())
}

/// Remove the handler registered for `irq`, if any.
pub fn unregister_handler(irq: u32) {
    if irq == 0 || irq >= PLIC_MAX_SOURCES {
        return;
    }
    // The handler pointer is cleared first; a dispatcher that already
    // loaded it keeps using the (stale but valid) context rather than
    // observing a torn pair.
    HANDLERS[irq as usize].store(0, Ordering::Release);
}

/// Claim the highest-priority pending source for the current context.
pub fn claim() -> Option<u32> {
    let base = base()?;
    let context = context()?;
    let address = context_address(base, context, PLIC_CONTEXT_CLAIM)?;
    let irq = read32_addr(address);
    (irq != 0).then_some(irq)
}

/// Signal end of interrupt processing for `irq`.
pub fn complete(irq: u32) {
    let (Some(base), Some(context)) = (base(), context()) else {
        return;
    };
    if let Some(address) = context_address(base, context, PLIC_CONTEXT_CLAIM) {
        write32_addr(address, irq);
    }
}

/// Service all currently pending sources; returns the number serviced.
pub fn handle_pending() -> usize {
    let mut serviced = 0usize;
    for _ in 0..MAX_CLAIMS_PER_PASS {
        let Some(irq) = claim() else {
            break;
        };
        dispatch(irq);
        complete(irq);
        serviced += 1;
    }
    serviced
}

/// Trap-handler entry point (scause 9): service pending sources.
pub fn handle_interrupt() {
    let _ = handle_pending();
}

/// Number of interrupts dispatched to registered handlers so far.
pub fn dispatched_count() -> u64 {
    DISPATCHED.load(Ordering::Relaxed)
}

fn dispatch(irq: u32) {
    if irq >= PLIC_MAX_SOURCES {
        return;
    }
    let handler = HANDLERS[irq as usize].load(Ordering::Acquire);
    if handler == 0 {
        return;
    }
    let context = HANDLER_CONTEXTS[irq as usize].load(Ordering::Acquire);
    // SAFETY: the slot is only ever filled by `register_handler` with
    // `handler as usize` for an `IrqHandler`, and cleared before reuse.
    let handler: IrqHandler = unsafe { core::mem::transmute(handler) };
    handler(irq, context);
    DISPATCHED.fetch_add(1, Ordering::Relaxed);
}

fn base() -> Option<u64> {
    let value = BASE.load(Ordering::Acquire);
    (value != 0).then_some(value)
}

fn read32_addr(address: u64) -> u32 {
    let value = unsafe { core::ptr::read_volatile(address as *const u32) };
    // Order the MMIO load before subsequent handler/claim processing.
    core::sync::atomic::fence(Ordering::SeqCst);
    value
}

fn write32_addr(address: u64, value: u32) {
    // Publish prior memory writes before the device-visible store.
    core::sync::atomic::fence(Ordering::SeqCst);
    unsafe { core::ptr::write_volatile(address as *mut u32, value) }
}
