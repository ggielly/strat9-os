.section .text.trap, "ax", @progbits
.balign 4

# ===========================================================================
# Trap frame layout (288 bytes), shared by both entry points:
#
#   0..240   x1..x31 (8 bytes each, x2 = interrupted sp)
#   248      sstatus
#   256      sepc
#   264      scause
#   272      stval
#   280      padding / per-entry scratch (PerCpu pointer for the U entry)
#
# Must match `TrapFrame` in arch/riscv64/trap.rs (size asserted there).
# ===========================================================================

# ---------------------------------------------------------------------------
# S-mode entry: traps taken while the kernel is running.
#
# Unchanged behaviour: the frame is pushed on the current kernel stack and
# `riscv_trap_handler` handles timer / PLIC interrupts. stvec points here
# whenever the CPU is executing in S-mode.
# ---------------------------------------------------------------------------
.globl riscv_trap_entry
.type riscv_trap_entry, @function
riscv_trap_entry:
    addi sp, sp, -288

    sd x1, 0(sp)
    sd x2, 8(sp)
    sd x3, 16(sp)
    sd x4, 24(sp)
    sd x5, 32(sp)
    sd x6, 40(sp)
    sd x7, 48(sp)
    sd x8, 56(sp)
    sd x9, 64(sp)
    sd x10, 72(sp)
    sd x11, 80(sp)
    sd x12, 88(sp)
    sd x13, 96(sp)
    sd x14, 104(sp)
    sd x15, 112(sp)
    sd x16, 120(sp)
    sd x17, 128(sp)
    sd x18, 136(sp)
    sd x19, 144(sp)
    sd x20, 152(sp)
    sd x21, 160(sp)
    sd x22, 168(sp)
    sd x23, 176(sp)
    sd x24, 184(sp)
    sd x25, 192(sp)
    sd x26, 200(sp)
    sd x27, 208(sp)
    sd x28, 216(sp)
    sd x29, 224(sp)
    sd x30, 232(sp)
    sd x31, 240(sp)

    csrr t0, sstatus
    csrr t1, sepc
    csrr t2, scause
    csrr t3, stval
    sd t0, 248(sp)
    sd t1, 256(sp)
    sd t2, 264(sp)
    sd t3, 272(sp)
    sd zero, 280(sp)

    mv a0, sp
    call riscv_trap_handler

    ld x1, 0(sp)
    ld x2, 8(sp)
    ld x3, 16(sp)
    ld x4, 24(sp)
    ld x5, 32(sp)
    ld x6, 40(sp)
    ld x7, 48(sp)
    ld x8, 56(sp)
    ld x9, 64(sp)
    ld x10, 72(sp)
    ld x11, 80(sp)
    ld x12, 88(sp)
    ld x13, 96(sp)
    ld x14, 104(sp)
    ld x15, 112(sp)
    ld x16, 120(sp)
    ld x17, 128(sp)
    ld x18, 136(sp)
    ld x19, 144(sp)
    ld x20, 152(sp)
    ld x21, 160(sp)
    ld x22, 168(sp)
    ld x23, 176(sp)
    ld x24, 184(sp)
    ld x25, 192(sp)
    ld x26, 200(sp)
    ld x27, 208(sp)
    ld x28, 216(sp)
    ld x29, 224(sp)
    ld x30, 232(sp)
    ld x31, 240(sp)

    ld t0, 248(sp)
    ld t1, 256(sp)
    # Keep SIE = 0 until sret: sret itself sets SIE = SPIE atomically.
    # Re-enabling SIE here would allow a nested trap in the window before
    # sret; the nested sret clears SPP, so this sret would then return to
    # U-mode by mistake.
    li t3, -3
    and t0, t0, t3
    csrw sstatus, t0
    csrw sepc, t1
    ld x5, 32(sp)
    ld x6, 40(sp)
    addi sp, sp, 288
    sret
.size riscv_trap_entry, .-riscv_trap_entry

# ---------------------------------------------------------------------------
# U-mode entry: first instruction after a trap taken from userspace.
#
# Invariant while in S-mode: sscratch holds the current CPU's PerCpu pointer.
# (While in U-mode it holds whatever the last S-mode exit left there; the
# kernel restores the PerCpu pointer before every return to U-mode, so the
# swap below always yields the PerCpu pointer.)
#
#   csrrw a0, sscratch, a0    a0 = PerCpu, sscratch = user a0
#   ld t0, KERNEL_RSP(a0)     current task kernel stack top (0 before first set)
#   ... fallback to trap_stack_top ...
#
# The interrupted sp stays in sp until the frame base is known, then is
# stored in the frame. x5 (t0) is clobbered by the prologue; t0 is
# caller-saved under the psABI, so this is harmless for syscalls (the only
# U-mode trap that resumes).
# ---------------------------------------------------------------------------
.globl riscv_user_trap_entry
.type riscv_user_trap_entry, @function
riscv_user_trap_entry:
    # Guard: stvec may still point here for a short window before an sret to
    # U-mode. If the trap actually came from S-mode (sstatus.SPP == 1), the
    # kernel entry must handle it: falling through would force SPP = 0 on
    # return and resume the kernel in U-mode. t0 is preserved around the test.
    addi sp, sp, -16
    sd t0, 0(sp)
    csrr t0, sstatus
    andi t0, t0, 0x100
    bnez t0, .Luser_entry_kernel_fallback
    ld t0, 0(sp)
    addi sp, sp, 16
    # Every trap from now on (kernel or user) must use the kernel entry:
    # the current stack is switched below and the kernel entry preserves
    # the ordinary S-mode behaviour.
    la t0, riscv_trap_entry
    csrw stvec, t0

    csrrw a0, sscratch, a0       # a0 = PerCpu, sscratch = user a0
    ld t0, {kernel_rsp_off}(a0)  # PerCpu.kernel_rsp
    bnez t0, 1f
    ld t0, {trap_stack_top_off}(a0) # PerCpu.trap_stack_top
1:
    addi t0, t0, -288           # t0 = frame base (t0 clobbered)
    sd sp, 8(t0)                # x2 = interrupted (user) sp
    sd x1, 0(t0)
    sd x3, 16(t0)
    sd x4, 24(t0)
    sd zero, 32(t0)             # x5: clobbered by the prologue
    sd x6, 40(t0)
    sd x7, 48(t0)
    sd x8, 56(t0)
    sd x9, 64(t0)
    sd x11, 80(t0)
    sd x12, 88(t0)
    sd x13, 96(t0)
    sd x14, 104(t0)
    sd x15, 112(t0)
    sd x16, 120(t0)
    sd x17, 128(t0)
    sd x18, 136(t0)
    sd x19, 144(t0)
    sd x20, 152(t0)
    sd x21, 160(t0)
    sd x22, 168(t0)
    sd x23, 176(t0)
    sd x24, 184(t0)
    sd x25, 192(t0)
    sd x26, 200(t0)
    sd x27, 208(t0)
    sd x28, 216(t0)
    sd x29, 224(t0)
    sd x30, 232(t0)
    sd x31, 240(t0)
    # x10 (a0): the user value was parked in sscratch. x6's slot is saved,
    # so t1 is free scratch.
    csrr t1, sscratch
    sd t1, 72(t0)
    # Restore the S-mode invariant before any Rust code runs.
    csrw sscratch, a0
    # CSRs.
    csrr t1, sstatus
    sd t1, 248(t0)
    csrr t1, sepc
    sd t1, 256(t0)
    csrr t1, scause
    sd t1, 264(t0)
    csrr t1, stval
    sd t1, 272(t0)
    # PerCpu pointer kept in the padding slot for the return path.
    sd a0, 280(t0)

    mv a0, t0
    call riscv_trap_handler

    # Return to U-mode. sp still points at the frame base: the handler is
    # ABI-conforming, and the frame fields are the resumed context.
    la t0, riscv_user_trap_entry
    csrw stvec, t0

    ld t0, 248(sp)              # saved sstatus
    li t1, -257                 # ~(1 << 8): SPP = 0 (return to U-mode)
    and t0, t0, t1
    li t1, -3                   # ~(1 << 1): SIE = 0 until sret
    and t0, t0, t1
    csrw sstatus, t0
    ld t0, 256(sp)              # sepc
    csrw sepc, t0

    ld x1, 0(sp)
    ld x3, 16(sp)
    ld x4, 24(sp)
    ld x5, 32(sp)
    ld x6, 40(sp)
    ld x7, 48(sp)
    ld x8, 56(sp)
    ld x9, 64(sp)
    ld x10, 72(sp)
    ld x11, 80(sp)
    ld x12, 88(sp)
    ld x13, 96(sp)
    ld x14, 104(sp)
    ld x15, 112(sp)
    ld x16, 120(sp)
    ld x17, 128(sp)
    ld x18, 136(sp)
    ld x19, 144(sp)
    ld x20, 152(sp)
    ld x21, 160(sp)
    ld x22, 168(sp)
    ld x23, 176(sp)
    ld x24, 184(sp)
    ld x25, 192(sp)
    ld x26, 200(sp)
    ld x27, 208(sp)
    ld x28, 216(sp)
    ld x29, 224(sp)
    ld x30, 232(sp)
    ld x31, 240(sp)
    ld sp, 8(sp)                # interrupted user sp (last)
    sret

.Luser_entry_kernel_fallback:
    # Trap came from S-mode while stvec pointed at the U entry: restore t0
    # and let the kernel entry push its frame on the current kernel stack.
    ld t0, 0(sp)
    addi sp, sp, 16
    j riscv_trap_entry
.size riscv_user_trap_entry, .-riscv_user_trap_entry
