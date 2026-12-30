# Minimal ET_REL kernel module used by the selftest build.
# init() resolves `expected` through an R_X86_64_64 relocation, reads it and
# returns 0 iff the relocated data matches the expected magic value.
    .text
    .globl init
    .type init, @function
init:
    movabs $expected, %rax
    mov (%rax), %rax
    movabs $0x1122334455667788, %rcx
    cmp %rcx, %rax
    sete %al
    movzbl %al, %eax
    xor $1, %eax
    ret
    .size init, .-init

    .data
    .globl expected
    .type expected, @object
    .size expected, 8
expected:
    .quad 0x1122334455667788
