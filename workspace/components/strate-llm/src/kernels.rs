/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */

//! AVX2/FMA compute kernels.
//!
//! The hot loops are plain `global_asm!` functions called through the SysV
//! integer ABI: only pointers and counts cross the boundary, never a float.
//! That sidesteps the soft-float ABI of `x86_64-unknown-none` entirely (no
//! `#[target_feature]` needed) while the kernel's per-task XSAVE keeps the
//! YMM state safe across context switches.
//!
//! Every vector routine works on whole blocks of 8 `f32` (`n8` blocks);
//! callers finish the `n % 8` tail in Rust. All loads are unaligned-safe.

use core::sync::atomic::{AtomicBool, Ordering};

core::arch::global_asm!(
    r#"
.pushsection .text.s9llm_kernels,"ax",@progbits

# u32 s9llm_cpu_avx2_fma(void)
# 1 when AVX2 + FMA are present AND enabled by the OS (OSXSAVE, XCR0[2:1]).
.balign 16
.global s9llm_cpu_avx2_fma
s9llm_cpu_avx2_fma:
    push rbx
    xor eax, eax
    cpuid
    cmp eax, 7
    jb 9f
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18001000          # FMA(12) | OSXSAVE(27) | AVX(28)
    cmp ecx, 0x18001000
    jne 9f
    xor ecx, ecx
    xgetbv                       # XCR0: the OS must save XMM and YMM
    and eax, 6
    cmp eax, 6
    jne 9f
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, 0x20               # AVX2
    jz 9f
    mov eax, 1
    pop rbx
    ret
9:
    xor eax, eax
    pop rbx
    ret

# void s9llm_dot4(const float *rows[4], const float *x, size_t n8, float out[4])
# out[r] = sum(rows[r][i] * x[i]), i < 8*n8. Unrolled x2: 8 independent FMA
# chains hide the FMA latency; each x block is loaded once for four rows.
.balign 16
.global s9llm_dot4
s9llm_dot4:
    mov r8,  qword ptr [rdi]
    mov r9,  qword ptr [rdi + 8]
    mov r10, qword ptr [rdi + 16]
    mov r11, qword ptr [rdi + 24]
    vxorps ymm0, ymm0, ymm0
    vxorps ymm1, ymm1, ymm1
    vxorps ymm2, ymm2, ymm2
    vxorps ymm3, ymm3, ymm3
    vxorps ymm4, ymm4, ymm4
    vxorps ymm5, ymm5, ymm5
    vxorps ymm6, ymm6, ymm6
    vxorps ymm7, ymm7, ymm7
    xor eax, eax
    mov rdi, rdx
    shr rdi, 1
    jz 3f
1:
    prefetcht0 [r8 + rax + 512]
    prefetcht0 [r9 + rax + 512]
    prefetcht0 [r10 + rax + 512]
    prefetcht0 [r11 + rax + 512]
    vmovups ymm8, ymmword ptr [rsi + rax]
    vmovups ymm9, ymmword ptr [rsi + rax + 32]
    vfmadd231ps ymm0, ymm8, ymmword ptr [r8 + rax]
    vfmadd231ps ymm4, ymm9, ymmword ptr [r8 + rax + 32]
    vfmadd231ps ymm1, ymm8, ymmword ptr [r9 + rax]
    vfmadd231ps ymm5, ymm9, ymmword ptr [r9 + rax + 32]
    vfmadd231ps ymm2, ymm8, ymmword ptr [r10 + rax]
    vfmadd231ps ymm6, ymm9, ymmword ptr [r10 + rax + 32]
    vfmadd231ps ymm3, ymm8, ymmword ptr [r11 + rax]
    vfmadd231ps ymm7, ymm9, ymmword ptr [r11 + rax + 32]
    add rax, 64
    dec rdi
    jnz 1b
3:
    test rdx, 1
    jz 4f
    vmovups ymm8, ymmword ptr [rsi + rax]
    vfmadd231ps ymm0, ymm8, ymmword ptr [r8 + rax]
    vfmadd231ps ymm1, ymm8, ymmword ptr [r9 + rax]
    vfmadd231ps ymm2, ymm8, ymmword ptr [r10 + rax]
    vfmadd231ps ymm3, ymm8, ymmword ptr [r11 + rax]
4:
    vaddps ymm0, ymm0, ymm4
    vaddps ymm1, ymm1, ymm5
    vaddps ymm2, ymm2, ymm6
    vaddps ymm3, ymm3, ymm7
    # Per 128-bit lane: [a01 a23 b01 b23], [c01 c23 d01 d23], then
    # [a0123 b0123 c0123 d0123]; finally add the two lanes.
    vhaddps ymm0, ymm0, ymm1
    vhaddps ymm2, ymm2, ymm3
    vhaddps ymm0, ymm0, ymm2
    vextractf128 xmm1, ymm0, 1
    vaddps xmm0, xmm0, xmm1
    vmovups xmmword ptr [rcx], xmm0
    vzeroupper
    ret

# void s9llm_dot(const float *a, const float *b, size_t n8, float *out)
.balign 16
.global s9llm_dot
s9llm_dot:
    vxorps ymm0, ymm0, ymm0
    vxorps ymm1, ymm1, ymm1
    xor eax, eax
    mov r8, rdx
    shr r8, 1
    jz 3f
1:
    vmovups ymm2, ymmword ptr [rdi + rax]
    vmovups ymm3, ymmword ptr [rdi + rax + 32]
    vfmadd231ps ymm0, ymm2, ymmword ptr [rsi + rax]
    vfmadd231ps ymm1, ymm3, ymmword ptr [rsi + rax + 32]
    add rax, 64
    dec r8
    jnz 1b
3:
    test rdx, 1
    jz 4f
    vmovups ymm2, ymmword ptr [rdi + rax]
    vfmadd231ps ymm0, ymm2, ymmword ptr [rsi + rax]
4:
    vaddps ymm0, ymm0, ymm1
    vextractf128 xmm1, ymm0, 1
    vaddps xmm0, xmm0, xmm1
    vhaddps xmm0, xmm0, xmm0
    vhaddps xmm0, xmm0, xmm0
    vmovss dword ptr [rcx], xmm0
    vzeroupper
    ret

# void s9llm_axpy(float *y, const float *a, const float *x, size_t n8)
# y += (*a) * x
.balign 16
.global s9llm_axpy
s9llm_axpy:
    test rcx, rcx
    jz 2f
    vbroadcastss ymm1, dword ptr [rsi]
    xor eax, eax
1:
    vmovups ymm0, ymmword ptr [rdi + rax]
    vfmadd231ps ymm0, ymm1, ymmword ptr [rdx + rax]
    vmovups ymmword ptr [rdi + rax], ymm0
    add rax, 32
    dec rcx
    jnz 1b
    vzeroupper
2:
    ret

# void s9llm_scale_mul(float *out, const float *x, const float *w,
#                      const float *s, size_t n8)
# out = w * ((*s) * x)      (RMSNorm apply)
.balign 16
.global s9llm_scale_mul
s9llm_scale_mul:
    test r8, r8
    jz 2f
    vbroadcastss ymm2, dword ptr [rcx]
    xor eax, eax
1:
    vmulps ymm0, ymm2, ymmword ptr [rsi + rax]
    vmulps ymm0, ymm0, ymmword ptr [rdx + rax]
    vmovups ymmword ptr [rdi + rax], ymm0
    add rax, 32
    dec r8
    jnz 1b
    vzeroupper
2:
    ret

# void s9llm_add(float *y, const float *x, size_t n8)       y += x
.balign 16
.global s9llm_add
s9llm_add:
    test rdx, rdx
    jz 2f
    xor eax, eax
1:
    vmovups ymm0, ymmword ptr [rdi + rax]
    vaddps ymm0, ymm0, ymmword ptr [rsi + rax]
    vmovups ymmword ptr [rdi + rax], ymm0
    add rax, 32
    dec rdx
    jnz 1b
    vzeroupper
2:
    ret

# void s9llm_mul(float *y, const float *x, size_t n8)       y *= x
.balign 16
.global s9llm_mul
s9llm_mul:
    test rdx, rdx
    jz 2f
    xor eax, eax
1:
    vmovups ymm0, ymmword ptr [rdi + rax]
    vmulps ymm0, ymm0, ymmword ptr [rsi + rax]
    vmovups ymmword ptr [rdi + rax], ymm0
    add rax, 32
    dec rdx
    jnz 1b
    vzeroupper
2:
    ret

# void s9llm_scale(float *y, const float *s, size_t n8)     y *= *s
.balign 16
.global s9llm_scale
s9llm_scale:
    test rdx, rdx
    jz 2f
    vbroadcastss ymm1, dword ptr [rsi]
    xor eax, eax
1:
    vmulps ymm0, ymm1, ymmword ptr [rdi + rax]
    vmovups ymmword ptr [rdi + rax], ymm0
    add rax, 32
    dec rdx
    jnz 1b
    vzeroupper
2:
    ret

.popsection
"#
);

unsafe extern "C" {
    fn s9llm_cpu_avx2_fma() -> u32;
    fn s9llm_dot4(rows: *const *const f32, x: *const f32, n8: usize, out: *mut f32);
    fn s9llm_dot(a: *const f32, b: *const f32, n8: usize, out: *mut f32);
    fn s9llm_axpy(y: *mut f32, a: *const f32, x: *const f32, n8: usize);
    fn s9llm_scale_mul(out: *mut f32, x: *const f32, w: *const f32, s: *const f32, n8: usize);
    fn s9llm_add(y: *mut f32, x: *const f32, n8: usize);
    fn s9llm_mul(y: *mut f32, x: *const f32, n8: usize);
    fn s9llm_scale(y: *mut f32, s: *const f32, n8: usize);
}

static AVX2: AtomicBool = AtomicBool::new(false);

/// Probe the CPU once. Returns whether the AVX2/FMA path is active.
pub fn init() -> bool {
    let ok = unsafe { s9llm_cpu_avx2_fma() } != 0;
    AVX2.store(ok, Ordering::Relaxed);
    ok
}

#[inline]
fn avx2() -> bool {
    AVX2.load(Ordering::Relaxed)
}

/// `out[r] = W[r] · x` for `d` rows of length `n` (row-major `w`).
///
/// # Safety
/// `w` holds `d*n` floats, `x` holds `n`, `out` holds `d`.
pub unsafe fn matvec(out: *mut f32, w: *const f32, x: *const f32, n: usize, d: usize) {
    unsafe {
        if !avx2() {
            for r in 0..d {
                *out.add(r) = dot_scalar(w.add(r * n), x, n);
            }
            return;
        }
        let n8 = n / 8;
        let body = n8 * 8;
        let mut r = 0;
        let mut tmp = [0f32; 4];
        while r < d {
            // Clamp the four row pointers to valid rows; extra lanes are
            // recomputed copies of the last row and simply discarded.
            let rows = [
                w.add(r * n),
                w.add((r + 1).min(d - 1) * n),
                w.add((r + 2).min(d - 1) * n),
                w.add((r + 3).min(d - 1) * n),
            ];
            s9llm_dot4(rows.as_ptr(), x, n8, tmp.as_mut_ptr());
            let lanes = (d - r).min(4);
            for l in 0..lanes {
                let mut v = tmp[l];
                if body < n {
                    v += dot_scalar(rows[l].add(body), x.add(body), n - body);
                }
                *out.add(r + l) = v;
            }
            r += 4;
        }
    }
}

unsafe fn dot_scalar(a: *const f32, b: *const f32, n: usize) -> f32 {
    let mut s = 0.0f32;
    for i in 0..n {
        unsafe { s += *a.add(i) * *b.add(i) };
    }
    s
}

pub fn dot(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let n8 = n / 8;
    let mut s = 0.0f32;
    if avx2() && n8 != 0 {
        unsafe { s9llm_dot(a.as_ptr(), b.as_ptr(), n8, &mut s) };
    } else {
        return unsafe { dot_scalar(a.as_ptr(), b.as_ptr(), n) };
    }
    for i in n8 * 8..n {
        s += a[i] * b[i];
    }
    s
}

/// `y += a * x`
pub fn axpy(y: &mut [f32], a: f32, x: &[f32]) {
    let n = y.len().min(x.len());
    let mut done = 0;
    if avx2() {
        let n8 = n / 8;
        unsafe { s9llm_axpy(y.as_mut_ptr(), &a, x.as_ptr(), n8) };
        done = n8 * 8;
    }
    for i in done..n {
        y[i] += a * x[i];
    }
}

/// `y += x`
pub fn add(y: &mut [f32], x: &[f32]) {
    let n = y.len().min(x.len());
    let mut done = 0;
    if avx2() {
        let n8 = n / 8;
        unsafe { s9llm_add(y.as_mut_ptr(), x.as_ptr(), n8) };
        done = n8 * 8;
    }
    for i in done..n {
        y[i] += x[i];
    }
}

/// `y *= x`
pub fn mul(y: &mut [f32], x: &[f32]) {
    let n = y.len().min(x.len());
    let mut done = 0;
    if avx2() {
        let n8 = n / 8;
        unsafe { s9llm_mul(y.as_mut_ptr(), x.as_ptr(), n8) };
        done = n8 * 8;
    }
    for i in done..n {
        y[i] *= x[i];
    }
}

/// `y *= s`
pub fn scale(y: &mut [f32], s: f32) {
    let n = y.len();
    let mut done = 0;
    if avx2() {
        let n8 = n / 8;
        unsafe { s9llm_scale(y.as_mut_ptr(), &s, n8) };
        done = n8 * 8;
    }
    for v in &mut y[done..] {
        *v *= s;
    }
}

/// RMSNorm: `out = w * x / sqrt(mean(x²) + 1e-5)`. `out` may alias `x`
/// element-wise (same index read before write), so pass raw pointers.
///
/// # Safety
/// All three buffers hold `n` floats.
pub unsafe fn rmsnorm(out: *mut f32, x: *const f32, w: *const f32, n: usize) {
    unsafe {
        let xs = core::slice::from_raw_parts(x, n);
        let ss = dot(xs, xs) / n as f32 + 1e-5;
        let s = 1.0 / crate::math::sqrtf(ss);
        let mut done = 0;
        if avx2() {
            let n8 = n / 8;
            s9llm_scale_mul(out, x, w, &s, n8);
            done = n8 * 8;
        }
        for i in done..n {
            *out.add(i) = *w.add(i) * (s * *x.add(i));
        }
    }
}
