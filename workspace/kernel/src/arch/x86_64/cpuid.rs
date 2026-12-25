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

//! CPU feature detection via CPUID instruction.
//!
//! Provides a `CpuInfo` struct populated at boot time with vendor, model,
//! feature flags, and XSAVE geometry. All subsequent queries go through
//! `host()` which returns the cached result.

use crate::sync::SpinLock;
use alloc::string::String;
use bitflags::bitflags;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

bitflags! {
    /// Logical internal bitmap.
    ///
    /// Bit positions do NOT match raw CPUID register positions: flags coming
    /// from different leaves/sub-registers are reallocated into one `u64`
    /// space (SMEP/SMAP are deliberately relocated high to avoid collisions).
    /// Only compare through the named constants : never raw bit positions.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CpuFeatures: u64 {
        //  Leaf 0x01 ECX
        const SSE3      = 1 << 0;
        const SSSE3     = 1 << 1;
        const FMA       = 1 << 2;
        const SSE4_1    = 1 << 3;
        const SSE4_2    = 1 << 4;
        const POPCNT    = 1 << 5;
        const AES_NI    = 1 << 6;
        const XSAVE     = 1 << 7;
        const OSXSAVE   = 1 << 8;
        const AVX       = 1 << 12;
        const F16C      = 1 << 9;
        const VMX       = 1 << 10;
        const X2APIC    = 1 << 11;
        //  Leaf 0x01 EDX
        const FPU       = 1 << 16;
        const TSC       = 1 << 17;
        const APIC      = 1 << 18;
        const SSE       = 1 << 19;
        const SSE2      = 1 << 20;
        const FXSR      = 1 << 21;
        //  Leaf 0x07 ECX
        const SMEP      = 1 << 57; // CPUID(7).EBX bit 7 (relocated to avoid collision)
        const SMAP      = 1 << 58; // CPUID(7).EBX bit 20 (relocated to avoid collision)
        //  Leaf 0x07 EBX
        const AVX2      = 1 << 32;
        const AVX512F   = 1 << 33;
        const AVX512BW  = 1 << 34;
        const AVX512VL  = 1 << 35;
        const SHA       = 1 << 36;
        //  Leaf 0x80000001 EDX
        const NX        = 1 << 48;
        const PAGES_1G  = 1 << 49;
        const RDTSCP    = 1 << 50;
        const LONG_MODE = 1 << 51;
        //  Leaf 0x80000001 ECX
        const SVM       = 1 << 56;
    }
}

/// XCR0 component bits.
pub const XCR0_X87: u64 = 1 << 0;
pub const XCR0_SSE: u64 = 1 << 1;
pub const XCR0_AVX: u64 = 1 << 2;
pub const XCR0_OPMASK: u64 = 1 << 5;
pub const XCR0_ZMM_HI256: u64 = 1 << 6;
pub const XCR0_HI16_ZMM: u64 = 1 << 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuVendor {
    Intel,
    Amd,
    Unknown,
}

/// Cached CPU identification and feature information.
#[derive(Debug, Clone)]
pub struct CpuInfo {
    pub vendor: CpuVendor,
    /// Raw CPUID(0) vendor string (EBX:EDX:ECX, 12 bytes, not NUL-terminated).
    /// Preserves vendors classified as [`CpuVendor::Unknown`] by
    /// [`Self::vendor_string`].
    pub vendor_id: [u8; 12],
    pub features: CpuFeatures,
    /// Bitmap of extended state components the CPU supports
    /// (CPUID.(0D,0):EDX:EAX). Capability bitmap, not a maximum value.
    pub supported_xcr0: u64,
    /// XSAVE area size (bytes) for the components enabled in XCR0 at
    /// detect() time (CPUID.(0D,0):EBX). Depends on the OS-enabled state :
    /// use [`xsave_size_for_xcr0`] for arbitrary masks.
    pub xsave_size_current: usize,
    /// XSAVE area size (bytes) required if every supported component were
    /// enabled (CPUID.(0D,0):ECX). Upper bound for synthetic XCR0 masks.
    pub xsave_size_max: usize,
    pub family: u16,
    pub model: u8,
    pub stepping: u8,
    pub model_name: [u8; 48],
    model_name_len: usize,
}

impl CpuInfo {
    /// Return the model name as a `&str`.
    pub fn model_name_str(&self) -> &str {
        let bytes = &self.model_name[..self.model_name_len];
        core::str::from_utf8(bytes).unwrap_or("Unknown")
    }

    /// Return a vendor id string (e.g. "GenuineIntel").
    pub fn vendor_string(&self) -> &'static str {
        match self.vendor {
            CpuVendor::Intel => "GenuineIntel",
            CpuVendor::Amd => "AuthenticAMD",
            CpuVendor::Unknown => "Unknown",
        }
    }
}

static HOST_CPU: SpinLock<Option<CpuInfo>> = SpinLock::new(None);
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Lock-free copy of `CpuInfo::features.contains(XSAVE)`, published by
/// `init()` before `INITIALIZED` becomes true and never cleared.
///
/// The context-switch path (`do_switch_context`, `do_restore_first_task`,
/// `normalized_xcr0`) must not acquire `HOST_CPU` with interrupts disabled, so
/// it reads this flag instead. Invariant: `INITIALIZED == true` implies this
/// flag already holds the frozen boot CPU's XSAVE capability.
static USES_XSAVE: AtomicBool = AtomicBool::new(false);
/// Lock-free copy of the host feature bitmap, published before INITIALIZED.
/// Hot paths (stac/clac, CPU extension init) must not take `HOST_CPU`.
static HOST_FEATURES: AtomicU64 = AtomicU64::new(0);

/// Lock-free cache of the host's default XCR0 mask, written once during
/// `init()`.  Used by `normalized_xcr0()` in the context-switch hot path
/// to avoid acquiring the `HOST_CPU` spinlock with interrupts disabled.
pub(crate) static HOST_DEFAULT_XCR0_CACHE: AtomicU64 = AtomicU64::new(0);

/// Cached extended-state save profile, frozen once at `init()`.
///
/// Precomputed so context-switch / task-creation code never walks CPUID
/// leaf 0x0D sub-leaves at runtime (see `xsave_size_for_xcr0`, which is
/// correct but too slow for hot paths).
#[derive(Debug, Clone, Copy)]
pub struct XsaveProfile {
    /// XCR0 mask the kernel programs (x87|SSE|AVX|AVX-512 as available).
    pub xcr0_mask: u64,
    /// Save-area size in bytes for that mask, rounded UP to a 64-byte
    /// multiple so allocators can over-allocate safely.
    pub area_size: usize,
    /// Alignment required by the save instruction: XSAVE/XRSTOR fault (#GP)
    /// on non-64-byte operands; FXSAVE/FXRSTOR only require 16 bytes, but we
    /// standardize on 64 everywhere (over-alignment is harmless).
    pub align: usize,
}

static PROFILE_XCR0: AtomicU64 = AtomicU64::new(0);
static PROFILE_AREA_SIZE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(512);

/// Return the frozen XSAVE profile. Before `init()` (or without XSAVE),
/// returns the conservative FXSAVE baseline (mask=x87|SSE, 512 bytes).
pub fn boot_xsave_profile() -> XsaveProfile {
    let mask = PROFILE_XCR0.load(Ordering::Acquire);
    let size = PROFILE_AREA_SIZE.load(Ordering::Acquire);
    XsaveProfile {
        xcr0_mask: mask,
        area_size: size,
        align: 64,
    }
}

/// Detect and cache CPU information. Must be called once at BSP boot.
pub fn init() {
    crate::e9_mark!(b'X');
    let info = detect();
    crate::e9_mark!(b'Y');
    crate::serial_println!(
        "[CPUID] {} {} (family={} model={} stepping={})",
        info.vendor_string(),
        info.model_name_str(),
        info.family,
        info.model,
        info.stepping,
    );
    crate::serial_println!(
        "[CPUID] features={:?}, supported_xcr0={:#x}, xsave_cur={} xsave_max={}",
        info.features,
        info.supported_xcr0,
        info.xsave_size_current,
        info.xsave_size_max,
    );
    // Compute the default XCR0 *before* publishing `info`, so no reader can
    // observe INITIALIZED=true with a stale/zero XCR0 cache (the previous
    // order relied on the locked fallback to paper over the window).
    let default_xcr0 = default_xcr0_for(&info);
    // Freeze the boot-time save profile: area size for the kernel's chosen
    // mask, rounded up to the 64-byte instruction-alignment granularity.
    //
    // NOTE: compute the size from the *local* `info`, not via the global
    // cache (`xsave_size_for_xcr0`/`host_uses_xsave`). Those consult
    // `INITIALIZED`, which is only published below : so during `init()` they
    // always fall back to 512 bytes even when AVX/AVX-512 is present, leaving
    // the XSAVE area too small and corrupting state on the first AVX context
    // switch.
    let profile_size = xsave_size_for_info(&info, default_xcr0).div_ceil(64) * 64;
    PROFILE_XCR0.store(default_xcr0, Ordering::Release);
    PROFILE_AREA_SIZE.store(profile_size, Ordering::Release);

    crate::e9_mark!(b'J');
    // Publish the lock-free XSAVE flag before INITIALIZED so a reader that
    // observes INITIALIZED == true also observes the correct capability.
    USES_XSAVE.store(
        info.features.contains(CpuFeatures::XSAVE),
        Ordering::Release,
    );
    HOST_FEATURES.store(info.features.bits(), Ordering::Release);
    *HOST_CPU.lock() = Some(info);
    crate::e9_mark!(b'K');
    HOST_DEFAULT_XCR0_CACHE.store(default_xcr0, Ordering::Release);
    INITIALIZED.store(true, Ordering::Release);
    crate::e9_mark!(b'i');
}

/// Return a clone of the cached host CPU info. Panics if `init()` not called.
pub fn host() -> CpuInfo {
    HOST_CPU
        .lock()
        .clone()
        .expect("cpuid::init() not called yet")
}

/// Lock-free host feature bitmap (empty before `init()`).
///
/// Safe on hot paths that run with interrupts disabled (STAC/CLAC, AP
/// startup) and must not acquire the global `HOST_CPU` spinlock.
#[inline]
pub fn features_fast() -> CpuFeatures {
    CpuFeatures::from_bits_truncate(HOST_FEATURES.load(Ordering::Acquire))
}

/// Whether the boot CPU supports XSAVE.
///
/// Lock-free: reads the flag published by `init()`. Safe to call from the
/// context-switch path, which runs with interrupts disabled and must not
/// acquire `HOST_CPU`.
pub fn host_uses_xsave() -> bool {
    INITIALIZED.load(Ordering::Acquire) && USES_XSAVE.load(Ordering::Acquire)
}

/// Detect the current CPU's full info, bypassing the BSP-only cache.
///
/// Used by per-CPU extension setup (`init_cpu_extensions`) so an AP is
/// initialised with its own CPUID capabilities rather than the BSP's.
pub(crate) fn detect_local() -> CpuInfo {
    detect()
}

/// Detect CPU features by interrogating CPUID leaves.
fn detect() -> CpuInfo {
    let cpuid = super::cpuid;
    let cpu = raw_cpuid::CpuId::new();

    crate::e9_mark!(b'D');
    //  Vendor (leaf 0): keep the raw 12-byte id, then classify.
    //
    //  `raw_cpuid` only exposes the vendor as a UTF-8 `&str`, which cannot
    //  preserve arbitrary bytes for vendors it cannot name, so leaf 0 is read
    //  directly here. Everything below decodes bits via `raw_cpuid` getters.
    let (max_leaf, ebx0, ecx0, edx0) = cpuid(0, 0);
    crate::e9_mark!(b'E');
    crate::e9_mark!(b'a');
    let mut vendor_id = [0u8; 12];
    crate::e9_mark!(b'b');
    let b = ebx0.to_le_bytes();
    vendor_id[0] = b[0];
    vendor_id[1] = b[1];
    vendor_id[2] = b[2];
    vendor_id[3] = b[3];
    crate::e9_mark!(b'c');
    let d = edx0.to_le_bytes();
    vendor_id[4] = d[0];
    vendor_id[5] = d[1];
    vendor_id[6] = d[2];
    vendor_id[7] = d[3];
    crate::e9_mark!(b'd');
    let c = ecx0.to_le_bytes();
    vendor_id[8] = c[0];
    vendor_id[9] = c[1];
    vendor_id[10] = c[2];
    vendor_id[11] = c[3];
    crate::e9_mark!(b'e');
    let vendor = match (ebx0, edx0, ecx0) {
        (0x756E_6547, 0x4965_6E69, 0x6C65_746E) => CpuVendor::Intel,
        (0x6874_7541, 0x6974_6E65, 0x444D_4163) => CpuVendor::Amd,
        _ => CpuVendor::Unknown,
    };
    crate::e9_mark!(b'f');

    let mut features = CpuFeatures::empty();
    let mut stepping = 0u8;
    let mut family_full = 0u16;
    let mut model = 0u8;

    //  Leaf 0x01: main feature bits
    crate::e9_mark!(b'1');
    let feature_info = cpu.get_feature_info();
    crate::e9_mark!(b'2');
    crate::e9_mark!(b'd');
    crate::e9_mark!(b'f');
    crate::e9_mark!(b'e');
    if let Some(fi) = feature_info {
        stepping = fi.stepping_id();
        let base_family = fi.base_family_id();
        family_full = base_family as u16;
        model = fi.base_model_id();
        if base_family == 6 || base_family == 15 {
            model |= fi.extended_model_id() << 4;
        }
        if base_family == 15 {
            family_full += fi.extended_family_id() as u16;
        }

        if fi.has_sse3() {
            features |= CpuFeatures::SSE3;
        }
        if fi.has_ssse3() {
            features |= CpuFeatures::SSSE3;
        }
        if fi.has_fma() {
            features |= CpuFeatures::FMA;
        }
        if fi.has_sse41() {
            features |= CpuFeatures::SSE4_1;
        }
        if fi.has_sse42() {
            features |= CpuFeatures::SSE4_2;
        }
        if fi.has_popcnt() {
            features |= CpuFeatures::POPCNT;
        }
        if fi.has_aesni() {
            features |= CpuFeatures::AES_NI;
        }
        if fi.has_xsave() {
            features |= CpuFeatures::XSAVE;
        }
        if fi.has_oxsave() {
            features |= CpuFeatures::OSXSAVE;
        }
        if fi.has_avx() {
            features |= CpuFeatures::AVX;
        }
        if fi.has_x2apic() {
            features |= CpuFeatures::X2APIC;
        }
        if fi.has_f16c() {
            features |= CpuFeatures::F16C;
        }
        if fi.has_vmx() {
            features |= CpuFeatures::VMX;
        }

        if fi.has_fpu() {
            features |= CpuFeatures::FPU;
        }
        if fi.has_tsc() {
            features |= CpuFeatures::TSC;
        }
        if fi.has_apic() {
            features |= CpuFeatures::APIC;
        }
        if fi.has_fxsave_fxstor() {
            features |= CpuFeatures::FXSR;
        }
        if fi.has_sse() {
            features |= CpuFeatures::SSE;
        }
        if fi.has_sse2() {
            features |= CpuFeatures::SSE2;
        }
    }

    //  Leaf 0x07: extended features
    crate::e9_mark!(b'3');
    if let Some(ef) = cpu.get_extended_feature_info() {
        crate::e9_mark!(b'5');
        if ef.has_avx2() {
            features |= CpuFeatures::AVX2;
        }
        if ef.has_avx512f() {
            features |= CpuFeatures::AVX512F;
        }
        if ef.has_sha() {
            features |= CpuFeatures::SHA;
        }
        if ef.has_avx512bw() {
            features |= CpuFeatures::AVX512BW;
        }
        if ef.has_avx512vl() {
            features |= CpuFeatures::AVX512VL;
        }
        // SMEP (EBX bit 7): Supervisor Mode Execution Prevention
        if ef.has_smep() {
            features |= CpuFeatures::SMEP;
        }
        // SMAP (EBX bit 20): Supervisor Mode Access Prevention
        if ef.has_smap() {
            features |= CpuFeatures::SMAP;
        }
    }

    //  Leaf 0x0D: XSAVE geometry
    //
    // CPUID.(0D,0):EDX:EAX = bitmap of components supported by the CPU
    // (XCR0 candidates). EBX = size of the save area for the components
    // currently enabled in XCR0 (OS-chosen, not a constant). ECX = size if
    // every supported component were enabled : the correct upper bound for
    // synthetic masks. Supervisor states (managed via IA32_XSS, not XCR0)
    // are filtered out so `supported_xcr0` stays a true XCR0 bitmap.
    crate::e9_mark!(b'F');
    let mut supported_xcr0 = XCR0_X87 | XCR0_SSE;
    let mut xsave_size_current = 512usize;
    let mut xsave_size_max = 512usize;
    crate::e9_mark!(b'G');
    let xsave_check = features.contains(CpuFeatures::XSAVE);
    crate::e9_mark!(b'g');
    let leaf0d_check = max_leaf >= 0x0D;
    crate::e9_mark!(b'h');
    if xsave_check && leaf0d_check {
        crate::e9_mark!(b'H');
        // `raw_cpuid` exposes only the EAX half of the XCR0 bitmap, so the
        // 64-bit EDX:EAX value is read raw to keep `supported_xcr0` intact.
        // The area sizes come from the getter.
        let (eax_d, _ebx_d, _ecx_d, edx_d) = cpuid(0x0D, 0);
        crate::e9_mark!(b'I');
        supported_xcr0 = ((edx_d as u64) << 32) | eax_d as u64;
        if let Some(es) = cpu.get_extended_state_info() {
            xsave_size_current = es.xsave_area_size_enabled_features() as usize;
            xsave_size_max = es.xsave_area_size_supported_features() as usize;
        }
    } else {
        crate::e9_mark!(b'H');
    }

    //  Leaf 0x80000001: extended features (AMD-V, NX, 1G pages)
    crate::e9_mark!(b'J');
    let (max_ext, _, _, _) = cpuid(0x8000_0000, 0);
    crate::e9_mark!(b'K');
    if let Some(ext) = cpu.get_extended_processor_and_feature_identifiers() {
        if ext.has_execute_disable() {
            features |= CpuFeatures::NX;
        }
        if ext.has_1gib_pages() {
            features |= CpuFeatures::PAGES_1G;
        }
        if ext.has_rdtscp() {
            features |= CpuFeatures::RDTSCP;
        }
        if ext.has_64bit_mode() {
            features |= CpuFeatures::LONG_MODE;
        }
        if ext.has_svm() {
            features |= CpuFeatures::SVM;
        }
    }
    crate::e9_mark!(b'L');

    //  Leaves 0x80000002-0x80000004: brand string
    let mut model_name = [0u8; 48];
    let mut model_name_len = 0usize;
    if max_ext >= 0x8000_0004 {
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let (a, b, c, d) = cpuid(leaf, 0);
            let offset = i * 16;
            let ab = a.to_le_bytes();
            model_name[offset] = ab[0];
            model_name[offset + 1] = ab[1];
            model_name[offset + 2] = ab[2];
            model_name[offset + 3] = ab[3];
            let bb = b.to_le_bytes();
            model_name[offset + 4] = bb[0];
            model_name[offset + 5] = bb[1];
            model_name[offset + 6] = bb[2];
            model_name[offset + 7] = bb[3];
            let cb = c.to_le_bytes();
            model_name[offset + 8] = cb[0];
            model_name[offset + 9] = cb[1];
            model_name[offset + 10] = cb[2];
            model_name[offset + 11] = cb[3];
            let db = d.to_le_bytes();
            model_name[offset + 12] = db[0];
            model_name[offset + 13] = db[1];
            model_name[offset + 14] = db[2];
            model_name[offset + 15] = db[3];
        }
        model_name_len = model_name
            .iter()
            .rposition(|&b| b != 0 && b != b' ')
            .map_or(0, |p| p + 1);
    }

    CpuInfo {
        vendor,
        vendor_id,
        features,
        supported_xcr0,
        xsave_size_current,
        xsave_size_max,
        family: family_full,
        model,
        stepping,
        model_name,
        model_name_len,
    }
}

/// Pure helper: the XCR0 mask this kernel would enable for `info`
/// (x87 + SSE always, plus AVX / AVX-512 states when the CPU announces
/// them AND the hardware supports the required XCR0 bits).
/// Shared by `init()` (pre-lock computation) and `host()`.
pub(crate) fn default_xcr0_for(info: &CpuInfo) -> u64 {
    const SSE_BASE: u64 = XCR0_X87 | XCR0_SSE;
    const AVX_STATE: u64 = SSE_BASE | XCR0_AVX;
    const AVX512_STATE: u64 = AVX_STATE | XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;

    if !info.features.contains(CpuFeatures::XSAVE) {
        return SSE_BASE;
    }

    let available = info.supported_xcr0;
    let mut wanted = SSE_BASE;

    if info.features.contains(CpuFeatures::AVX) && (available & AVX_STATE) == AVX_STATE {
        wanted = AVX_STATE;
    }

    if info.features.contains(CpuFeatures::AVX512F) && (available & AVX512_STATE) == AVX512_STATE {
        wanted = AVX512_STATE;
    }

    wanted
}

impl CpuInfo {
    /// Whether AVX may actually be executed: the hardware announces it AND
    /// the kernel enabled the required states (CR4.OSXSAVE via XSAVE +
    /// XCR0 bits 0|1|2). Never gate code paths on `features.contains(AVX)`
    /// alone : that only reflects CPUID, not what the OS programmed.
    pub fn avx_usable(&self) -> bool {
        const REQUIRED: u64 = XCR0_X87 | XCR0_SSE | XCR0_AVX;
        self.features
            .contains(CpuFeatures::AVX | CpuFeatures::XSAVE | CpuFeatures::OSXSAVE)
            && (self.supported_xcr0 & REQUIRED) == REQUIRED
            && crate::arch::x86_64::cpuid_osxsave_enabled()
            && host_default_xcr0() & XCR0_AVX != 0
    }

    /// Whether AVX-512 may actually be executed: hardware support plus all
    /// required XCR0 states enabled (opmask, ZMM_Hi256, HI16_ZMM on top of
    /// x87/SSE/AVX). See `avx_usable`.
    pub fn avx512_usable(&self) -> bool {
        const REQUIRED: u64 =
            XCR0_X87 | XCR0_SSE | XCR0_AVX | XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;
        self.features.contains(
            CpuFeatures::AVX512F | CpuFeatures::AVX | CpuFeatures::XSAVE | CpuFeatures::OSXSAVE,
        ) && (self.supported_xcr0 & REQUIRED) == REQUIRED
            && crate::arch::x86_64::cpuid_osxsave_enabled()
            && host_default_xcr0() & REQUIRED == REQUIRED
    }
}

/// Compute the XCR0 mask for a given set of allowed features,
/// clamped to what the host actually supports.
///
/// NOTE: currently the host default mask is returned regardless of
/// `features` (the kernel enables x87+SSE+AVX(+512) as one global profile).
/// Kept as an API seam for per-feature XCR0 profiles.
pub fn xcr0_for_features(_features: CpuFeatures) -> u64 {
    let h = host();
    default_xcr0_for(&h)
}

/// Compute the XSAVE area size needed for a given XCR0 mask directly from a
/// `CpuInfo`, without consulting the global cache (`host_uses_xsave`/`host`).
/// This is what `init()` must use, because the cache is not yet published when
/// `init()` runs : otherwise AVX/AVX-512 would be given a 512-byte area.
fn xsave_size_for_info(info: &CpuInfo, xcr0: u64) -> usize {
    if !info.features.contains(CpuFeatures::XSAVE) {
        return 512;
    }
    // Clamp to what the CPU actually supports; ignore unknown bits.
    let xcr0 = xcr0 & info.supported_xcr0;
    if xcr0 == info.supported_xcr0 {
        // Fast path: requesting all components : use the ECX upper-bound.
        return info.xsave_size_max.max(576);
    }
    xsave_area_size(xcr0, info.xsave_size_max)
}

/// Walk CPUID leaf 0x0D for the components in `xcr0` (skipping supervisor
/// states managed via IA32_XSS) and return the save-area size, clamped to
/// `max_bytes` and floored at 576 (legacy area + XSAVE header).
fn xsave_area_size(xcr0: u64, max_bytes: usize) -> usize {
    let mut size = 576usize;
    if let Some(es) = raw_cpuid::CpuId::new().get_extended_state_info() {
        for st in es.iter() {
            if xcr0 & (1u64 << st.subleaf) == 0 || !st.is_in_xcr0() {
                continue;
            }
            let comp_size = st.size() as usize;
            if comp_size != 0 {
                size = size.max((st.offset() as usize).saturating_add(comp_size));
            }
        }
    }
    size.min(max_bytes).max(576)
}

/// Compute the XSAVE area size needed for a given XCR0 mask.
/// Falls back to 512 (FXSAVE) if XSAVE is not supported.
pub fn xsave_size_for_xcr0(xcr0: u64) -> usize {
    if !host_uses_xsave() {
        return 512;
    }
    let h = host();
    if xcr0 == h.supported_xcr0 {
        return h.xsave_size_max;
    }

    // Enumerate each enabled XCR0 component via CPUID leaf 0xD sub-leaves.
    // The total save area is max(offset + size) across all enabled components.
    // NOTE: this walks CPUID per component : do not call from context-switch
    // or task-creation hot paths; precompute profiles instead.
    // The ceiling is xsave_size_max (CPUID.0D.0:ECX), valid for any mask;
    // EBX would only be valid for the XCR0 currently programmed.
    xsave_area_size(xcr0, h.xsave_size_max)
}

/// Return the host's default XCR0 mask from the lock-free cache, falling back
/// to the locked query before `init()` is complete.
#[inline]
pub fn host_default_xcr0_fast() -> u64 {
    let cached = HOST_DEFAULT_XCR0_CACHE.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    host_default_xcr0()
}

/// Read the TSC frequency from CPUID leaf 0x15 (Time Stamp Counter and Core
/// Crystal Clock Information). Returns kHz, or `None` if the leaf is absent or
/// the core-crystal ratio is not enumerated.
///
/// This is the preferred method on Intel/AMD CPUs that support invariant TSC.
/// Linux uses this as its primary TSC calibration source.
pub fn tsc_frequency_khz() -> Option<u64> {
    // `tsc_frequency()` is in Hz; the public API reports kHz.
    raw_cpuid::CpuId::new()
        .get_tsc_info()?
        .tsc_frequency()?
        .checked_div(1_000)
}

/// Return the host's default XCR0 mask (all supported features).
/// Safe to call before `init()` : returns `XCR0_X87 | XCR0_SSE` if not yet initialized.
pub fn host_default_xcr0() -> u64 {
    if INITIALIZED.load(Ordering::Acquire) {
        HOST_CPU
            .lock()
            .as_ref()
            .map_or(XCR0_X87 | XCR0_SSE, default_xcr0_for)
    } else {
        XCR0_X87 | XCR0_SSE
    }
}

/// Build a Linux-style `flags` string from CPU features.
pub fn features_to_flags_string(f: CpuFeatures) -> String {
    let mut flags = String::new();
    let table: &[(CpuFeatures, &str)] = &[
        (CpuFeatures::FPU, "fpu"),
        (CpuFeatures::TSC, "tsc"),
        (CpuFeatures::APIC, "apic"),
        (CpuFeatures::FXSR, "fxsr"),
        (CpuFeatures::SSE, "sse"),
        (CpuFeatures::SSE2, "sse2"),
        (CpuFeatures::SSE3, "sse3"),
        (CpuFeatures::SSSE3, "ssse3"),
        (CpuFeatures::SSE4_1, "sse4_1"),
        (CpuFeatures::SSE4_2, "sse4_2"),
        (CpuFeatures::POPCNT, "popcnt"),
        (CpuFeatures::AES_NI, "aes"),
        (CpuFeatures::XSAVE, "xsave"),
        (CpuFeatures::OSXSAVE, "osxsave"),
        (CpuFeatures::AVX, "avx"),
        (CpuFeatures::F16C, "f16c"),
        (CpuFeatures::FMA, "fma"),
        (CpuFeatures::AVX2, "avx2"),
        (CpuFeatures::AVX512F, "avx512f"),
        (CpuFeatures::AVX512BW, "avx512bw"),
        (CpuFeatures::AVX512VL, "avx512vl"),
        (CpuFeatures::SHA, "sha_ni"),
        (CpuFeatures::X2APIC, "x2apic"),
        (CpuFeatures::NX, "nx"),
        (CpuFeatures::PAGES_1G, "pdpe1gb"),
        (CpuFeatures::RDTSCP, "rdtscp"),
        (CpuFeatures::LONG_MODE, "lm"),
        (CpuFeatures::VMX, "vmx"),
        (CpuFeatures::SVM, "svm"),
        (CpuFeatures::SMEP, "smep"),
        (CpuFeatures::SMAP, "smap"),
    ];
    for &(feat, name) in table {
        if f.contains(feat) {
            if !flags.is_empty() {
                flags.push(' ');
            }
            flags.push_str(name);
        }
    }
    flags
}
