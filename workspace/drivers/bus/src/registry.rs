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

//! Bus driver registry : discovers and instantiates all known bus drivers.
//!
//! Each driver implements the `BusDriver` trait and declares one or more
//! DeviceTree-compatible strings.  The registry attempts to initialise every
//! driver; those that succeed are made available through the `/bus/` VFS
//! scheme under their own name (e.g. `/bus/simple-pm-bus/status`).
//!
//! On systems that lack DeviceTree (e.g. x86) only generic drivers such as
//! `SimplePmBus` are expected to succeed.  On ARM / embedded platforms the
//! SoC-specific drivers will match their corresponding hardware blocks.
use alloc::{boxed::Box, string::String, vec::Vec};
use strat9_syscall::call;

use crate::{
    BusDriver,
    arm_cci::ArmCci,
    arm_integrator_lm::ArmIntegratorLm,
    brcmstb_gisb::{BCM7038_OFFSETS, BrcmstbGisb},
    bt1_apb::Bt1Apb,
    bt1_axi::Bt1Axi,
    da8xx_mstpri::Da8xxMstpri,
    hisi_lpc::HisiLpc,
    imx_aipstz::{IMX8MP_DEFAULT_CFG, ImxAipstz},
    imx_weim::{IMX1_WEIM, ImxWeim},
    intel_ixp4xx_eb::IntelIxp4xxEb,
    mips_cdmm::MipsCdmm,
    moxtet::Moxtet,
    mvebu_mbus::MvebuMbus,
    omap_l3_noc::OmapL3Noc,
    omap_l3_smx::OmapL3Smx,
    omap_ocp2scp::OmapOcp2Scp,
    qcom_ebi2::QcomEbi2,
    qcom_ssc_block_bus::QcomSscBlockBus,
    simple_pm_bus::SimplePmBus,
    stm32_etzpc::Stm32Etzpc,
    stm32_rifsc::Stm32Rifsc,
    sun50i_de2::Sun50iDe2,
    sunxi_rsb::SunxiRsb,
    tegra_aconnect::TegraAconnect,
    tegra_gmi::TegraGmi,
    ti_pwmss::TiPwmss,
    ti_sysc::{REGBITS_OMAP4, TiSysc},
    ts_nbus::TsNbus,
    uniphier_system_bus::UniphierSystemBus,
    vexpress_config::VexpressConfig,
};

/// Platform MMIO base for a driver, when known.
///
/// The bus crate has no DeviceTree / ACPI parser yet, so no hardware base is
/// known at this point.  Drivers that require one are skipped (see
/// `try_init`) instead of being initialised at address 0, which used to panic
/// inside `MmioRegion` and kill the whole `/bus` server at boot.
///
/// When a DT/ACPI source is added, return the matching `reg` base here.
fn platform_base_for(_name: &str) -> Option<usize> {
    None
}

/// Try to probe and init a driver; log and return `(name, driver)` on success.
fn try_init<D: BusDriver + 'static>(
    name: &str,
    mut driver: D,
) -> Option<(String, Box<dyn BusDriver>)> {
    // Every driver except the software-only generic bus is a SoC/devicetree
    // bus that needs a platform-provided MMIO base, but `init_all()` has none
    // (it always passes 0). On x86_64 there is no such hardware: initialising
    // them touches MMIO at base 0, trips the `MmioRegion` assertion and kills
    // the whole strate, taking `/bus`, `/srv/strate-bus/default` and every
    // silo that requires them (e.g. the network stack) down with it.
    if cfg!(target_arch = "x86_64") && name != "simple-pm-bus" {
        return None;
    }
    if !driver.probe() {
        let msg = alloc::format!("[bus] {}: probe failed (no hardware detected)\n", name);
        let _ = call::debug_log(msg.as_bytes());
        return None;
    }
    let base = if driver.needs_platform_base() {
        match platform_base_for(name) {
            Some(base) => base,
            None => {
                let msg = alloc::format!(
                    "[bus] {}: skipped (no platform MMIO base known)\n",
                    name
                );
                let _ = call::debug_log(msg.as_bytes());
                return None;
            }
        }
    } else {
        0
    };
    match driver.init(base) {
        Ok(()) => {
            let msg = alloc::format!("[bus] {}: init OK\n", name);
            let _ = call::debug_log(msg.as_bytes());
            Some((String::from(name), Box::new(driver)))
        }
        Err(e) => {
            let msg = alloc::format!("[bus] {}: init skipped ({:?})\n", name, e);
            let _ = call::debug_log(msg.as_bytes());
            None
        }
    }
}

/// Initialise all known bus drivers and return the ones that succeeded.
///
/// Call this once at startup, then pass the result to `BusSchemeServer::new()`.
pub fn init_all() -> Vec<(String, Box<dyn BusDriver>)> {
    let mut entries = Vec::new();

    // ===  Generic / fallback =================================================
    entries.extend(try_init("simple-pm-bus", SimplePmBus::new()));
    entries.extend(try_init("vexpress-config", VexpressConfig::new()));

    // ===  ARM / CoreLink =================================================
    entries.extend(try_init("arm-cci", ArmCci::new()));
    entries.extend(try_init("arm-integrator-lm", ArmIntegratorLm::new()));

    // ===  Broadcom STB ===================================================
    entries.extend(try_init("brcmstb-gisb", BrcmstbGisb::new(BCM7038_OFFSETS)));

    // ===  Baikal-T1 ======================================================
    entries.extend(try_init("bt1-apb", Bt1Apb::new()));
    entries.extend(try_init("bt1-axi", Bt1Axi::new()));

    // ===  Texas Instruments ==============================================
    entries.extend(try_init("da8xx-mstpri", Da8xxMstpri::new()));
    entries.extend(try_init("omap-l3-noc", OmapL3Noc::new()));
    entries.extend(try_init("omap-l3-smx", OmapL3Smx::new()));
    entries.extend(try_init("omap-ocp2scp", OmapOcp2Scp::new()));
    entries.extend(try_init("ti-pwmss", TiPwmss::new()));
    entries.extend(try_init("ti-sysc", TiSysc::new(&REGBITS_OMAP4)));

    // ===  HiSilicon ======================================================
    entries.extend(try_init("hisi-lpc", HisiLpc::new()));

    // ===  NXP i.MX =======================================================
    entries.extend(try_init("imx-aipstz", ImxAipstz::new(IMX8MP_DEFAULT_CFG)));
    entries.extend(try_init("imx-weim", ImxWeim::new(IMX1_WEIM)));

    // ===  Intel IXP4xx ===================================================
    entries.extend(try_init("intel-ixp4xx-eb", IntelIxp4xxEb::new()));

    // ===  MIPS ===========================================================

    entries.extend(try_init("mips-cdmm", MipsCdmm::new()));

    // ===  CZ.NIC Turris / Moxtet ========================================
    entries.extend(try_init("moxtet", Moxtet::new()));

    // ===  Marvell MVEBU ================================================
    entries.extend(try_init("mvebu-mbus", MvebuMbus::new(20, true)));

    // ===  Qualcomm =======================================================
    entries.extend(try_init("qcom-ebi2", QcomEbi2::new()));
    entries.extend(try_init("qcom-ssc-block-bus", QcomSscBlockBus::new()));

    // ===  STM32 ==========================================================
    entries.extend(try_init("stm32-etzpc", Stm32Etzpc::new()));
    entries.extend(try_init("stm32-rifsc", Stm32Rifsc::new()));

    // ===  Allwinner ======================================================
    entries.extend(try_init("sun50i-de2", Sun50iDe2::new()));
    entries.extend(try_init("sunxi-rsb", SunxiRsb::new()));

    // ===  NVIDIA Tegra ===================================================
    entries.extend(try_init("tegra-aconnect", TegraAconnect::new()));
    entries.extend(try_init("tegra-gmi", TegraGmi::new()));

    // ===  Technologic Systems ===========================================
    entries.extend(try_init("ts-nbus", TsNbus::new()));

    // ===  Socionext UniPhier ============================================
    entries.extend(try_init("uniphier-system-bus", UniphierSystemBus::new()));

    entries
}
