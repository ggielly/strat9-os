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
use super::*;
use crate::hardware::video::{
    framebuffer::{validate_mode, SUPPORTED_MODES},
    vasistas_scheme::{parse_mode_request, set_display_mode},
    Framebuffer,
};

/// Show or change the display resolution.
pub fn cmd_resolution(args: &[String]) -> Result<(), ShellError> {
    if args.len() > 1 {
        shell_println!("Usage: resolution [WxH]");
        return Err(ShellError::InvalidArguments);
    }
    if args.is_empty() {
        match Framebuffer::info() {
            Some(info) => shell_println!(
                "resolution: {}x{} (stride {})",
                info.width,
                info.height,
                info.stride
            ),
            None => shell_println!("resolution: framebuffer unavailable"),
        }
        shell_println!("supported modes:");
        for (width, height) in SUPPORTED_MODES {
            shell_println!("  {}x{}", width, height);
        }
        return Ok(());
    }

    let Some((width, height)) = parse_mode_request(&args[0]) else {
        shell_println!("resolution: invalid mode '{}' (expected WxH)", args[0]);
        return Err(ShellError::InvalidArguments);
    };
    if let Err(e) = validate_mode(width, height) {
        shell_println!("resolution: {}x{} rejected: {}", width, height, e);
        return Err(ShellError::InvalidArguments);
    }
    match set_display_mode(width, height) {
        Ok(()) => {
            shell_println!("resolution: set to {}x{}", width, height);
            Ok(())
        }
        Err(e) => {
            shell_println!("resolution: failed: {}", e);
            Err(ShellError::ExecutionFailed)
        }
    }
}
