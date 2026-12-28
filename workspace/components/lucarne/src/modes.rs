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

//! Parsing of the kernel `/dev/vasistas/modes` listing.
//!
//! The kernel emits `current=WxH` followed by one `WxH` line per supported
//! mode. Parsing is pure so it can be tested on the host.

use alloc::vec::Vec;

/// One display resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoMode {
    pub width: u32,
    pub height: u32,
}

/// Contents of `/dev/vasistas/modes`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModeList {
    pub current: Option<VideoMode>,
    pub supported: Vec<VideoMode>,
}

fn parse_mode_token(token: &str) -> Option<VideoMode> {
    let token = token.trim();
    let (width, height) = token
        .split_once('x')
        .or_else(|| token.split_once('X'))?;
    if width.is_empty()
        || height.is_empty()
        || !width.bytes().all(|byte| byte.is_ascii_digit())
        || !height.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let width: u32 = width.parse().ok()?;
    let height: u32 = height.parse().ok()?;
    if width == 0 || height == 0 {
        return None;
    }
    Some(VideoMode { width, height })
}

/// Parse the text of `/dev/vasistas/modes`; malformed lines are ignored.
pub fn parse_modes(text: &str) -> ModeList {
    let mut list = ModeList::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(current) = line.strip_prefix("current=") {
            if let Some(mode) = parse_mode_token(current) {
                list.current = Some(mode);
            }
        } else if let Some(mode) = parse_mode_token(line) {
            list.supported.push(mode);
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(width: u32, height: u32) -> VideoMode {
        VideoMode { width, height }
    }

    #[test]
    fn parses_current_and_supported_modes() {
        let list = parse_modes("current=1024x768\n640x480\n800x600\n1280x720\n");
        assert_eq!(list.current, Some(mode(1024, 768)));
        assert_eq!(
            list.supported,
            [mode(640, 480), mode(800, 600), mode(1280, 720)]
        );
    }

    #[test]
    fn ignores_malformed_and_blank_lines() {
        let list = parse_modes(
            "\ncurrent=\ncurrent=0x0\ncurrent= 800 x 600 \n1024\nx768\n1024x\n+1024x768\n1024x768x1\n 640X480 \n",
        );
        assert_eq!(list.current, None);
        assert_eq!(list.supported, [mode(640, 480)]);
    }

    #[test]
    fn empty_input_yields_empty_list() {
        assert_eq!(parse_modes(""), ModeList::default());
    }
}
