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

//! Allocation-free ANSI SGR (Select Graphic Rendition) foreground/background
//! parser.
//!
//! The kernel console and the userspace loggers all emit `ESC [ ... m`. Only
//! the colour subset is needed, so this crate keeps the parser total and
//! zero-dependency: any unsupported or malformed parameter list leaves the
//! state untouched and reports failure. The caller owns packing the resolved
//! [`Rgb`] into its own framebuffer format.
//!
//! ```text
//! cargo test -p ansi-sgr
//! ```

#![cfg_attr(not(test), no_std)]

/// Maximum number of numeric parameters accepted in one SGR list.
///
/// Matches the kernel console's sequence collector, which caps the raw
/// parameter bytes; longer lists are dropped whole.
const MAX_PARAMS: usize = 16;

/// An sRGB colour, model-neutral (the caller packs it for its own framebuffer).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

/// Classic 16-colour palette (VGA/xterm values): 0-7 standard, 8-15 bright.
const PALETTE: [Rgb; 16] = [
    Rgb::new(0, 0, 0),
    Rgb::new(170, 0, 0),
    Rgb::new(0, 170, 0),
    Rgb::new(170, 85, 0),
    Rgb::new(0, 0, 170),
    Rgb::new(170, 0, 170),
    Rgb::new(0, 170, 170),
    Rgb::new(170, 170, 170),
    Rgb::new(85, 85, 85),
    Rgb::new(255, 85, 85),
    Rgb::new(85, 255, 85),
    Rgb::new(255, 255, 85),
    Rgb::new(85, 85, 255),
    Rgb::new(255, 85, 255),
    Rgb::new(85, 255, 255),
    Rgb::new(255, 255, 255),
];

/// xterm 256-colour palette entry: 0..=15 standard, 16..=231 6x6x6 cube
/// (levels 0,95,135,175,215,255), 232..=255 grey ramp 8+10*(n-232).
pub const fn xterm_rgb(n: u8) -> Rgb {
    if n < 16 {
        PALETTE[n as usize]
    } else if n < 232 {
        const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
        let i = n - 16;
        Rgb::new(
            LEVELS[(i / 36) as usize],
            LEVELS[((i % 36) / 6) as usize],
            LEVELS[(i % 6) as usize],
        )
    } else {
        let v = 8 + 10 * (n - 232);
        Rgb::new(v, v, v)
    }
}

/// Foreground/background overrides carried by ANSI SGR, cleared by reset.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SgrState {
    fg: Option<Rgb>,
    bg: Option<Rgb>,
}

impl SgrState {
    pub const fn new() -> Self {
        Self { fg: None, bg: None }
    }

    pub fn reset(&mut self) {
        self.fg = None;
        self.bg = None;
    }

    pub fn fg(&self) -> Option<Rgb> {
        self.fg
    }

    pub fn bg(&self) -> Option<Rgb> {
        self.bg
    }

    /// Apply one SGR parameter list: the bytes between `ESC [` and the final
    /// `m` (digits and `;` only). All-or-nothing: on a malformed or unknown
    /// sequence the state is left untouched and `false` is returned.
    pub fn apply(&mut self, params: &[u8]) -> bool {
        if params.is_empty() {
            // `ESC [ m` is SGR 0: reset both channels.
            return self.apply_params(&[]);
        }

        let mut nums = [0u16; MAX_PARAMS];
        let mut count = 0usize;
        let mut cur: u16 = 0;
        let mut has_digit = false;
        for &b in params {
            match b {
                b'0'..=b'9' => {
                    has_digit = true;
                    cur = cur.saturating_mul(10).saturating_add((b - b'0') as u16);
                }
                b';' => {
                    if count >= nums.len() {
                        return false;
                    }
                    nums[count] = if has_digit { cur } else { 0 };
                    count += 1;
                    cur = 0;
                    has_digit = false;
                }
                _ => return false,
            }
        }
        if count >= nums.len() {
            return false;
        }
        nums[count] = if has_digit { cur } else { 0 };
        count += 1;

        self.apply_params(&nums[..count])
    }

    /// Same as [`SgrState::apply`] for an already-split numeric parameter list
    /// (e.g. `[1, 31]`), so a caller that parses parameters itself can reuse
    /// the semantics. An empty list is SGR 0, i.e. a full reset.
    pub fn apply_params(&mut self, params: &[u16]) -> bool {
        if params.is_empty() {
            self.reset();
            return true;
        }

        // Bold (SGR 1) brightens the basic 30-37 foreground, as xterm does.
        let bold = params.contains(&1);

        let mut fg: Option<Option<Rgb>> = None;
        let mut bg: Option<Option<Rgb>> = None;
        let mut i = 0usize;
        while i < params.len() {
            let n = params[i];
            match n {
                0 => {
                    fg = Some(None);
                    bg = Some(None);
                }
                1 => {}
                39 => fg = Some(None),
                49 => bg = Some(None),
                30..=37 => {
                    let idx = (n - 30) as u8 + if bold { 8 } else { 0 };
                    fg = Some(Some(xterm_rgb(idx)));
                }
                90..=97 => fg = Some(Some(xterm_rgb((n - 90) as u8 + 8))),
                40..=47 => bg = Some(Some(xterm_rgb((n - 40) as u8))),
                100..=107 => bg = Some(Some(xterm_rgb((n - 100) as u8 + 8))),
                38 | 48 => {
                    let is_fg = n == 38;
                    let Some(&mode) = params.get(i + 1) else {
                        return false;
                    };
                    let color = match mode {
                        5 => {
                            let Some(&idx) = params.get(i + 2) else {
                                return false;
                            };
                            if idx > 255 {
                                return false;
                            }
                            xterm_rgb(idx as u8)
                        }
                        2 => {
                            let (Some(&r), Some(&g), Some(&b)) =
                                (params.get(i + 2), params.get(i + 3), params.get(i + 4))
                            else {
                                return false;
                            };
                            Rgb::new(r.min(255) as u8, g.min(255) as u8, b.min(255) as u8)
                        }
                        _ => return false,
                    };
                    i += if mode == 5 { 2 } else { 4 };
                    if is_fg {
                        fg = Some(Some(color));
                    } else {
                        bg = Some(Some(color));
                    }
                }
                _ => return false,
            }
            i += 1;
        }

        if let Some(fg) = fg {
            self.fg = fg;
        }
        if let Some(bg) = bg {
            self.bg = bg;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_params_reset() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;5;67"));
        assert!(s.apply(b""));
        assert_eq!(s.fg(), None);
        assert_eq!(s.bg(), None);
    }

    #[test]
    fn reset_param() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;5;67;48;5;108"));
        assert!(s.apply(b"0"));
        assert_eq!((s.fg(), s.bg()), (None, None));
    }

    #[test]
    fn clear_fg_and_bg() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;2;1;2;3;48;2;4;5;6"));
        assert!(s.apply(b"39"));
        assert_eq!(s.fg(), None);
        assert_eq!(s.bg(), Some(Rgb::new(4, 5, 6)));
        assert!(s.apply(b"49"));
        assert_eq!(s.bg(), None);
    }

    #[test]
    fn bold_brightens_basic_fg() {
        let mut s = SgrState::new();
        assert!(s.apply(b"1;31"));
        assert_eq!(s.fg(), Some(Rgb::new(255, 85, 85)));
    }

    #[test]
    fn xterm_256_cube() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;5;67"));
        assert_eq!(s.fg(), Some(Rgb::new(95, 135, 175)));
    }

    #[test]
    fn xterm_256_bg() {
        let mut s = SgrState::new();
        assert!(s.apply(b"48;5;67"));
        assert_eq!(s.bg(), Some(Rgb::new(95, 135, 175)));
        assert_eq!(s.fg(), None);
    }

    #[test]
    fn xterm_256_cube_108() {
        assert_eq!(xterm_rgb(108), Rgb::new(135, 175, 135));
        let mut s = SgrState::new();
        assert!(s.apply(b"38;5;108"));
        assert_eq!(s.fg(), Some(Rgb::new(135, 175, 135)));
    }

    #[test]
    fn xterm_256_grey_ramp() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;5;232"));
        assert_eq!(s.fg(), Some(Rgb::new(8, 8, 8)));
        assert!(s.apply(b"38;5;255"));
        assert_eq!(s.fg(), Some(Rgb::new(238, 238, 238)));
    }

    #[test]
    fn xterm_256_edges() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;5;16"));
        assert_eq!(s.fg(), Some(Rgb::new(0, 0, 0)));
        assert!(s.apply(b"38;5;231"));
        assert_eq!(s.fg(), Some(Rgb::new(255, 255, 255)));
    }

    #[test]
    fn truecolor() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;2;95;135;175"));
        assert_eq!(s.fg(), Some(Rgb::new(95, 135, 175)));
    }

    #[test]
    fn truecolor_clamps() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;2;300;0;0"));
        assert_eq!(s.fg(), Some(Rgb::new(255, 0, 0)));
    }

    #[test]
    fn unknown_mode_rejected_unchanged() {
        let mut s = SgrState::new();
        assert!(s.apply(b"38;5;67"));
        assert!(!s.apply(b"38;9;1"));
        assert_eq!(s.fg(), Some(Rgb::new(95, 135, 175)));
    }

    #[test]
    fn trailing_garbage_rejected() {
        let mut s = SgrState::new();
        assert!(s.apply(b"31"));
        assert!(!s.apply(b"31x"));
        assert_eq!(s.fg(), Some(Rgb::new(170, 0, 0)));
    }

    #[test]
    fn long_slice_rejected_without_panic() {
        let mut s = SgrState::new();
        let long = [b'1'; 64];
        assert!(!s.apply(&long));
        assert_eq!((s.fg(), s.bg()), (None, None));
        let many: &[u8] = b"1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1";
        assert!(!s.apply(many));
    }

    #[test]
    fn apply_params_matches_apply() {
        let mut a = SgrState::new();
        let mut b = SgrState::new();
        assert!(a.apply(b"1;34"));
        assert!(b.apply_params(&[1, 34]));
        assert_eq!((a.fg(), a.bg()), (b.fg(), b.bg()));
    }
}
