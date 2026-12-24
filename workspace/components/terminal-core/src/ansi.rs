// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use alloc::vec::Vec;
use vte::Parser as VteParser;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnsiAction {
    CursorUp(u16),
    CursorDown(u16),
    CursorForward(u16),
    CursorBack(u16),
    CursorPosition(u16, u16),
    CursorHorizontalAbsolute(u16),
    /// A printable Unicode scalar decoded by vte (UTF-8 aware).
    Print(char),
    /// A C0 control byte (BEL, BS, HT, LF, CR, ...).
    Execute(u8),
    EraseDisplay(EraseMode),
    EraseLine(EraseMode),
    Sgr(SgrParam),
    ScrollUp(u16),
    ScrollDown(u16),
    SetScrollRegion(u16, u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EraseMode {
    Below,
    Above,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SgrParam {
    Reset,
    Bold(bool),
    Underline(bool),
    Inverse(bool),
    FgColor(u8),
    BgColor(u8),
    FgRgb(u8, u8, u8),
    BgRgb(u8, u8, u8),
    DefaultFg,
    DefaultBg,
}

pub struct AnsiParser {
    parser: VteParser,
}

impl AnsiParser {
    pub fn new() -> Self {
        AnsiParser {
            parser: VteParser::new(),
        }
    }

    /// Feed a chunk of bytes and append the decoded actions to `out`.
    ///
    /// The caller owns the scratch buffer, so a chunk costs no allocation
    /// once its capacity has grown. `vte` keeps partial escape/UTF-8 state
    /// across calls, which is why chunks may be split anywhere.
    pub fn feed_into(&mut self, bytes: &[u8], out: &mut Vec<AnsiAction>) {
        out.clear();
        let mut collector = ActionCollector(out);
        self.parser.advance(&mut collector, bytes);
    }
}

fn param_or(params: &vte::Params, idx: usize) -> u16 {
    params
        .iter()
        .nth(idx)
        .and_then(|p| p.first().copied())
        .unwrap_or(0)
}

fn has_params(params: &vte::Params, idx: usize) -> bool {
    params.iter().nth(idx).is_some()
}

struct ActionCollector<'a>(&'a mut Vec<AnsiAction>);

impl vte::Perform for ActionCollector<'_> {
    fn print(&mut self, c: char) {
        self.0.push(AnsiAction::Print(c));
    }

    fn execute(&mut self, b: u8) {
        self.0.push(AnsiAction::Execute(b));
    }

    fn hook(&mut self, _params: &vte::Params, _intermediates: &[u8], _ignore: bool, _action: char) {
    }
    fn put(&mut self, _b: u8) {}
    fn unhook(&mut self) {}
    fn osc_dispatch(&mut self, _params: &[&[u8]], _bell_terminated: bool) {}

    fn csi_dispatch(
        &mut self,
        params: &vte::Params,
        _intermediates: &[u8],
        _ignore: bool,
        action: char,
    ) {
        let a = match action {
            'A' => AnsiAction::CursorUp(param_or(params, 0)),
            'B' => AnsiAction::CursorDown(param_or(params, 0)),
            'C' => AnsiAction::CursorForward(param_or(params, 0)),
            'D' => AnsiAction::CursorBack(param_or(params, 0)),
            'H' | 'f' => {
                AnsiAction::CursorPosition(param_or(params, 0).max(1), param_or(params, 1).max(1))
            }
            'G' => AnsiAction::CursorHorizontalAbsolute(param_or(params, 0)),
            'J' => AnsiAction::EraseDisplay(match param_or(params, 0) {
                1 => EraseMode::Above,
                2 | 3 => EraseMode::All,
                _ => EraseMode::Below,
            }),
            'K' => AnsiAction::EraseLine(match param_or(params, 0) {
                1 => EraseMode::Above,
                2 => EraseMode::All,
                _ => EraseMode::Below,
            }),
            'S' => AnsiAction::ScrollUp(param_or(params, 0)),
            'T' => AnsiAction::ScrollDown(param_or(params, 0)),
            'r' => AnsiAction::SetScrollRegion(param_or(params, 0), param_or(params, 1)),
            'm' => AnsiAction::Sgr(parse_sgr(params)),
            _ => return,
        };
        self.0.push(a);
    }

    fn esc_dispatch(&mut self, _intermediates: &[u8], _ignore: bool, _byte: u8) {}
}

fn parse_sgr(params: &vte::Params) -> SgrParam {
    if params.len() == 0 {
        return SgrParam::Reset;
    }
    let first = param_or(params, 0);
    match first {
        0 => SgrParam::Reset,
        1 => SgrParam::Bold(true),
        2 | 21 | 22 => SgrParam::Bold(false),
        4 => SgrParam::Underline(true),
        5 | 6 | 7 => SgrParam::Inverse(true),
        24 => SgrParam::Underline(false),
        27 => SgrParam::Inverse(false),
        30..=37 => SgrParam::FgColor((first - 30) as u8),
        38 => parse_sgr_colorspace(params, true),
        39 => SgrParam::DefaultFg,
        40..=47 => SgrParam::BgColor((first - 40) as u8),
        48 => parse_sgr_colorspace(params, false),
        49 => SgrParam::DefaultBg,
        _ => SgrParam::Reset,
    }
}

fn parse_sgr_colorspace(params: &vte::Params, is_fg: bool) -> SgrParam {
    let second = param_or(params, 1);
    if second == 5 && has_params(params, 2) {
        let c = param_or(params, 2).min(255) as u8;
        if is_fg {
            SgrParam::FgColor(c)
        } else {
            SgrParam::BgColor(c)
        }
    } else if second == 2 && has_params(params, 2) && has_params(params, 3) && has_params(params, 4)
    {
        let (r, g, b) = (
            param_or(params, 2).min(255) as u8,
            param_or(params, 3).min(255) as u8,
            param_or(params, 4).min(255) as u8,
        );
        if is_fg {
            SgrParam::FgRgb(r, g, b)
        } else {
            SgrParam::BgRgb(r, g, b)
        }
    } else {
        if is_fg {
            SgrParam::FgColor(7)
        } else {
            SgrParam::BgColor(0)
        }
    }
}
