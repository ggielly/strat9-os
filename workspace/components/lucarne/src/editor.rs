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

//! Editable UTF-8 text buffer for notepad documents and text fields.
//!
//! All offsets are byte offsets kept on char boundaries, bounded by
//! `max_bytes`. Editing operations never split a code point; when an
//! insertion would exceed the cap, only the longest valid prefix that fits is
//! inserted and `false` is returned.

use alloc::string::String;

/// Mutable text buffer with a single cursor and a byte cap.
#[derive(Debug, Clone)]
pub struct TextEdit {
    text: String,
    cursor: usize,
    max_bytes: usize,
    /// Preferred character column remembered across consecutive vertical moves.
    goal_col: Option<usize>,
}

impl TextEdit {
    /// Creates a buffer capped at `max_bytes` bytes, truncated safely if
    /// `initial` does not fit, with the cursor at the end.
    pub fn new(max_bytes: usize, initial: &str) -> Self {
        let cut = fit_prefix(initial, max_bytes);
        let text = String::from(&initial[..cut]);
        let cursor = text.len();
        Self {
            text,
            cursor,
            max_bytes,
            goal_col: None,
        }
    }

    /// Current text contents.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Cursor byte offset (always on a UTF-8 char boundary).
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Byte length of the text.
    pub fn len(&self) -> usize {
        self.text.len()
    }

    /// True when the text is empty.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Number of Unicode scalar values in the text.
    pub fn char_count(&self) -> usize {
        self.text.chars().count()
    }

    /// Replaces the whole text, truncated on a char boundary at `max_bytes`.
    /// Returns `true` when the entire input fit, `false` when it was truncated.
    pub fn set_text(&mut self, text: &str) -> bool {
        let cut = fit_prefix(text, self.max_bytes);
        let full = cut == text.len();
        self.text.clear();
        self.text.push_str(&text[..cut]);
        self.cursor = self.text.len();
        self.goal_col = None;
        full
    }

    /// Inserts `s` at the cursor, fitting as much as the byte cap allows.
    /// Returns `true` when all of `s` was inserted, `false` if truncated.
    pub fn insert_str(&mut self, s: &str) -> bool {
        let free = self.max_bytes.saturating_sub(self.text.len());
        let take = fit_prefix(s, free);
        if take > 0 {
            self.text.insert_str(self.cursor, &s[..take]);
            self.cursor += take;
        }
        self.goal_col = None;
        take == s.len()
    }

    /// Inserts one character if its UTF-8 encoding fits.
    pub fn insert_char(&mut self, c: char) -> bool {
        let mut buf = [0u8; 4];
        self.insert_str(c.encode_utf8(&mut buf))
    }

    /// Inserts a line break at the cursor.
    pub fn insert_newline(&mut self) -> bool {
        self.insert_char('\n')
    }

    /// Inserts a tab character at the cursor.
    pub fn insert_tab(&mut self) -> bool {
        self.insert_char('\t')
    }

    /// Deletes the character before the cursor.
    pub fn backspace(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        let prev = self.prev_boundary(self.cursor);
        self.text.drain(prev..self.cursor);
        self.cursor = prev;
        self.goal_col = None;
        true
    }

    /// Deletes the character after the cursor.
    pub fn delete(&mut self) -> bool {
        if self.cursor >= self.text.len() {
            return false;
        }
        let next = self.next_boundary(self.cursor);
        self.text.drain(self.cursor..next);
        self.goal_col = None;
        true
    }

    /// Moves the cursor one character left.
    pub fn move_left(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        self.cursor = self.prev_boundary(self.cursor);
        self.goal_col = None;
        true
    }

    /// Moves the cursor one character right.
    pub fn move_right(&mut self) -> bool {
        if self.cursor >= self.text.len() {
            return false;
        }
        self.cursor = self.next_boundary(self.cursor);
        self.goal_col = None;
        true
    }

    /// Moves the cursor to the start of the current line.
    pub fn move_home(&mut self) -> bool {
        let target = self.line_start(self.cursor);
        if target == self.cursor {
            return false;
        }
        self.cursor = target;
        self.goal_col = None;
        true
    }

    /// Moves the cursor to the end of the current line (before `\n`).
    pub fn move_end(&mut self) -> bool {
        let target = self.line_end(self.cursor);
        if target == self.cursor {
            return false;
        }
        self.cursor = target;
        self.goal_col = None;
        true
    }

    /// Moves the cursor one line up, keeping the preferred character column.
    pub fn move_up(&mut self) -> bool {
        let start = self.line_start(self.cursor);
        if start == 0 {
            return false;
        }
        let goal = self
            .goal_col
            .unwrap_or_else(|| self.char_col(start, self.cursor));
        let prev_start = self.line_start(start - 1);
        let prev_end = start - 1;
        self.cursor = self.offset_for_col(prev_start, prev_end, goal);
        self.goal_col = Some(goal);
        true
    }

    /// Moves the cursor one line down, keeping the preferred character column.
    pub fn move_down(&mut self) -> bool {
        let end = self.line_end(self.cursor);
        if end >= self.text.len() {
            return false;
        }
        let start = self.line_start(self.cursor);
        let goal = self
            .goal_col
            .unwrap_or_else(|| self.char_col(start, self.cursor));
        let next_start = end + 1;
        let next_end = self.line_end(next_start);
        self.cursor = self.offset_for_col(next_start, next_end, goal);
        self.goal_col = Some(goal);
        true
    }

    /// 1-based `(line, column)` of the cursor; column counts characters.
    pub fn line_col(&self) -> (usize, usize) {
        let mut line = 1usize;
        let mut line_start = 0usize;
        for (i, b) in self.text.as_bytes()[..self.cursor].iter().enumerate() {
            if *b == b'\n' {
                line += 1;
                line_start = i + 1;
            }
        }
        let col = self.text[line_start..self.cursor].chars().count() + 1;
        (line, col)
    }

    fn prev_boundary(&self, idx: usize) -> usize {
        let mut i = idx.saturating_sub(1);
        while !self.text.is_char_boundary(i) {
            i = i.saturating_sub(1);
        }
        i
    }

    fn next_boundary(&self, idx: usize) -> usize {
        let mut i = idx.saturating_add(1);
        while i < self.text.len() && !self.text.is_char_boundary(i) {
            i += 1;
        }
        i
    }

    fn line_start(&self, idx: usize) -> usize {
        let bytes = self.text.as_bytes();
        let mut i = idx.min(bytes.len());
        while i > 0 && bytes[i - 1] != b'\n' {
            i -= 1;
        }
        i
    }

    fn line_end(&self, idx: usize) -> usize {
        let bytes = self.text.as_bytes();
        let mut i = idx.min(bytes.len());
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
        i
    }

    fn char_col(&self, line_start: usize, idx: usize) -> usize {
        self.text[line_start..idx].chars().count()
    }

    fn offset_for_col(&self, start: usize, end: usize, col: usize) -> usize {
        let mut off = start;
        let mut seen = 0usize;
        let mut chars = self.text[start..end].chars();
        while seen < col {
            match chars.next() {
                Some(c) => {
                    off += c.len_utf8();
                    seen += 1;
                }
                None => break,
            }
        }
        off
    }
}

fn fit_prefix(s: &str, max_bytes: usize) -> usize {
    let mut take = s.len().min(max_bytes);
    while take > 0 && !s.is_char_boundary(take) {
        take -= 1;
    }
    take
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_caps() {
        let mut e = TextEdit::new(8, "");
        assert_eq!(e.text(), "");
        assert_eq!(e.cursor(), 0);
        assert!(e.insert_str("abc"));
        assert!(e.insert_char('d'));
        assert_eq!(e.text(), "abcd");
        assert_eq!(e.cursor(), 4);
        assert!(!e.insert_str("efghij"));
        assert_eq!(e.text(), "abcdefgh");
        assert_eq!(e.len(), 8);
        assert_eq!(e.char_count(), 8);
        assert!(!e.insert_char('x'));
        assert_eq!(e.text(), "abcdefgh");
    }

    #[test]
    fn insert_respects_utf8_boundary() {
        let mut e = TextEdit::new(3, "");
        assert!(e.insert_char('a'));
        // 'é' is 2 bytes -> fits (3 bytes total).
        assert!(e.insert_char('é'));
        assert_eq!(e.text(), "aé");
        assert_eq!(e.len(), 3);
        assert!(!e.insert_char('x'));
        // A 4-byte emoji cannot fit in a 1-byte cap, and never splits.
        let mut e = TextEdit::new(1, "");
        assert!(!e.insert_char('😀'));
        assert_eq!(e.text(), "");
        // Truncating on a char boundary: max 3, "éé" (4 bytes) -> "é" (2 bytes)? no, 3 bytes can't split é.
        let mut e = TextEdit::new(3, "");
        assert!(!e.insert_str("éé"));
        assert_eq!(e.text(), "é");
        assert_eq!(e.cursor(), 2);
    }

    #[test]
    fn new_and_set_text_truncate_safely() {
        let e = TextEdit::new(2, "héllo");
        assert_eq!(e.text(), "h");
        let mut e = TextEdit::new(4, "");
        assert!(!e.set_text("ééé"));
        assert_eq!(e.text(), "éé");
        assert_eq!(e.cursor(), 4);
        assert!(e.set_text("abc"));
        assert_eq!(e.text(), "abc");
        assert_eq!(e.cursor(), 3);
        assert!(e.set_text(""));
        assert!(e.is_empty());
    }

    #[test]
    fn backspace_and_delete() {
        let mut e = TextEdit::new(64, "aébc");
        assert_eq!(e.cursor(), 5);
        assert!(e.backspace());
        assert_eq!(e.text(), "aéb");
        assert_eq!(e.cursor(), 4);
        assert!(e.backspace());
        assert_eq!(e.text(), "aé");
        assert_eq!(e.cursor(), 3);
        assert!(e.backspace());
        assert_eq!(e.text(), "a");
        assert_eq!(e.cursor(), 1);
        assert!(e.move_home());
        assert!(!e.move_home());
        assert_eq!(e.cursor(), 0);
        assert!(!e.backspace());
        assert!(e.delete());
        assert_eq!(e.text(), "");
        assert!(!e.delete());
    }

    #[test]
    fn arrows_home_end() {
        let mut e = TextEdit::new(64, "ab\ncd");
        assert_eq!(e.cursor(), 5);
        assert!(e.move_left());
        assert_eq!(e.cursor(), 4);
        assert!(e.move_left());
        assert_eq!(e.cursor(), 3);
        assert!(e.move_left());
        assert_eq!(e.cursor(), 2);
        assert!(e.move_home());
        assert_eq!(e.cursor(), 0);
        assert!(e.move_end());
        assert_eq!(e.cursor(), 2);
        assert!(e.move_right());
        assert_eq!(e.cursor(), 3);
        assert!(e.move_end());
        assert_eq!(e.cursor(), 5);
        assert!(!e.move_right());
        assert!(!e.move_end());
        assert!(e.move_left());
        assert!(e.move_left());
        assert!(e.move_left());
        assert!(e.move_left());
        assert_eq!(e.cursor(), 1);
        assert!(e.move_home());
        assert_eq!(e.cursor(), 0);
    }

    #[test]
    fn vertical_movement_keeps_column() {
        let mut e = TextEdit::new(64, "hello\nx\nworld!");
        // Start at end of line 3 (col 7, offset 14).
        assert_eq!(e.line_col(), (3, 7));
        assert_eq!(e.cursor(), 14);
        // Up to short line 2 -> clamped to end of "x" (col 2).
        assert!(e.move_up());
        assert_eq!(e.line_col(), (2, 2));
        // Up again: preferred column is restored as far as line 1 allows.
        assert!(e.move_up());
        assert_eq!(e.line_col(), (1, 6));
        assert_eq!(e.cursor(), 5);
        assert!(!e.move_up());
        // Down twice: line 2 clamps, line 3 gets the preferred column back.
        assert!(e.move_down());
        assert_eq!(e.line_col(), (2, 2));
        assert!(e.move_down());
        assert_eq!(e.line_col(), (3, 7));
        assert_eq!(e.cursor(), 14);
        assert!(!e.move_down());
    }

    #[test]
    fn vertical_movement_with_unicode() {
        let mut e = TextEdit::new(64, "ééé\nabcdef");
        assert!(e.move_home());
        assert_eq!(e.line_col(), (2, 1));
        assert!(e.move_left());
        assert!(e.move_home());
        assert_eq!(e.line_col(), (1, 1));
        assert!(e.move_right());
        assert!(e.move_right());
        assert_eq!(e.line_col(), (1, 3));
        assert_eq!(e.cursor(), 4);
        assert!(e.move_down());
        assert_eq!(e.line_col(), (2, 3));
        assert_eq!(e.cursor(), 9);
        assert!(e.move_up());
        // Line 1 has 3 chars, col 3 is after the third é (6 bytes).
        assert_eq!(e.line_col(), (1, 3));
        assert_eq!(e.cursor(), 4);
        assert!(e.move_left());
        assert_eq!(e.cursor(), 2);
    }

    #[test]
    fn newline_tab_and_line_col() {
        let mut e = TextEdit::new(64, "");
        assert!(e.insert_str("ab"));
        assert!(e.insert_newline());
        assert!(e.insert_tab());
        assert!(e.insert_str("cd"));
        assert_eq!(e.text(), "ab\n\tcd");
        assert_eq!(e.line_col(), (2, 4));
        assert_eq!(e.char_count(), 6);
        e.insert_newline();
        assert_eq!(e.line_col(), (3, 1));
        assert!(e.backspace());
        assert_eq!(e.line_col(), (2, 4));
    }
}
