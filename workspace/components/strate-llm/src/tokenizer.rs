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

//! SentencePiece-style BPE tokenizer (llama2.c `tokenizer.bin` format):
//! i32 max_token_length, then per token { f32 score, i32 len, bytes }.

use alloc::{collections::BTreeMap, vec::Vec};

pub const BOS: usize = 1;
pub const EOS: usize = 2;

pub struct Tokenizer {
    vocab: Vec<Vec<u8>>,
    scores: Vec<f32>,
    lookup: BTreeMap<Vec<u8>, usize>,
}

impl Tokenizer {
    pub fn parse(bytes: &[u8], vocab_size: usize) -> Result<Self, &'static str> {
        if bytes.len() < 4 || vocab_size <= EOS {
            return Err("tokenizer truncated");
        }
        // Each token record has at least 8 bytes (score + length).
        let min_bytes = vocab_size
            .checked_mul(8)
            .and_then(|v| v.checked_add(4))
            .ok_or("tokenizer truncated")?;
        if bytes.len() < min_bytes {
            return Err("tokenizer truncated");
        }
        let mut p = 4; // skip max_token_length
        let rd4 = |p: usize| -> Result<[u8; 4], &'static str> {
            bytes
                .get(p..p + 4)
                .map(|s| [s[0], s[1], s[2], s[3]])
                .ok_or("tokenizer truncated")
        };
        let mut vocab = Vec::with_capacity(vocab_size);
        let mut scores = Vec::with_capacity(vocab_size);
        let mut lookup = BTreeMap::new();
        for id in 0..vocab_size {
            scores.push(f32::from_le_bytes(rd4(p)?));
            let len = i32::from_le_bytes(rd4(p + 4)?).max(0) as usize;
            p += 8;
            let end = p.checked_add(len).ok_or("tokenizer truncated")?;
            let piece = bytes.get(p..end).ok_or("tokenizer truncated")?.to_vec();
            p = end;
            lookup.entry(piece.clone()).or_insert(id);
            vocab.push(piece);
        }
        Ok(Self {
            vocab,
            scores,
            lookup,
        })
    }

    pub fn encode(&self, text: &[u8], bos: bool) -> Vec<usize> {
        let mut tokens = Vec::new();
        if bos && BOS < self.vocab.len() {
            tokens.push(BOS);
        }
        if !text.is_empty() {
            if let Some(&id) = self.lookup.get(&b" "[..]) {
                tokens.push(id);
            }
        }
        // One token per UTF-8 code point, byte fallback (+3) otherwise.
        let mut i = 0;
        while i < text.len() {
            let b = text[i];
            let len = match b {
                0x00..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                _ => 1,
            };
            let end = (i + len).min(text.len());
            match self.lookup.get(&text[i..end]) {
                Some(&id) => tokens.push(id),
                None => {
                    for &b in &text[i..end] {
                        let id = b as usize + 3;
                        if id < self.vocab.len() {
                            tokens.push(id);
                        }
                    }
                }
            }
            i = end;
        }
        // Greedy merges by best score.
        let mut buf = Vec::new();
        loop {
            let mut best: Option<(f32, usize, usize)> = None;
            for k in 0..tokens.len().saturating_sub(1) {
                buf.clear();
                buf.extend_from_slice(&self.vocab[tokens[k]]);
                buf.extend_from_slice(&self.vocab[tokens[k + 1]]);
                if let Some(&id) = self.lookup.get(&buf) {
                    let s = self.scores[id];
                    if best.is_none_or(|(bs, _, _)| s > bs) {
                        best = Some((s, id, k));
                    }
                }
            }
            let Some((_, id, k)) = best else { break };
            tokens[k] = id;
            tokens.remove(k + 1);
        }
        tokens
    }

    /// Bytes for `token`, following `prev` (strips the leading space after BOS
    /// and decodes `<0xHH>` byte tokens).
    pub fn decode<'a>(&'a self, prev: usize, token: usize, byte: &'a mut [u8; 1]) -> &'a [u8] {
        let Some(vocab_piece) = self.vocab.get(token) else {
            return &[];
        };
        let mut piece: &[u8] = vocab_piece;
        if prev == BOS && piece.first() == Some(&b' ') {
            piece = &piece[1..];
        }
        if piece.len() == 6 && piece.starts_with(b"<0x") && piece[5] == b'>' {
            let hex = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            };
            if let (Some(h), Some(l)) = (hex(piece[3]), hex(piece[4])) {
                byte[0] = (h << 4) | l;
                return &byte[..];
            }
        }
        piece
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(pieces: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&16i32.to_le_bytes());
        for piece in pieces {
            out.extend_from_slice(&0.0f32.to_le_bytes());
            out.extend_from_slice(&(piece.len() as i32).to_le_bytes());
            out.extend_from_slice(piece);
        }
        out
    }

    #[test]
    fn parse_rejects_small_or_truncated_vocab() {
        assert!(Tokenizer::parse(&build(&[b"a", b"b", b"c"]), 3).is_ok());
        assert!(Tokenizer::parse(&build(&[b"a", b"b"]), 3).is_err());
        assert!(Tokenizer::parse(&build(&[b"a", b"b", b"c"]), 2).is_err());
        let mut bytes = build(&[b"a", b"b", b"c"]);
        bytes.pop();
        assert!(Tokenizer::parse(&bytes, 3).is_err());
        // A huge declared length must fail without allocating.
        let mut huge = Vec::new();
        huge.extend_from_slice(&16i32.to_le_bytes());
        huge.extend_from_slice(&0.0f32.to_le_bytes());
        huge.extend_from_slice(&i32::MAX.to_le_bytes());
        assert!(Tokenizer::parse(&huge, 3).is_err());
    }

    #[test]
    fn encode_and_decode_guard_token_indices() {
        let tok = Tokenizer::parse(&build(&[b"<unk>", b"a", b"b"]), 3).unwrap();
        assert_eq!(tok.encode(b"a", false), alloc::vec![1]);
        // Byte fallback tokens that do not exist in a tiny vocab are skipped.
        assert!(tok.encode(&[0xff], false).is_empty());
        assert_eq!(tok.decode(0, 1, &mut [0u8; 1]), b"a");
        assert_eq!(tok.decode(0, 99, &mut [0u8; 1]), b"");
    }
}
