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

//! Llama-family transformer in the llama2.c checkpoint format (fp32).
//!
//! File layout: 7 × i32 header (dim, hidden_dim, n_layers, n_heads,
//! n_kv_heads, vocab_size, seq_len; a negative vocab_size means the
//! classifier is not shared with the embedding), then the fp32 tensors.

use alloc::{vec, vec::Vec};

use crate::{kernels, math, pool};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub dim: usize,
    pub hidden_dim: usize,
    pub n_layers: usize,
    pub n_heads: usize,
    pub n_kv_heads: usize,
    pub vocab_size: usize,
    pub seq_len: usize,
}

/// Offsets (in f32 words) of each tensor inside `data`.
struct Offsets {
    token_embedding: usize,
    rms_att: usize,
    wq: usize,
    wk: usize,
    wv: usize,
    wo: usize,
    rms_ffn: usize,
    w1: usize,
    w2: usize,
    w3: usize,
    rms_final: usize,
    wcls: usize,
}

pub struct Transformer {
    pub config: Config,
    data: Vec<f32>,
    off: Offsets,
    // Run state.
    x: Vec<f32>,
    xb: Vec<f32>,
    xb2: Vec<f32>,
    hb: Vec<f32>,
    hb2: Vec<f32>,
    q: Vec<f32>,
    att: Vec<f32>,
    pub logits: Vec<f32>,
    key_cache: Vec<f32>,
    value_cache: Vec<f32>,
}

#[derive(Clone, Copy)]
struct MatJob {
    out: *mut f32,
    w: *const f32,
    x: *const f32,
    n: usize,
    d: usize,
}

unsafe fn matvec_part(arg: usize, i: usize, n: usize) {
    unsafe {
        let j = &*(arg as *const MatJob);
        let (start, end) = pool::split(j.d, i, n);
        if start < end {
            kernels::matvec(
                j.out.add(start),
                j.w.add(start * j.n),
                j.x,
                j.n,
                end - start,
            );
        }
    }
}

/// Parallel `out = W(d×n) · x`.
fn matmul(out: &mut [f32], w: *const f32, x: &[f32], n: usize, d: usize) {
    let job = MatJob {
        out: out.as_mut_ptr(),
        w,
        x: x.as_ptr(),
        n,
        d,
    };
    // Below a few hundred rows the fork/join overhead dominates.
    if d < 256 || pool::threads() == 1 {
        unsafe { kernels::matvec(job.out, job.w, job.x, n, d) };
    } else {
        unsafe { pool::run(matvec_part, &job as *const MatJob as usize) };
    }
}

impl Transformer {
    /// Build from a whole checkpoint loaded as f32 words (header included).
    pub fn from_words(data: Vec<f32>) -> Result<Self, &'static str> {
        if data.len() < 7 {
            return Err("checkpoint too small");
        }
        let h = |i: usize| data[i].to_bits() as i32;
        let raw_vocab = h(5);
        let config = Config {
            dim: h(0).max(0) as usize,
            hidden_dim: h(1).max(0) as usize,
            n_layers: h(2).max(0) as usize,
            n_heads: h(3).max(1) as usize,
            n_kv_heads: h(4).max(1) as usize,
            vocab_size: raw_vocab.unsigned_abs() as usize,
            seq_len: h(6).max(0) as usize,
        };
        let shared = raw_vocab > 0;
        let c = config;
        if c.dim == 0 || c.dim % c.n_heads != 0 || c.n_heads % c.n_kv_heads != 0 {
            return Err("invalid header");
        }
        let head = c.dim / c.n_heads;
        let kv_dim = c.dim * c.n_kv_heads / c.n_heads;
        let l = c.n_layers;

        let mut p = 7;
        let mut take = |len: usize| {
            let at = p;
            p += len;
            at
        };
        let token_embedding = take(c.vocab_size * c.dim);
        let rms_att = take(l * c.dim);
        let wq = take(l * c.dim * c.dim);
        let wk = take(l * c.dim * kv_dim);
        let wv = take(l * c.dim * kv_dim);
        let wo = take(l * c.dim * c.dim);
        let rms_ffn = take(l * c.dim);
        let w1 = take(l * c.dim * c.hidden_dim);
        let w2 = take(l * c.hidden_dim * c.dim);
        let w3 = take(l * c.dim * c.hidden_dim);
        let rms_final = take(c.dim);
        take(c.seq_len * head / 2); // freq_cis_real (unused, RoPE recomputed)
        take(c.seq_len * head / 2); // freq_cis_imag
        let wcls = if shared {
            token_embedding
        } else {
            take(c.vocab_size * c.dim)
        };
        let end = if shared {
            p
        } else {
            wcls + c.vocab_size * c.dim
        };
        if end > data.len() {
            return Err("checkpoint truncated");
        }

        let off = Offsets {
            token_embedding,
            rms_att,
            wq,
            wk,
            wv,
            wo,
            rms_ffn,
            w1,
            w2,
            w3,
            rms_final,
            wcls,
        };
        Ok(Self {
            config,
            data,
            off,
            x: vec![0.0; c.dim],
            xb: vec![0.0; c.dim],
            xb2: vec![0.0; c.dim],
            hb: vec![0.0; c.hidden_dim],
            hb2: vec![0.0; c.hidden_dim],
            q: vec![0.0; c.dim],
            att: vec![0.0; c.n_heads * c.seq_len],
            logits: vec![0.0; c.vocab_size],
            key_cache: vec![0.0; l * c.seq_len * kv_dim],
            value_cache: vec![0.0; l * c.seq_len * kv_dim],
        })
    }

    fn w(&self, at: usize) -> *const f32 {
        unsafe { self.data.as_ptr().add(at) }
    }

    /// Run one token at `pos`; the result is left in `self.logits`.
    pub fn forward(&mut self, token: usize, pos: usize) {
        let c = self.config;
        let dim = c.dim;
        let hidden = c.hidden_dim;
        let head = dim / c.n_heads;
        let kv_dim = dim * c.n_kv_heads / c.n_heads;
        let kv_mul = c.n_heads / c.n_kv_heads;
        let inv_sqrt_head = 1.0 / math::sqrtf(head as f32);

        let emb = self.off.token_embedding + token * dim;
        self.x.copy_from_slice(&self.data[emb..emb + dim]);

        for l in 0..c.n_layers {
            unsafe {
                kernels::rmsnorm(
                    self.xb.as_mut_ptr(),
                    self.x.as_ptr(),
                    self.w(self.off.rms_att + l * dim),
                    dim,
                );
            }

            let cache_at = l * c.seq_len * kv_dim + pos * kv_dim;
            let wq = self.w(self.off.wq + l * dim * dim);
            let wk = self.w(self.off.wk + l * dim * kv_dim);
            let wv = self.w(self.off.wv + l * dim * kv_dim);
            matmul(&mut self.q, wq, &self.xb, dim, dim);
            matmul(
                &mut self.key_cache[cache_at..cache_at + kv_dim],
                wk,
                &self.xb,
                dim,
                kv_dim,
            );
            matmul(
                &mut self.value_cache[cache_at..cache_at + kv_dim],
                wv,
                &self.xb,
                dim,
                kv_dim,
            );

            // RoPE on q and k.
            let mut i = 0;
            while i < dim {
                let head_dim = (i % head) as f32;
                let freq = math::expf(-(head_dim / head as f32) * 9.210_340_4); // ln(10000)
                let (fci, fcr) = math::sincos(pos as f64 * freq as f64);
                let (q0, q1) = (self.q[i], self.q[i + 1]);
                self.q[i] = q0 * fcr - q1 * fci;
                self.q[i + 1] = q0 * fci + q1 * fcr;
                if i < kv_dim {
                    let k = &mut self.key_cache[cache_at..cache_at + kv_dim];
                    let (k0, k1) = (k[i], k[i + 1]);
                    k[i] = k0 * fcr - k1 * fci;
                    k[i + 1] = k0 * fci + k1 * fcr;
                }
                i += 2;
            }

            // Multi-head attention.
            let layer_cache = l * c.seq_len * kv_dim;
            for h in 0..c.n_heads {
                let q = &self.q[h * head..(h + 1) * head];
                let att = &mut self.att[h * c.seq_len..h * c.seq_len + pos + 1];
                let kv_off = (h / kv_mul) * head;
                for t in 0..=pos {
                    let k_at = layer_cache + t * kv_dim + kv_off;
                    att[t] = kernels::dot(q, &self.key_cache[k_at..k_at + head]) * inv_sqrt_head;
                }
                math::softmax(att);
                let xb = &mut self.xb[h * head..(h + 1) * head];
                xb.fill(0.0);
                for t in 0..=pos {
                    let v_at = layer_cache + t * kv_dim + kv_off;
                    kernels::axpy(xb, att[t], &self.value_cache[v_at..v_at + head]);
                }
            }

            let wo = self.w(self.off.wo + l * dim * dim);
            matmul(&mut self.xb2, wo, &self.xb, dim, dim);
            kernels::add(&mut self.x, &self.xb2);

            // SwiGLU feed-forward.
            unsafe {
                kernels::rmsnorm(
                    self.xb.as_mut_ptr(),
                    self.x.as_ptr(),
                    self.w(self.off.rms_ffn + l * dim),
                    dim,
                );
            }
            let w1 = self.w(self.off.w1 + l * dim * hidden);
            let w3 = self.w(self.off.w3 + l * dim * hidden);
            let w2 = self.w(self.off.w2 + l * dim * hidden);
            matmul(&mut self.hb, w1, &self.xb, dim, hidden);
            matmul(&mut self.hb2, w3, &self.xb, dim, hidden);
            for v in self.hb.iter_mut() {
                let s = *v;
                *v = s / (1.0 + math::expf(-s));
            }
            kernels::mul(&mut self.hb, &self.hb2);
            matmul(&mut self.xb, w2, &self.hb, hidden, dim);
            kernels::add(&mut self.x, &self.xb);
        }

        unsafe {
            let x = self.x.as_mut_ptr();
            kernels::rmsnorm(x, x, self.w(self.off.rms_final), dim);
        }
        let wcls = self.w(self.off.wcls);
        matmul(&mut self.logits, wcls, &self.x, dim, c.vocab_size);
    }
}

/// Greedy (temperature 0) or temperature sampling with an xorshift RNG.
pub fn sample(logits: &mut [f32], temperature: f32, rng: &mut u64) -> usize {
    if temperature <= 0.0 {
        let mut best = 0;
        for i in 1..logits.len() {
            if logits[i] > logits[best] {
                best = i;
            }
        }
        return best;
    }
    kernels::scale(logits, 1.0 / temperature);
    math::softmax(logits);
    *rng ^= *rng >> 12;
    *rng ^= *rng << 25;
    *rng ^= *rng >> 27;
    let r = ((rng.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 40) as f32) / 16_777_216.0;
    let mut cdf = 0.0;
    for (i, &p) in logits.iter().enumerate() {
        cdf += p;
        if r < cdf {
            return i;
        }
    }
    logits.len() - 1
}
