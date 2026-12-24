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

//! strate-llm: CPU LLM inference strate (llama2.c fp32 checkpoints).
//!
//! AVX2/FMA kernels in assembly, matmuls fanned out over a futex-backed
//! worker pool. Falls back to scalar code when AVX2/FMA is unavailable.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

mod kernels;
mod math;
mod model;
mod pool;

use alloc::{format, vec::Vec};
use core::{alloc::Layout, panic::PanicInfo};
use strat9_syscall::{call, data::TimeSpec};
use talc::*;
use strate_llm::tokenizer;

const MODEL_PATH: &str = "/initfs/llm/model.bin";
const TOKENIZER_PATH: &str = "/initfs/llm/tokenizer.bin";
const PROMPT: &[u8] = b"Once upon a time";
const STEPS: usize = 256;
const TEMPERATURE: f32 = 0.0;

struct BrkGrower;

impl OomHandler for BrkGrower {
    fn handle_oom(talc: &mut Talc<Self>, layout: Layout) -> Result<(), ()> {
        let current = call::brk(0).map_err(|_| ())?;
        let need = layout
            .size()
            .max(layout.align())
            .checked_add(1 << 20)
            .ok_or(())?;
        let growth = need & !4095;
        let target = current.checked_add(growth).ok_or(())?;
        let new = call::brk(target).map_err(|_| ())?;
        let actual = new.saturating_sub(current);
        if actual == 0 || new < current {
            return Err(());
        }
        unsafe {
            talc.claim(Span::from_base_size(current as *mut u8, actual))
                .map_err(|_| ())?;
        }
        Ok(())
    }
}

#[global_allocator]
static ALLOCATOR: Talck<spin::Mutex<()>, BrkGrower> = Talck::new(Talc::new(BrkGrower));

#[alloc_error_handler]
fn alloc_error(_layout: Layout) -> ! {
    let _ = call::debug_log(b"[strate-llm] fatal: out of memory\n");
    call::exit_group(12);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("strate-llm", info);
}

fn log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
}

fn now_ns() -> u64 {
    let mut ts = TimeSpec::zero();
    let _ = call::clock_gettime(strat9_syscall::CLOCK_MONOTONIC, &mut ts);
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Read a whole file into a buffer of `T` words (keeps f32 alignment).
fn read_file<T: Copy + Default>(path: &str) -> Result<(Vec<T>, usize), &'static str> {
    const CHUNK: usize = 1 << 20;
    let fd = call::openat(0, path, 0x1, 0).map_err(|_| "open failed")?;
    let word = core::mem::size_of::<T>();
    let mut buf: Vec<T> = Vec::new();
    let mut len = 0usize; // bytes
    loop {
        let next = len.checked_add(CHUNK).ok_or("file too large")?;
        let need = next.div_ceil(word);
        if buf.len() < need {
            buf.resize(need, T::default());
        }
        let total = buf
            .len()
            .checked_mul(word)
            .ok_or("file too large")?;
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, total)
        };
        let avail = total.saturating_sub(len).min(CHUNK);
        if avail == 0 {
            let _ = call::close(fd);
            return Err("file too large");
        }
        match call::read(fd, &mut bytes[len..len + avail]) {
            Ok(0) => break,
            Ok(n) => {
                let n = core::cmp::min(n, avail);
                len += n;
            }
            Err(_) => {
                let _ = call::close(fd);
                return Err("read failed");
            }
        }
    }
    let _ = call::close(fd);
    buf.truncate(len.div_ceil(word));
    Ok((buf, len))
}

fn run() -> Result<(), &'static str> {
    let avx2 = kernels::init();
    log(&format!(
        "[strate-llm] kernels: {}\n",
        if avx2 {
            "AVX2+FMA (asm)"
        } else {
            "scalar (no AVX2/FMA or OS state disabled)"
        }
    ));

    let (words, bytes) = read_file::<f32>(MODEL_PATH)?;
    log(&format!(
        "[strate-llm] model {} ({} MiB)\n",
        MODEL_PATH,
        bytes >> 20
    ));
    let mut tf = model::Transformer::from_words(words)?;
    let c = tf.config;
    log(&format!("[strate-llm] {:?}\n", c));

    let (tok_bytes, _) = read_file::<u8>(TOKENIZER_PATH)?;
    let tok = tokenizer::Tokenizer::parse(&tok_bytes, c.vocab_size)?;
    drop(tok_bytes);

    let threads = pool::init(pool::logical_cpus());
    log(&format!("[strate-llm] {} worker thread(s)\n", threads));

    let prompt = tok.encode(PROMPT, true);
    if prompt.is_empty() {
        return Err("empty prompt");
    }
    let steps = STEPS.min(c.seq_len);
    let mut rng = now_ns() | 1;
    let mut token = prompt[0];
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    let mut start = 0;
    let mut generated = 0usize;

    for pos in 0..steps {
        tf.forward(token, pos);
        let next = if pos + 1 < prompt.len() {
            prompt[pos + 1]
        } else {
            model::sample(&mut tf.logits, TEMPERATURE, &mut rng)
        };
        if pos == 0 {
            start = now_ns(); // skip the first (cold) step in the timing
        } else {
            generated += 1;
        }
        if next == tokenizer::BOS || next == tokenizer::EOS {
            break;
        }
        out.extend_from_slice(tok.decode(token, next, &mut byte));
        if out.len() >= 64 || out.contains(&b'\n') {
            let _ = call::debug_log(&out);
            out.clear();
        }
        token = next;
    }
    if !out.is_empty() {
        let _ = call::debug_log(&out);
    }
    let elapsed = now_ns().saturating_sub(start).max(1);
    let tps_x100 = generated as u64 * 100_000_000_000 / elapsed;
    log(&format!(
        "\n[strate-llm] {} tokens, {}.{:02} tok/s\n",
        generated,
        tps_x100 / 100,
        tps_x100 % 100
    ));
    Ok(())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    match run() {
        Ok(()) => call::exit_group(0),
        Err(e) => {
            log(&format!("[strate-llm] error: {}\n", e));
            call::exit_group(1)
        }
    }
}
