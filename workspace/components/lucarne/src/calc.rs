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

//! Arithmetic expression evaluator for the calculator application.
//!
//! Supports decimal numbers (with optional scientific exponent), `+ - * / % ^`,
//! unary `+`/`-` and parentheses. `^` is right-associative and binds tighter
//! than unary minus (`-2^2 == -4`), while its exponent may be signed
//! (`2^-2 == 0.25`). Everything is `no_std` and allocation-free while parsing.

use alloc::{format, string::String};
use core::{
    f64::consts::{LN_2, LOG2_E},
    fmt,
};

/// Error returned by [`eval`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalcError {
    /// The input contains no token (empty or whitespace only).
    Empty,
    /// A numeric literal could not be parsed.
    InvalidNumber,
    /// A character that cannot start a token was found.
    UnexpectedChar(char),
    /// A token was found where a value or operator was expected.
    UnexpectedToken,
    /// A `(` was never closed by `)`.
    UnclosedParen,
    /// A division or modulo by zero was attempted.
    DivisionByZero,
    /// The result was NaN or infinite.
    NotFinite,
}

impl fmt::Display for CalcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty expression"),
            Self::InvalidNumber => f.write_str("invalid number"),
            Self::UnexpectedChar(c) => write!(f, "unexpected character '{}'", c),
            Self::UnexpectedToken => f.write_str("unexpected token"),
            Self::UnclosedParen => f.write_str("unclosed parenthesis"),
            Self::DivisionByZero => f.write_str("division by zero"),
            Self::NotFinite => f.write_str("result is not finite"),
        }
    }
}

/// Evaluates an arithmetic expression.
///
/// # Errors
///
/// Returns a [`CalcError`] for syntax errors, division/modulo by zero, and
/// non-finite results (NaN or infinity).
pub fn eval(input: &str) -> Result<f64, CalcError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    if parser.pos == parser.bytes.len() {
        return Err(CalcError::Empty);
    }
    let value = parser.expr()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.unexpected());
    }
    if !value.is_finite() {
        return Err(CalcError::NotFinite);
    }
    Ok(value)
}

/// Formats a finite result compactly: integers without `.0`, at most 6
/// decimals with trailing zeros trimmed, and scientific notation for very
/// large or very small magnitudes.
pub fn format_result(v: f64) -> String {
    if v.is_nan() {
        return String::from("NaN");
    }
    if v.is_infinite() {
        return String::from(if v < 0.0 { "-Infinity" } else { "Infinity" });
    }
    if v == 0.0 {
        return String::from("0");
    }
    let abs = if v < 0.0 { -v } else { v };
    if abs >= 1e15 || abs < 1e-6 {
        return format_sci(v);
    }
    if trunc_f(v) == v {
        return format!("{}", v as i64);
    }
    trim_decimal(format!("{:.6}", v))
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn unexpected(&self) -> CalcError {
        match self.bytes.get(self.pos) {
            Some(&b) => {
                let c = core::str::from_utf8(&self.bytes[self.pos..])
                    .ok()
                    .and_then(|s| s.chars().next())
                    .unwrap_or(b as char);
                CalcError::UnexpectedChar(c)
            }
            None => CalcError::UnexpectedToken,
        }
    }

    fn expr(&mut self) -> Result<f64, CalcError> {
        let mut value = self.term()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'+') => {
                    self.pos += 1;
                    let rhs = self.term()?;
                    value = finite(value + rhs)?;
                }
                Some(b'-') => {
                    self.pos += 1;
                    let rhs = self.term()?;
                    value = finite(value - rhs)?;
                }
                _ => return Ok(value),
            }
        }
    }

    fn term(&mut self) -> Result<f64, CalcError> {
        let mut value = self.unary()?;
        loop {
            self.skip_ws();
            let op = match self.peek() {
                Some(b'*') => b'*',
                Some(b'/') => b'/',
                Some(b'%') => b'%',
                _ => return Ok(value),
            };
            self.pos += 1;
            let rhs = self.unary()?;
            value = match op {
                b'*' => finite(value * rhs)?,
                b'/' => {
                    if rhs == 0.0 {
                        return Err(CalcError::DivisionByZero);
                    }
                    finite(value / rhs)?
                }
                _ => {
                    if rhs == 0.0 {
                        return Err(CalcError::DivisionByZero);
                    }
                    finite(value % rhs)?
                }
            };
        }
    }

    fn unary(&mut self) -> Result<f64, CalcError> {
        self.skip_ws();
        match self.peek() {
            Some(b'+') => {
                self.pos += 1;
                self.unary()
            }
            Some(b'-') => {
                self.pos += 1;
                finite(-self.unary()?)
            }
            _ => self.power(),
        }
    }

    fn power(&mut self) -> Result<f64, CalcError> {
        let base = self.primary()?;
        self.skip_ws();
        if self.peek() == Some(b'^') {
            self.pos += 1;
            let exp = self.unary()?;
            finite(pow_f(base, exp))
        } else {
            Ok(base)
        }
    }

    fn primary(&mut self) -> Result<f64, CalcError> {
        self.skip_ws();
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                let value = self.expr()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(CalcError::UnclosedParen);
                }
                self.pos += 1;
                Ok(value)
            }
            Some(b) if b.is_ascii_digit() || b == b'.' => self.number(),
            Some(_) => Err(self.unexpected()),
            None => Err(CalcError::UnexpectedToken),
        }
    }

    fn number(&mut self) -> Result<f64, CalcError> {
        let start = self.pos;
        let mut digits = 0usize;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
                digits += 1;
            } else {
                break;
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                    digits += 1;
                } else {
                    break;
                }
            }
        }
        if digits == 0 {
            return Err(CalcError::InvalidNumber);
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            let save = self.pos;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            let mut exp_digits = 0usize;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                    exp_digits += 1;
                } else {
                    break;
                }
            }
            if exp_digits == 0 {
                self.pos = save;
                return Err(CalcError::InvalidNumber);
            }
        }
        let slice = &self.bytes[start..self.pos];
        let text = core::str::from_utf8(slice).map_err(|_| CalcError::InvalidNumber)?;
        let value = text.parse::<f64>().map_err(|_| CalcError::InvalidNumber)?;
        finite(value)
    }
}

fn finite(v: f64) -> Result<f64, CalcError> {
    if v.is_finite() {
        Ok(v)
    } else {
        Err(CalcError::NotFinite)
    }
}

fn trunc_f(x: f64) -> f64 {
    if x.is_nan() || x >= 4_503_599_627_370_496.0 || x <= -4_503_599_627_370_496.0 {
        x
    } else {
        (x as i64) as f64
    }
}

fn round_f(x: f64) -> f64 {
    if x >= 0.0 {
        trunc_f(x + 0.5)
    } else {
        trunc_f(x - 0.5)
    }
}

fn scale_2(v: f64, k: i32) -> f64 {
    if k > 1023 {
        return v * f64::INFINITY;
    }
    if k < -1074 {
        return 0.0;
    }
    if k >= -1022 {
        v * f64::from_bits(((k + 1023) as u64) << 52)
    } else {
        let high = v * f64::from_bits(1u64 << 52); // 2^-1022
        high * f64::from_bits(((k + 2045) as u64) << 52)
    }
}

fn ln_f(x: f64) -> f64 {
    let mut scaled = x;
    let mut adj = 0i32;
    if scaled < f64::MIN_POSITIVE {
        scaled *= 18_014_398_509_481_984.0; // 2^54
        adj = -54;
    }
    let bits = scaled.to_bits();
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let mantissa = f64::from_bits((1023u64 << 52) | (bits & 0x000f_ffff_ffff_ffff));
    // ln(m) via atanh series with z = (m-1)/(m+1), |z| < 1/3.
    let z = (mantissa - 1.0) / (mantissa + 1.0);
    let z2 = z * z;
    let mut term = z;
    let mut sum = 0.0;
    let mut denom = 1.0;
    for _ in 0..24 {
        sum += term / denom;
        term *= z2;
        denom += 2.0;
    }
    let exponent = (raw_exp - 1023 + adj) as f64;
    2.0 * sum + exponent * LN_2
}

fn exp_f(y: f64) -> f64 {
    if y > 709.782_712_893_384 {
        return f64::INFINITY;
    }
    if y < -745.133_219_101_941_1 {
        return 0.0;
    }
    let k = round_f(y * LOG2_E);
    let r = y - k * LN_2;
    let mut term = 1.0;
    let mut sum = 1.0;
    for n in 1..20 {
        term *= r / n as f64;
        sum += term;
    }
    scale_2(sum, k as i32)
}

fn pow_f(base: f64, exp: f64) -> f64 {
    if exp == 0.0 {
        return 1.0;
    }
    if trunc_f(exp) == exp && exp >= i32::MIN as f64 && exp <= i32::MAX as f64 {
        let n = exp as i32;
        let mut e = n.unsigned_abs();
        let mut result = 1.0f64;
        let mut b = base;
        while e > 0 {
            if e & 1 == 1 {
                result *= b;
            }
            e >>= 1;
            if e > 0 {
                b *= b;
            }
        }
        return if n < 0 { 1.0 / result } else { result };
    }
    if base < 0.0 {
        return f64::NAN;
    }
    if base == 0.0 {
        return if exp > 0.0 { 0.0 } else { f64::INFINITY };
    }
    exp_f(exp * ln_f(base))
}

fn trim_decimal(mut s: String) -> String {
    if s.contains('.') {
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
    }
    if s.is_empty() || s == "-0" {
        String::from("0")
    } else {
        s
    }
}

fn format_sci(v: f64) -> String {
    let raw = format!("{:.9e}", v);
    match raw.split_once('e') {
        Some((mant, exp)) => {
            let mant = trim_decimal(String::from(mant));
            let mut out = mant;
            out.push('e');
            out.push_str(exp);
            out
        }
        None => trim_decimal(raw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs_approx() < 1e-9
    }

    trait Approx {
        fn abs_approx(self) -> f64;
    }

    impl Approx for f64 {
        fn abs_approx(self) -> f64 {
            if self < 0.0 {
                -self
            } else {
                self
            }
        }
    }

    #[test]
    fn precedence_and_parentheses() {
        assert_eq!(eval("2+2*2").unwrap(), 6.0);
        assert_eq!(eval("(2+2)*2").unwrap(), 8.0);
        assert_eq!(eval("2+3*4-5/5").unwrap(), 13.0);
        assert_eq!(eval(" 1 + 2 * ( 3 + 4 ) ").unwrap(), 15.0);
        assert_eq!(eval("10%3").unwrap(), 1.0);
        assert_eq!(eval("10 % 4 * 2").unwrap(), 4.0);
    }

    #[test]
    fn decimals_and_scientific() {
        assert!(close(eval("0.1+0.2").unwrap(), 0.3));
        assert_eq!(eval("1.5*2").unwrap(), 3.0);
        assert_eq!(eval(".5+.5").unwrap(), 1.0);
        assert_eq!(eval("2e3").unwrap(), 2000.0);
        assert_eq!(eval("1.5e-2").unwrap(), 0.015);
    }

    #[test]
    fn unary_and_power() {
        assert_eq!(eval("-5").unwrap(), -5.0);
        assert_eq!(eval("--5").unwrap(), 5.0);
        assert_eq!(eval("+5").unwrap(), 5.0);
        assert_eq!(eval("-2^2").unwrap(), -4.0);
        assert_eq!(eval("(-2)^2").unwrap(), 4.0);
        assert_eq!(eval("2^-2").unwrap(), 0.25);
        assert_eq!(eval("2^3^2").unwrap(), 512.0);
        assert_eq!(eval("2^2^3").unwrap(), 256.0);
        assert_eq!(eval("2*(3+4)^2").unwrap(), 98.0);
        assert!(close(eval("9^0.5").unwrap(), 3.0));
        assert!(close(eval("2^0.5").unwrap(), 1.41421356237));
        assert_eq!(eval("5^0").unwrap(), 1.0);
    }

    #[test]
    fn errors() {
        assert_eq!(eval(""), Err(CalcError::Empty));
        assert_eq!(eval("   \t "), Err(CalcError::Empty));
        assert_eq!(eval("1+"), Err(CalcError::UnexpectedToken));
        assert_eq!(eval("*2"), Err(CalcError::UnexpectedChar('*')));
        assert_eq!(eval("1 2"), Err(CalcError::UnexpectedChar('2')));
        assert_eq!(eval("(1+2"), Err(CalcError::UnclosedParen));
        assert_eq!(eval("1+2)"), Err(CalcError::UnexpectedChar(')')));
        assert_eq!(eval("1/0"), Err(CalcError::DivisionByZero));
        assert_eq!(eval("5%0"), Err(CalcError::DivisionByZero));
        assert_eq!(eval("1..2"), Err(CalcError::UnexpectedChar('.')));
        assert_eq!(eval("2e"), Err(CalcError::InvalidNumber));
        assert_eq!(eval("."), Err(CalcError::InvalidNumber));
        assert_eq!(eval("0^-1"), Err(CalcError::NotFinite));
        assert_eq!(eval("10^1000"), Err(CalcError::NotFinite));
        assert_eq!(eval("(-8)^(1/3)"), Err(CalcError::NotFinite));
        assert_eq!(eval("é"), Err(CalcError::UnexpectedChar('é')));
        // Display never panics.
        assert!(!alloc::format!("{}", CalcError::DivisionByZero).is_empty());
    }

    #[test]
    fn formatting() {
        assert_eq!(format_result(2.0), "2");
        assert_eq!(format_result(-42.0), "-42");
        assert_eq!(format_result(0.0), "0");
        assert_eq!(format_result(-0.0), "0");
        assert_eq!(format_result(0.1 + 0.2), "0.3");
        assert_eq!(format_result(1.0 / 3.0), "0.333333");
        assert_eq!(format_result(123.456), "123.456");
        assert_eq!(format_result(1e20), "1e20");
        assert_eq!(format_result(1.5e-9), "1.5e-9");
        assert_eq!(format_result(f64::NAN), "NaN");
        assert_eq!(format_result(f64::INFINITY), "Infinity");
        assert_eq!(format_result(f64::NEG_INFINITY), "-Infinity");
        assert_eq!(format_result(eval("2+2*2").unwrap()), "6");
    }
}
