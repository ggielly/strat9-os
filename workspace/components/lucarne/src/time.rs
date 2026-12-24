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

//! Pure, host-tested panel clock formatting.

/// Format `seconds_of_day` as a 24-hour (`HH:MM`) or 12-hour (`H:MM AM`)
/// clock string into `out`, returning the written byte length.
///
/// 24-hour output is always 5 bytes; 12-hour output is 7 or 8 bytes, with
/// midnight and noon shown as 12 and no leading zero on the hour.
pub fn format_clock(seconds_of_day: u32, use_24h: bool, out: &mut [u8; 8]) -> usize {
    let seconds = seconds_of_day % 86_400;
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    if use_24h {
        out[0] = b'0' + (hours / 10) as u8;
        out[1] = b'0' + (hours % 10) as u8;
        out[2] = b':';
        out[3] = b'0' + (minutes / 10) as u8;
        out[4] = b'0' + (minutes % 10) as u8;
        return 5;
    }
    let (hour12, suffix) = match hours {
        0 => (12u32, b"AM"),
        1..=11 => (hours, b"AM"),
        12 => (12u32, b"PM"),
        _ => (hours - 12, b"PM"),
    };
    let mut n = 0usize;
    if hour12 >= 10 {
        out[n] = b'0' + (hour12 / 10) as u8;
        n += 1;
    }
    out[n] = b'0' + (hour12 % 10) as u8;
    n += 1;
    out[n] = b':';
    n += 1;
    out[n] = b'0' + (minutes / 10) as u8;
    n += 1;
    out[n] = b'0' + (minutes % 10) as u8;
    n += 1;
    out[n] = b' ';
    n += 1;
    out[n] = suffix[0];
    n += 1;
    out[n] = suffix[1];
    n + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt(seconds: u32, use_24h: bool) -> alloc::string::String {
        let mut buf = [0u8; 8];
        let len = format_clock(seconds, use_24h, &mut buf);
        alloc::string::String::from(core::str::from_utf8(&buf[..len]).unwrap())
    }

    #[test]
    fn formats_24h_with_leading_zeros() {
        assert_eq!(fmt(0, true), "00:00");
        assert_eq!(fmt(12 * 3600, true), "12:00");
        assert_eq!(fmt(5 * 60, true), "00:05");
        assert_eq!(fmt(23 * 3600 + 5 * 60, true), "23:05");
        assert_eq!(fmt(86_400 + 60, true), "00:01");
    }

    #[test]
    fn formats_12h_without_hour_leading_zero() {
        assert_eq!(fmt(0, false), "12:00 AM");
        assert_eq!(fmt(5 * 60, false), "12:05 AM");
        assert_eq!(fmt(11 * 3600 + 59 * 60, false), "11:59 AM");
        assert_eq!(fmt(12 * 3600, false), "12:00 PM");
        assert_eq!(fmt(23 * 3600 + 5 * 60, false), "11:05 PM");
        assert_eq!(fmt(9 * 3600 + 7 * 60, false), "9:07 AM");
    }

    #[test]
    fn returns_exact_lengths() {
        let mut buf = [0u8; 8];
        assert_eq!(format_clock(0, true, &mut buf), 5);
        assert_eq!(format_clock(9 * 3600, false, &mut buf), 7);
        assert_eq!(format_clock(0, false, &mut buf), 8);
        assert_eq!(format_clock(23 * 3600, false, &mut buf), 8);
    }
}
