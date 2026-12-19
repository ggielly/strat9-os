//! Goldfish RTC wall-clock access for QEMU `virt`.
//!
//! QEMU `virt` exposes a Google Goldfish RTC at 0x0010_1000 (device-tree
//! node `rtc@101000`, compatible `google,goldfish-rtc`). Its registers
//! are 32-bit little endian:
//!
//! | Offset | Register        |
//! |--------|-----------------|
//! | 0x00   | TIME_LOW        |
//! | 0x04   | TIME_HIGH       |
//! | 0x08   | ALARM_LOW       |
//! | 0x0c   | ALARM_HIGH      |
//! | 0x10   | IRQ_ENABLED     |
//! | 0x14   | CLEAR_ALARM     |
//! | 0x18   | ALARM_STATUS    |
//! | 0x1c   | CLEAR_INTERRUPT |
//!
//! TIME is a 64-bit nanosecond counter since the Unix epoch, split over
//! two 32-bit registers. Only wall-clock reads are implemented here; the
//! RTC IRQ is left to the PLIC/timer path.

use core::sync::atomic::{AtomicU64, Ordering};

/// Goldfish RTC base address on QEMU `virt`.
pub const GOLDFISH_RTC_BASE: u64 = 0x0010_1000;

const RTC_TIME_LOW: u64 = 0x00;
const RTC_TIME_HIGH: u64 = 0x04;

const NS_PER_SECOND: u64 = 1_000_000_000;
const SECONDS_PER_DAY: u64 = 86_400;
const SECONDS_PER_HOUR: u32 = 3_600;
const SECONDS_PER_MINUTE: u32 = 60;

static BASE: AtomicU64 = AtomicU64::new(0);

/// DateTime represented by a Unix timestamp.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DateTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub nanosecond: u32,
}

impl DateTime {
    /// Convert nanoseconds since 1970-01-01T00:00:00Z to a civil date.
    pub fn from_unix_ns(ns: u64) -> Self {
        let seconds = ns / NS_PER_SECOND;
        let nanosecond = (ns % NS_PER_SECOND) as u32;
        let days = (seconds / SECONDS_PER_DAY) as i64;
        let time_of_day = (seconds % SECONDS_PER_DAY) as u32;
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: time_of_day / SECONDS_PER_HOUR,
            minute: (time_of_day / SECONDS_PER_MINUTE) % SECONDS_PER_MINUTE,
            second: time_of_day % SECONDS_PER_MINUTE,
            nanosecond,
        }
    }
}

/// Store the RTC base address. Does not touch the device.
pub fn init(base: u64) -> Result<(), &'static str> {
    if base == 0 {
        return Err("goldfish RTC base is null");
    }
    BASE.store(base, Ordering::Release);
    Ok(())
}

/// Whether the RTC has been initialized.
pub fn is_available() -> bool {
    BASE.load(Ordering::Acquire) != 0
}

/// Maximum attempts to obtain a coherent 64-bit RTC value.
const MAX_READ_RETRIES: usize = 16;

/// Read the wall clock as nanoseconds since the Unix epoch.
pub fn read_time_ns() -> Option<u64> {
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    // The counter is wider than the bus: retry until the high word is
    // stable across the low-word read. Bounded so a broken device can
    // never wedge the caller.
    for _ in 0..MAX_READ_RETRIES {
        let high = read32(base, RTC_TIME_HIGH);
        let low = read32(base, RTC_TIME_LOW);
        if read32(base, RTC_TIME_HIGH) == high {
            return Some(((high as u64) << 32) | low as u64);
        }
    }
    None
}

/// Read the wall clock as a civil date and time.
pub fn read_datetime() -> Option<DateTime> {
    read_time_ns().map(DateTime::from_unix_ns)
}

/// Read the wall clock in milliseconds since the Unix epoch.
pub fn read_time_ms() -> Option<u64> {
    read_time_ns().map(|ns| ns / 1_000_000)
}

/// Convert days since the Unix epoch to a civil (year, month, day).
///
/// Howard Hinnant's `civil_from_days` algorithm, valid for the whole
/// proleptic Gregorian calendar.
fn civil_from_days(days_since_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097; // [0, 146096]
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year as i32, month, day)
}

fn read32(base: u64, offset: u64) -> u32 {
    unsafe { core::ptr::read_volatile((base + offset) as *const u32) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_is_1970() {
        assert_eq!(
            DateTime::from_unix_ns(0),
            DateTime {
                year: 1970,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
                nanosecond: 0,
            }
        );
    }

    #[test]
    fn known_timestamp() {
        // 1700000000 s = 2023-11-14T22:13:20Z
        let datetime = DateTime::from_unix_ns(1_700_000_000 * NS_PER_SECOND);
        assert_eq!(
            (datetime.year, datetime.month, datetime.day),
            (2023, 11, 14)
        );
        assert_eq!(
            (datetime.hour, datetime.minute, datetime.second),
            (22, 13, 20)
        );
    }

    #[test]
    fn leap_day_2024() {
        // 2024-02-29T12:00:00Z = 1709208000 s
        let datetime = DateTime::from_unix_ns(1_709_208_000 * NS_PER_SECOND);
        assert_eq!((datetime.year, datetime.month, datetime.day), (2024, 2, 29));
        assert_eq!(datetime.hour, 12);
    }
}
