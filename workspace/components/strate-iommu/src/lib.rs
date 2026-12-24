//! Pure helpers shared by the `strate-iommu` server binary and host tests.

#![cfg_attr(not(test), no_std)]

use core::fmt;

/// Maximum number of reserved-region/group records rendered per reply.
pub const MAX_REPORT_ENTRIES: usize = 16;

/// Clamp a kernel-reported record count to the size of the destination
/// buffer before slicing it (`count` comes from a syscall and must not be
/// trusted to be <= buffer length).
#[inline]
pub fn clamp_entry_count(count: usize, buffer_len: usize) -> usize {
    count.min(buffer_len)
}

/// Fixed-capacity UTF-8 payload writer. Writes past the capacity are
/// truncated; the position never exceeds `buffer.len()`.
pub struct PayloadWriter<'a> {
    buffer: &'a mut [u8],
    position: usize,
}

impl<'a> PayloadWriter<'a> {
    /// Create a writer over `buffer`.
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            position: 0,
        }
    }

    /// Number of bytes written so far.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Borrow the written prefix.
    pub fn written(&self) -> &[u8] {
        &self.buffer[..self.position]
    }
}

impl fmt::Write for PayloadWriter<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let available = self.buffer.len().saturating_sub(self.position);
        let length = text.len().min(available);
        self.buffer[self.position..self.position + length]
            .copy_from_slice(&text.as_bytes()[..length]);
        self.position += length;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;

    #[test]
    fn entry_count_is_clamped_to_buffer() {
        assert_eq!(clamp_entry_count(0, 16), 0);
        assert_eq!(clamp_entry_count(3, 16), 3);
        assert_eq!(clamp_entry_count(17, 16), 16);
        assert_eq!(clamp_entry_count(usize::MAX, 0), 0);
    }

    #[test]
    fn payload_writer_truncates_without_overflow() {
        let mut buf = [0u8; 8];
        let mut writer = PayloadWriter::new(&mut buf);
        write!(writer, "present=1 enabled=1").unwrap();
        assert_eq!(writer.position(), 8);
        assert_eq!(writer.written(), b"present=");
        write!(writer, "more").unwrap();
        assert_eq!(writer.position(), 8);
    }

    #[test]
    fn payload_writer_handles_empty_buffer() {
        let mut buf = [];
        let mut writer = PayloadWriter::new(&mut buf);
        let _ = write!(writer, "anything");
        assert_eq!(writer.position(), 0);
        assert!(writer.written().is_empty());
    }
}
