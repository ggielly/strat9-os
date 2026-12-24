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
//! Bounded pure image decoders for binary/ASCII PPM and uncompressed BMP.
//!
//! Every input is treated as untrusted: dimensions, pixel counts, row
//! strides, offsets and allocations are validated with checked arithmetic and
//! malformed or truncated data never panics.

use alloc::vec::Vec;
use core::fmt;

/// Largest accepted width or height, in pixels.
pub const MAX_DIMENSION: u32 = 2048;
/// Largest accepted total pixel count.
pub const MAX_PIXELS: u64 = 2_000_000;

/// Decoded image in row-major RGBA8888 layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbaImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// Reason an image could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageError {
    /// The container format or encoding is not supported.
    Unsupported,
    /// The input ended before the expected header or pixel data.
    Truncated,
    /// A header field is malformed.
    InvalidHeader,
    /// A PPM header uses a maxval other than 255.
    InvalidMaxval(u32),
    /// The image exceeds the dimension, pixel or allocation limits.
    TooLarge,
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("unsupported image format"),
            Self::Truncated => f.write_str("truncated image data"),
            Self::InvalidHeader => f.write_str("invalid image header"),
            Self::InvalidMaxval(v) => write!(f, "unsupported PPM maxval {}", v),
            Self::TooLarge => f.write_str("image too large"),
        }
    }
}

/// Decode a PPM (P6 or P3) or uncompressed BMP (24/32-bit BI_RGB) image.
///
/// # Errors
///
/// Returns [`ImageError::Unsupported`] for other formats, [`ImageError::Truncated`]
/// for short input, and header/limit errors for malformed or oversized images.
pub fn decode(data: &[u8]) -> Result<RgbaImage, ImageError> {
    if data.len() < 2 {
        return Err(ImageError::Truncated);
    }
    if data.starts_with(b"P6") {
        decode_ppm(data, true)
    } else if data.starts_with(b"P3") {
        decode_ppm(data, false)
    } else if data.starts_with(b"BM") {
        decode_bmp(data)
    } else {
        Err(ImageError::Unsupported)
    }
}

fn validate_dims(width: u32, height: u32) -> Result<u64, ImageError> {
    if width == 0 || height == 0 {
        return Err(ImageError::InvalidHeader);
    }
    if width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(ImageError::TooLarge);
    }
    let pixels = (width as u64)
        .checked_mul(height as u64)
        .ok_or(ImageError::TooLarge)?;
    if pixels > MAX_PIXELS {
        return Err(ImageError::TooLarge);
    }
    Ok(pixels)
}

fn alloc_pixels(len: usize) -> Result<Vec<u8>, ImageError> {
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| ImageError::TooLarge)?;
    out.resize(len, 0);
    Ok(out)
}

fn rgba_len(pixels: u64) -> Result<usize, ImageError> {
    let bytes = pixels.checked_mul(4).ok_or(ImageError::TooLarge)?;
    usize::try_from(bytes).map_err(|_| ImageError::TooLarge)
}

fn next_token<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8], ImageError> {
    loop {
        while let Some(&b) = data.get(*pos) {
            if b.is_ascii_whitespace() {
                *pos += 1;
            } else {
                break;
            }
        }
        if data.get(*pos) == Some(&b'#') {
            while let Some(&b) = data.get(*pos) {
                *pos += 1;
                if b == b'\n' {
                    break;
                }
            }
            continue;
        }
        break;
    }
    let start = *pos;
    while let Some(&b) = data.get(*pos) {
        if b.is_ascii_whitespace() || b == b'#' {
            break;
        }
        *pos += 1;
    }
    if *pos == start {
        return Err(ImageError::Truncated);
    }
    Ok(&data[start..*pos])
}

fn parse_ppm_u32(token: &[u8]) -> Result<u32, ImageError> {
    if token.is_empty() {
        return Err(ImageError::InvalidHeader);
    }
    let mut value = 0u64;
    for &b in token {
        if !b.is_ascii_digit() {
            return Err(ImageError::InvalidHeader);
        }
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(ImageError::InvalidHeader)?;
        if value > u32::MAX as u64 {
            return Err(ImageError::InvalidHeader);
        }
    }
    Ok(value as u32)
}

fn decode_ppm(data: &[u8], binary: bool) -> Result<RgbaImage, ImageError> {
    let mut pos = 0usize;
    let magic = next_token(data, &mut pos)?;
    let expected = if binary {
        b"P6".as_slice()
    } else {
        b"P3".as_slice()
    };
    if magic != expected {
        return Err(ImageError::Unsupported);
    }
    let width = parse_ppm_u32(next_token(data, &mut pos)?)?;
    let height = parse_ppm_u32(next_token(data, &mut pos)?)?;
    let maxval = parse_ppm_u32(next_token(data, &mut pos)?)?;
    if maxval != 255 {
        return Err(ImageError::InvalidMaxval(maxval));
    }
    let pixel_count = validate_dims(width, height)?;
    let out_len = rgba_len(pixel_count)?;
    let mut out = alloc_pixels(out_len)?;

    if binary {
        let sep = *data.get(pos).ok_or(ImageError::Truncated)?;
        if !sep.is_ascii_whitespace() {
            return Err(ImageError::InvalidHeader);
        }
        pos += 1;
        if sep == b'\r' && data.get(pos) == Some(&b'\n') {
            pos += 1;
        }
        let raster_len_u64 = pixel_count.checked_mul(3).ok_or(ImageError::TooLarge)?;
        let raster_len = usize::try_from(raster_len_u64).map_err(|_| ImageError::TooLarge)?;
        let end = pos.checked_add(raster_len).ok_or(ImageError::Truncated)?;
        let raster = data.get(pos..end).ok_or(ImageError::Truncated)?;
        for (dst, src) in out.chunks_exact_mut(4).zip(raster.chunks_exact(3)) {
            dst[0] = src[0];
            dst[1] = src[1];
            dst[2] = src[2];
            dst[3] = 255;
        }
    } else {
        for dst in out.chunks_exact_mut(4) {
            for channel in dst.iter_mut().take(3) {
                let value = parse_ppm_u32(next_token(data, &mut pos)?)?;
                if value > 255 {
                    return Err(ImageError::InvalidHeader);
                }
                *channel = value as u8;
            }
            dst[3] = 255;
        }
    }

    Ok(RgbaImage {
        width,
        height,
        pixels: out,
    })
}

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = data.get(offset..end)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = data.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn decode_bmp(data: &[u8]) -> Result<RgbaImage, ImageError> {
    if data.len() < 14 {
        return Err(ImageError::Truncated);
    }
    if !data.starts_with(b"BM") {
        return Err(ImageError::Unsupported);
    }
    let data_offset = le_u32(data, 10).ok_or(ImageError::Truncated)? as u64;
    let dib_size = le_u32(data, 14).ok_or(ImageError::Truncated)?;
    if dib_size < 40 {
        return Err(ImageError::InvalidHeader);
    }
    let dib_end = 14u64
        .checked_add(dib_size as u64)
        .ok_or(ImageError::InvalidHeader)?;
    if dib_end > data.len() as u64 {
        return Err(ImageError::Truncated);
    }
    if data_offset < dib_end {
        return Err(ImageError::InvalidHeader);
    }
    let width_raw = le_u32(data, 18).ok_or(ImageError::Truncated)? as i32;
    let height_raw = le_u32(data, 22).ok_or(ImageError::Truncated)? as i32;
    let planes = le_u16(data, 26).ok_or(ImageError::Truncated)?;
    let bpp = le_u16(data, 28).ok_or(ImageError::Truncated)?;
    let compression = le_u32(data, 30).ok_or(ImageError::Truncated)?;
    if width_raw <= 0 {
        return Err(ImageError::InvalidHeader);
    }
    let width = width_raw as u32;
    let (height, top_down) = if height_raw < 0 {
        let abs = height_raw.checked_neg().ok_or(ImageError::TooLarge)?;
        (abs as u32, true)
    } else if height_raw == 0 {
        return Err(ImageError::InvalidHeader);
    } else {
        (height_raw as u32, false)
    };
    if planes != 1 {
        return Err(ImageError::InvalidHeader);
    }
    if bpp != 24 && bpp != 32 {
        return Err(ImageError::Unsupported);
    }
    if compression != 0 {
        return Err(ImageError::Unsupported);
    }
    let pixel_count = validate_dims(width, height)?;
    let out_len = rgba_len(pixel_count)?;

    let bytes_per_pixel = (bpp / 8) as u64;
    let row_bits = (width as u64)
        .checked_mul(bpp as u64)
        .ok_or(ImageError::TooLarge)?;
    let stride = row_bits.checked_add(31).ok_or(ImageError::TooLarge)? / 32;
    let stride = stride.checked_mul(4).ok_or(ImageError::TooLarge)?;
    let pixel_bytes = stride
        .checked_mul(height as u64)
        .ok_or(ImageError::TooLarge)?;
    let offset = usize::try_from(data_offset).map_err(|_| ImageError::Truncated)?;
    let available = data
        .len()
        .checked_sub(offset)
        .ok_or(ImageError::Truncated)?;
    if (available as u64) < pixel_bytes {
        return Err(ImageError::Truncated);
    }
    let stride = usize::try_from(stride).map_err(|_| ImageError::TooLarge)?;
    let row_pixels = usize::try_from(width as u64).map_err(|_| ImageError::TooLarge)?;
    let row_dst_bytes = row_pixels.checked_mul(4).ok_or(ImageError::TooLarge)?;
    let height_usize = height as usize;
    let bpp_bytes = bytes_per_pixel as usize;
    let mut out = alloc_pixels(out_len)?;

    for (y, dst_row) in out.chunks_exact_mut(row_dst_bytes).enumerate() {
        let src_row_index = if top_down {
            y
        } else {
            height_usize
                .checked_sub(1)
                .and_then(|v| v.checked_sub(y))
                .ok_or(ImageError::InvalidHeader)?
        };
        let row_offset = src_row_index
            .checked_mul(stride)
            .and_then(|v| v.checked_add(offset))
            .ok_or(ImageError::Truncated)?;
        let row_end = row_offset
            .checked_add(stride)
            .ok_or(ImageError::Truncated)?;
        let row = data.get(row_offset..row_end).ok_or(ImageError::Truncated)?;
        for (src, dst) in row.chunks_exact(bpp_bytes).zip(dst_row.chunks_exact_mut(4)) {
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = if bpp == 32 { src[3] } else { 255 };
        }
    }

    Ok(RgbaImage {
        width,
        height,
        pixels: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn bmp(width: i32, height: i32, bpp: u16, compression: u32, pixels: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"BM");
        let size = 54usize.checked_add(pixels.len()).unwrap_or(54);
        out.extend_from_slice(&(size as u32).to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&54u32.to_le_bytes());
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&bpp.to_le_bytes());
        out.extend_from_slice(&compression.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(pixels);
        out
    }

    #[test]
    fn decodes_p6_with_comment() {
        let data = b"P6\n# comment\n2 1\n255\n\x01\x02\x03\x04\x05\x06";
        let img = decode(data).unwrap();
        assert_eq!((img.width, img.height), (2, 1));
        assert_eq!(img.pixels, [1, 2, 3, 255, 4, 5, 6, 255]);
    }

    #[test]
    fn rejects_truncated_p6_pixels() {
        let data = b"P6\n2 1\n255\n\x01\x02\x03\x04\x05";
        assert_eq!(decode(data), Err(ImageError::Truncated));
    }

    #[test]
    fn rejects_bad_ppm_maxval() {
        let data = b"P6\n1 1\n65535\n\x01\x02\x03";
        assert_eq!(decode(data), Err(ImageError::InvalidMaxval(65535)));
    }

    #[test]
    fn rejects_zero_and_oversized_ppm_dimensions() {
        assert_eq!(decode(b"P6\n0 1\n255\n"), Err(ImageError::InvalidHeader));
        assert_eq!(decode(b"P6\n2049 1\n255\n"), Err(ImageError::TooLarge));
        // 2000 x 1001 exceeds MAX_PIXELS while each dimension is <= 2048.
        assert_eq!(decode(b"P6\n2000 1001\n255\n"), Err(ImageError::TooLarge));
    }

    #[test]
    fn decodes_p3_ascii_with_comment() {
        let data = b"P3\n# two pixels\n2 1\n255\n255 0 10 # inline\n20 30 40";
        let img = decode(data).unwrap();
        assert_eq!((img.width, img.height), (2, 1));
        assert_eq!(img.pixels, [255, 0, 10, 255, 20, 30, 40, 255]);
    }

    #[test]
    fn rejects_truncated_p3_samples() {
        let data = b"P3\n2 1\n255\n255 0 10 20 30";
        assert_eq!(decode(data), Err(ImageError::Truncated));
        let out_of_range = b"P3\n1 1\n255\n256 0 0";
        assert_eq!(decode(out_of_range), Err(ImageError::InvalidHeader));
    }

    #[test]
    fn decodes_bmp24_bottom_up_with_padding() {
        // 3x2, 24bpp: each row is 9 bytes padded to 12. File rows are bottom-up.
        let mut pixels = Vec::new();
        // Bottom row (written first): blue-ish BGR pixels plus 3 padding bytes.
        let bottom = [10, 20, 30, 40, 50, 60, 70, 80, 90, 0, 0, 0];
        // Top row: BGR pixels plus padding.
        let top = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 0, 0];
        pixels.extend_from_slice(&bottom);
        pixels.extend_from_slice(&top);
        let img = decode(&bmp(3, 2, 24, 0, &pixels)).unwrap();
        assert_eq!((img.width, img.height), (3, 2));
        assert_eq!(
            img.pixels,
            [
                3, 2, 1, 255, 6, 5, 4, 255, 9, 8, 7, 255, 30, 20, 10, 255, 60, 50, 40, 255, 90, 80,
                70, 255,
            ]
        );
    }

    #[test]
    fn decodes_bmp32_top_down_with_alpha() {
        let pixels = [
            1, 2, 3, 4, 5, 6, 7, 8, // top row: 2 pixels
            9, 10, 11, 12, 13, 14, 15, 16, // bottom row: 2 pixels
        ];
        let img = decode(&bmp(2, -2, 32, 0, &pixels)).unwrap();
        assert_eq!((img.width, img.height), (2, 2));
        assert_eq!(
            img.pixels,
            [3, 2, 1, 4, 7, 6, 5, 8, 11, 10, 9, 12, 15, 14, 13, 16,]
        );
    }

    #[test]
    fn rejects_bmp_rle_and_bad_bpp() {
        let pixels = [0u8; 16];
        assert_eq!(
            decode(&bmp(2, 2, 24, 1, &pixels)),
            Err(ImageError::Unsupported)
        );
        assert_eq!(
            decode(&bmp(2, 2, 16, 0, &pixels)),
            Err(ImageError::Unsupported)
        );
        assert_eq!(
            decode(&bmp(2, 2, 32, 3, &pixels)),
            Err(ImageError::Unsupported)
        );
    }

    #[test]
    fn rejects_truncated_bmp_pixels() {
        let pixels = [0u8; 7];
        assert_eq!(
            decode(&bmp(2, 2, 24, 0, &pixels)),
            Err(ImageError::Truncated)
        );
        let mut short = bmp(1, 1, 24, 0, &[1, 2, 3]);
        short.truncate(20);
        assert_eq!(decode(&short), Err(ImageError::Truncated));
    }

    #[test]
    fn rejects_invalid_bmp_headers() {
        let pixels = [0u8; 16];
        assert_eq!(
            decode(&bmp(0, 1, 24, 0, &pixels)),
            Err(ImageError::InvalidHeader)
        );
        assert_eq!(
            decode(&bmp(1, 0, 24, 0, &pixels)),
            Err(ImageError::InvalidHeader)
        );
        assert_eq!(
            decode(&bmp(2049, 1, 24, 0, &pixels)),
            Err(ImageError::TooLarge)
        );
    }

    #[test]
    fn rejects_unsupported_formats_and_empty_input() {
        assert_eq!(decode(b""), Err(ImageError::Truncated));
        assert_eq!(decode(b"PNG\x89..."), Err(ImageError::Unsupported));
        assert_eq!(decode(b"\xff\xd8\xff"), Err(ImageError::Unsupported));
        assert_eq!(decode(b"P5\n1 1\n255\n\x00"), Err(ImageError::Unsupported));
    }
}
