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

//! Decoding errors for the native display protocol.

/// Why a wire buffer could not be accepted.
///
/// `Truncated` covers both short reads and short output slices; `SizeMismatch`
/// covers a declared length that disagrees with the provided buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The buffer is shorter than the fixed fields it must contain.
    Truncated,
    /// The header magic is not `S9DP`.
    BadMagic,
    /// The protocol major/minor version is not supported.
    UnsupportedVersion,
    /// A declared length disagrees with the actual buffer length.
    SizeMismatch,
    /// Reserved flag bits are set.
    BadFlags,
    /// A field documented as reserved is non-zero.
    ReservedNonZero,
    /// `COMMIT` carries more than `MAX_RECTS` rectangles.
    TooManyRects,
    /// A computed length or coordinate extent does not fit its wire type.
    Overflow,
    /// A message targeting a surface, buffer or output carries `object_id == 0`.
    BadObject,
    /// A documented range, format, enum value or length limit was violated.
    BadValue,
    /// The opcode is not part of protocol v1 (A.3).
    UnknownOpcode,
}
