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

//! Errors for the normalized input protocol.

/// Why a wire buffer could not be accepted, or a value could not be encoded.
///
/// `Truncated` covers a short input buffer and an undersized output slice;
/// `SizeMismatch` covers a buffer longer than the declared length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    /// The buffer is shorter than the fields it must contain.
    Truncated,
    /// The buffer is longer than the exact declared length.
    SizeMismatch,
    /// A documented range, length or enum value was violated.
    BadValue,
    /// A flag bit is set where the format forbids it.
    BadFlags,
    /// A value does not fit the documented narrower type (motion coordinate).
    Overflow,
    /// `event_type` is not one of the defined event types.
    UnknownEvent,
    /// A `TEXT` payload is not valid UTF-8.
    NotUtf8,
    /// An `InputBatch` declares more than [`crate::MAX_INPUT_RECORDS`] records.
    TooManyRecords,
    /// A subscription path exceeds [`crate::MAX_SUBSCRIBE_PATH`] bytes.
    PathTooLong,
}
