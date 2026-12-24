// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2023-26 Guillaume Gielly
//
// This file is part of strat9-os.
//
// strat9-os is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

//! Errors reported by the OCI bundle parser and compiler.

use crate::json::JsonError;

/// Failure while parsing or compiling an OCI bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciError {
    /// The JSON itself is malformed.
    Json(JsonError),
    /// A required field is absent.
    Missing(&'static str),
    /// A field has the wrong type, value or escapes its allowed root.
    Invalid(&'static str),
}

impl core::fmt::Display for OciError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OciError::Json(err) => write!(f, "{}", err),
            OciError::Missing(field) => write!(f, "missing field '{}'", field),
            OciError::Invalid(reason) => write!(f, "invalid config: {}", reason),
        }
    }
}
