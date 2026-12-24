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

//! TOML-subset parser for the boot configuration.
//!
//! Supported constructs are `[[silos]]`, `[[silos.strates]]`, `key = value`,
//! inline comments and blank lines. Unknown keys (such as `cpu_features` and
//! `probe_mode`) are ignored, and unknown sections are reported and ignored
//! instead of leaking into the current silo.

use alloc::{format, string::String, vec::Vec};

use crate::{
    model::{
        Diagnostic, Family, FaultPolicy, Grant, Mode, Policy, Profile, ServicePath, Sha256Digest,
        Sid, SiloDef, StrateDef, StrateKind, StrateRef, SID_AUTO_SENTINEL,
    },
    policy::RestartPolicy,
};

/// Maximum accepted configuration size in bytes.
///
/// The boot configuration is a small declarative file; refusing oversized
/// inputs bounds every downstream allocation (silo/strate tables, path
/// strings, diagnostics) and keeps the planner's quadratic graph checks cheap.
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
/// Maximum number of `[[silos]]` tables accepted from one configuration.
pub const MAX_SILOS: usize = 256;
/// Maximum number of `[[silos.strates]]` tables accepted per silo.
pub const MAX_STRATES_PER_SILO: usize = 64;
/// Maximum accumulated diagnostics before further reports are dropped.
pub const MAX_DIAGNOSTICS: usize = 256;

/// Result of parsing one configuration buffer.
#[derive(Clone, Debug, Default)]
pub struct ParsedConfig {
    pub silos: Vec<SiloDef>,
    pub diagnostics: Vec<Diagnostic>,
    /// The `[policy]` section (defaults when absent).
    pub policy: Policy,
}

fn push_diag(out: &mut ParsedConfig, diagnostic: Diagnostic) {
    if out.diagnostics.len() < MAX_DIAGNOSTICS {
        out.diagnostics.push(diagnostic);
    }
}

/// Parses the silo configuration.
pub fn parse_config(data: &str) -> ParsedConfig {
    if data.len() > MAX_CONFIG_BYTES {
        let mut out = ParsedConfig::default();
        push_diag(
            &mut out,
            Diagnostic::new(
                0,
                format!(
                    "config: size {} exceeds maximum {} bytes, ignored\n",
                    data.len(),
                    MAX_CONFIG_BYTES
                ),
            ),
        );
        return out;
    }
    #[derive(Clone, Copy)]
    enum Section {
        /// Keys belong to the current silo.
        Silo,
        /// Keys belong to the last `[[silos.strates]]` of the current silo.
        Strate,
        /// Keys belong to the top-level `[policy]` table.
        Policy,
        /// Keys are ignored (unknown or misplaced section).
        Ignored,
    }

    let mut out = ParsedConfig::default();
    let mut current_silo: Option<SiloDef> = None;
    let mut section = Section::Silo;
    let mut current_target = StrateRef::default();
    let mut silo_count = 0usize;

    for (index, raw_line) in data.lines().enumerate() {
        let line_no = index + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line == "[[silos]]" {
            if let Some(silo) = current_silo.take() {
                out.silos.push(silo);
            }
            if silo_count >= MAX_SILOS {
                push_diag(
                    &mut out,
                    Diagnostic::new(
                        line_no,
                        format!("config: more than {} silos, remaining ignored\n", MAX_SILOS),
                    ),
                );
                break;
            }
            silo_count += 1;
            let mut silo = SiloDef::default();
            silo.line = line_no;
            current_silo = Some(silo);
            section = Section::Silo;
            current_target = StrateRef::default();
            continue;
        }

        if line == "[[silos.strates]]" {
            match current_silo.as_mut() {
                Some(silo) => {
                    if silo.strates.len() >= MAX_STRATES_PER_SILO {
                        push_diag(
                            &mut out,
                            Diagnostic::new(
                                line_no,
                                format!(
                                    "config: more than {} strates for silo {}, ignored\n",
                                    MAX_STRATES_PER_SILO, silo.name
                                ),
                            ),
                        );
                        section = Section::Ignored;
                        continue;
                    }
                    // One TOML table, one strate: a new table always starts a
                    // new definition instead of overwriting the previous one.
                    let mut strate = StrateDef::default();
                    strate.line = line_no;
                    silo.strates.push(strate);
                    current_target = StrateRef::default();
                    section = Section::Strate;
                }
                None => {
                    push_diag(
                        &mut out,
                        Diagnostic::new(
                            line_no,
                            String::from(
                                "config: [[silos.strates]] before any [[silos]], ignored\n",
                            ),
                        ),
                    );
                    section = Section::Ignored;
                }
            }
            continue;
        }

        if line == "[policy]" {
            section = Section::Policy;
            continue;
        }

        if line.starts_with('[') {
            push_diag(
                &mut out,
                Diagnostic::new(
                    line_no,
                    format!(
                        "config: unsupported section '{}', its keys are ignored\n",
                        line
                    ),
                ),
            );
            section = Section::Ignored;
            continue;
        }

        let Some(idx) = line.find('=') else {
            continue;
        };
        let key = line[..idx].trim();
        let Some(val) = parse_value(&line[idx + 1..]) else {
            push_diag(
                &mut out,
                Diagnostic::new(
                    line_no,
                    format!("config: unterminated string for key '{}', ignored\n", key),
                ),
            );
            continue;
        };

        if let Section::Policy = section {
            match key {
                "admin_allow" => {
                    out.policy.admin_allow =
                        split_list(val).into_iter().map(String::from).collect();
                }
                "target" => match Profile::from_name(val) {
                    Some(profile) => out.policy.selection.profile = profile,
                    None => push_diag(
                        &mut out,
                        Diagnostic::new(
                            line_no,
                            format!("config: unknown policy target '{}', ignored\n", val),
                        ),
                    ),
                },
                "disable" => {
                    for name in split_list(val) {
                        if !out.policy.selection.is_disabled(name) {
                            out.policy.selection.disabled.push(String::from(name));
                        }
                    }
                }
                other => push_diag(
                    &mut out,
                    Diagnostic::new(
                        line_no,
                        format!("config: unknown policy key '{}', ignored\n", other),
                    ),
                ),
            }
            continue;
        }

        let Some(silo) = current_silo.as_mut() else {
            push_diag(
                &mut out,
                Diagnostic::new(
                    line_no,
                    format!("config: key '{}' outside any [[silos]], ignored\n", key),
                ),
            );
            continue;
        };

        match section {
            Section::Silo => match key {
                "name" => silo.name = String::from(val),
                "label" => silo.label = Some(String::from(val)),
                "sid" => {
                    silo.sid = match val.parse::<u32>() {
                        Ok(SID_AUTO_SENTINEL) => Sid::Auto,
                        Ok(sid) => Sid::Fixed(sid),
                        Err(_) => Sid::Invalid(String::from(val)),
                    }
                }
                "family" => silo.family = Family::from_name(val),
                "mode" => silo.mode = Mode::parse_octal(val).ok_or_else(|| String::from(val)),
                "admin" => silo.admin = parse_toml_bool(val),
                "linux_abi" => silo.linux_abi = parse_toml_bool(val),
                "oci_bundle" => silo.oci_bundle = Some(String::from(val)),
                "graphics_enabled" => silo.graphics.enabled = parse_toml_bool(val),
                "graphics_mode" => silo.graphics.mode = String::from(val),
                "graphics_read_only" => silo.graphics.read_only = parse_toml_bool(val),
                "graphics_max_sessions" => silo.graphics.max_sessions = val.parse().unwrap_or(0),
                "graphics_session_ttl_sec" => {
                    silo.graphics.session_ttl_sec = val.parse().unwrap_or(0)
                }
                "graphics_turn_policy" => silo.graphics.turn_policy = String::from(val),
                "dma_max_domains" => silo.dma.max_domains = val.parse().unwrap_or(0),
                "dma_max_bytes" => silo.dma.max_bytes = parse_u64_auto(val).unwrap_or(0),
                "dma_iova_base" => silo.dma.iova_base = parse_u64_auto(val).unwrap_or(0),
                "dma_iova_limit" => silo.dma.iova_limit = parse_u64_auto(val).unwrap_or(0),
                "dma_fault_policy" => silo.dma.fault_policy = FaultPolicy::from_name_or_num(val),
                "restart" => match RestartPolicy::from_name(val) {
                    Some(policy) => silo.restart = policy,
                    None => push_diag(
                        &mut out,
                        Diagnostic::new(
                            line_no,
                            format!("config: unknown restart policy '{}', using 'always'\n", val),
                        ),
                    ),
                },
                "critical" => silo.critical = parse_toml_bool(val),
                "max_restarts" => silo.max_restarts = val.parse().unwrap_or(3),
                "provides" => {
                    silo.provides = service_list(val, line_no, "provides", &mut out.diagnostics)
                }
                "requires" => {
                    silo.requires = service_list(val, line_no, "requires", &mut out.diagnostics)
                }
                "sha256" => match Sha256Digest::parse(val) {
                    Some(digest) => silo.sha256 = Some(digest),
                    None => push_diag(
                        &mut out,
                        Diagnostic::new(
                            line_no,
                            format!(
                                "config: invalid sha256 '{}' for silo {}, ignored\n",
                                val, silo.name
                            ),
                        ),
                    ),
                },
                "grants" => silo.grants = grant_list(val, line_no, &mut out.diagnostics),
                _ => {}
            },
            Section::Strate => {
                if let Some(strate) = silo.strates.last_mut() {
                    match key {
                        "name" => strate.name = String::from(val),
                        "binary" => strate.binary = String::from(val),
                        "type" => strate.kind = kind_from(val, &current_target),
                        "target_strate" => {
                            current_target = StrateRef(String::from(val));
                            strate.target = current_target.clone();
                            if let StrateKind::WasmApp { runtime } = &mut strate.kind {
                                *runtime = current_target.clone();
                            }
                        }
                        "provides" => {
                            strate.provides =
                                service_list(val, line_no, "provides", &mut out.diagnostics)
                        }
                        "requires" => {
                            strate.requires =
                                service_list(val, line_no, "requires", &mut out.diagnostics)
                        }
                        "sha256" => match Sha256Digest::parse(val) {
                            Some(digest) => strate.sha256 = Some(digest),
                            None => push_diag(
                                &mut out,
                                Diagnostic::new(
                                    line_no,
                                    format!(
                                        "config: invalid sha256 '{}' for strate {}, ignored\n",
                                        val, strate.name
                                    ),
                                ),
                            ),
                        },
                        "grants" => strate.grants = grant_list(val, line_no, &mut out.diagnostics),
                        _ => {}
                    }
                }
            }
            Section::Policy | Section::Ignored => {}
        }
    }

    if let Some(silo) = current_silo {
        out.silos.push(silo);
    }
    out
}

/// Maps a configured strate type onto its [`StrateKind`].
fn kind_from(val: &str, target: &StrateRef) -> StrateKind {
    match val {
        "elf" => StrateKind::Elf,
        "wasm-runtime" => StrateKind::WasmRuntime,
        "wasm-app" => StrateKind::WasmApp {
            runtime: target.clone(),
        },
        other => StrateKind::Unknown(String::from(other)),
    }
}

/// Removes a TOML inline comment, ignoring `#` inside quoted strings.
fn strip_comment(line: &str) -> &str {
    let mut in_basic_string = false;
    let mut in_literal_string = false;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        match ch {
            '\\' if in_basic_string => escaped = !escaped,
            '"' if !in_literal_string => {
                if !escaped {
                    in_basic_string = !in_basic_string;
                }
                escaped = false;
            }
            '\'' if !in_basic_string => in_literal_string = !in_literal_string,
            '#' if !in_basic_string && !in_literal_string => return &line[..index],
            _ => escaped = false,
        }
    }
    line
}

/// Extracts the value of a `key = value` line.
///
/// Basic (`"..."`) and literal (`'...'`) strings are unquoted; anything else is
/// taken verbatim. Returns `None` for an unterminated string so the caller can
/// report the mistake instead of using half a value. Escape sequences are not
/// decoded: this configuration only carries identifiers, paths and numbers.
fn parse_value(raw: &str) -> Option<&str> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('"') {
        let mut escaped = false;
        for (index, ch) in rest.char_indices() {
            match ch {
                '\\' => escaped = !escaped,
                '"' if !escaped => return Some(&rest[..index]),
                _ => escaped = false,
            }
        }
        None
    } else if let Some(rest) = raw.strip_prefix('\'') {
        rest.find('\'').map(|end| &rest[..end])
    } else {
        Some(raw)
    }
}

fn parse_toml_bool(s: &str) -> bool {
    matches!(s, "true" | "True" | "TRUE" | "1" | "yes" | "on")
}

/// Parse a decimal or `0x`-prefixed hexadecimal u64.
fn parse_u64_auto(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// Splits a value that is either a TOML array (`["/a", "/b"]`) or a
/// comma/space separated list into bare, unquoted tokens.
fn split_list(raw: &str) -> Vec<&str> {
    let raw = raw.trim();
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    inner
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|token| token.trim().trim_matches('"').trim_matches('\''))
        .filter(|token| !token.is_empty())
        .collect()
}

/// Parses a list of service paths, reporting each invalid entry.
fn service_list(
    raw: &str,
    line: usize,
    key: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<ServicePath> {
    let mut out = Vec::new();
    for token in split_list(raw) {
        match ServicePath::parse(token) {
            Some(path) => out.push(path),
            None => {
                if diagnostics.len() < MAX_DIAGNOSTICS {
                    diagnostics.push(Diagnostic::new(
                        line,
                        format!(
                            "config: invalid service path '{}' for key '{}', ignored\n",
                            token, key
                        ),
                    ));
                }
            }
        }
    }
    out
}

/// Parses a list of grants, reporting each unknown/malformed entry.
fn grant_list(raw: &str, line: usize, diagnostics: &mut Vec<Diagnostic>) -> Vec<Grant> {
    let mut out = Vec::new();
    for token in split_list(raw) {
        match Grant::parse(token) {
            Some(grant) => out.push(grant),
            None => {
                if diagnostics.len() < MAX_DIAGNOSTICS {
                    diagnostics.push(Diagnostic::new(
                        line,
                        format!("config: unknown grant '{}', ignored\n", token),
                    ));
                }
            }
        }
    }
    out
}
