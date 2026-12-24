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

//! Exhaustive, table-driven host coverage for the public `init-config` API.

use init_config::{
    build_plan, build_plan_with_policy, build_plan_with_reserved, build_plan_with_reserved_live,
    classify, ensure_required_silos, merge_overlay, parse_config, sha256, sha256_hex,
    validate_silo, validate_silo_with_allowlist, Backoff, BootPlan, ExitKind, Family, Grant,
    GrantKind, Mode, PciAddress, PlannedKind, Policy, Profile, RestartBudget, RestartPolicy,
    Selection, ServicePath, Sha256Digest, Sid, SiloDef, StrateKind, DEFAULT_ADMIN_ALLOW,
    SID_AUTO_SENTINEL, SID_SYSTEM_FIRST, SID_USER_FIRST,
};

macro_rules! table_test {
    ($name:ident, $cases:expr, |$case:ident| $body:block) => {
        #[test]
        fn $name() {
            let cases = $cases;
            for $case in cases {
                $body
            }
        }
    };
}

fn one_silo(toml: &str) -> SiloDef {
    let mut parsed = parse_config(toml);
    assert_eq!(parsed.silos.len(), 1, "config: {toml}");
    parsed.silos.remove(0)
}

fn plan_of(toml: &str) -> BootPlan {
    let parsed = parse_config(toml);
    build_plan(parsed.silos, parsed.diagnostics)
}

fn plan_with_policy(toml: &str) -> BootPlan {
    let parsed = parse_config(toml);
    build_plan_with_policy(parsed.silos, parsed.diagnostics, parsed.policy)
}

fn plan_with_reserved(toml: &str, reserved: &[u32]) -> BootPlan {
    let parsed = parse_config(toml);
    build_plan_with_reserved(parsed.silos, parsed.diagnostics, parsed.policy, reserved)
}

fn names(plan: &BootPlan) -> Vec<&str> {
    plan.silos.iter().map(|silo| silo.name.as_str()).collect()
}

fn position(plan: &BootPlan, name: &str) -> usize {
    plan.silos
        .iter()
        .position(|silo| silo.name == name)
        .unwrap_or_else(|| panic!("{name} missing from plan: {:?}", names(plan)))
}

fn planned<'a>(plan: &'a BootPlan, name: &str) -> Option<&'a init_config::PlannedSilo> {
    plan.silos.iter().find(|silo| silo.name == name)
}

fn has_diagnostic(plan: &BootPlan, needle: &str) -> bool {
    plan.diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains(needle))
}

fn allow(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| String::from(*name)).collect()
}

fn silo_def(name: &str, family: &str, mode: &str) -> SiloDef {
    SiloDef {
        line: 7,
        name: String::from(name),
        family: Family::from_name(family),
        mode: Mode::parse_octal(mode).ok_or_else(|| String::from(mode)),
        ..SiloDef::default()
    }
}

// ---------------------------------------------------------------------------
// Mode subset matrix and octal parsing
// ---------------------------------------------------------------------------

#[test]
fn mode_subset_exhaustive_512_by_512_matrix() {
    for left in 0u16..0o1000 {
        for right in 0u16..0o1000 {
            let expected = left & !right & 0o777 == 0;
            assert_eq!(
                Mode(left).is_subset_of(&Mode(right)),
                expected,
                "left={left:o}, right={right:o}"
            );
        }
    }
}

table_test!(
    mode_subset_zero_is_universal,
    [
        (0o000, 0o000),
        (0o001, 0o002),
        (0o004, 0o010),
        (0o076, 0o700),
        (0o777, 0o006),
    ],
    |case| {
        let (other, _) = case;
        assert!(Mode(0).is_subset_of(&Mode(other)));
    }
);

table_test!(
    mode_subset_identical_modes,
    [0o000, 0o001, 0o007, 0o070, 0o700, 0o076, 0o777],
    |mode| {
        assert!(Mode(mode).is_subset_of(&Mode(mode)));
    }
);

table_test!(
    mode_subset_rejects_each_missing_bit,
    [
        (0o001, 0o002),
        (0o002, 0o001),
        (0o004, 0o003),
        (0o010, 0o007),
        (0o020, 0o057),
        (0o040, 0o037),
        (0o100, 0o077),
        (0o200, 0o577),
        (0o400, 0o377),
    ],
    |case| {
        let (left, right) = case;
        assert!(!Mode(left).is_subset_of(&Mode(right)));
    }
);

table_test!(
    mode_subset_combines_independent_groups,
    [
        (0o001, 0o777, true),
        (0o040, 0o777, true),
        (0o100, 0o777, true),
        (0o041, 0o777, true),
        (0o101, 0o777, true),
        (0o041, 0o437, false),
        (0o101, 0o736, false),
    ],
    |case| {
        let (left, right, expected) = case;
        assert_eq!(Mode(left).is_subset_of(&Mode(right)), expected);
    }
);

table_test!(
    mode_subset_ignores_bits_above_nine,
    [
        (0o1000, 0o000, true),
        (0o1777, 0o777, true),
        (0o1001, 0o000, false),
        (0o1000, 0o1000, true),
    ],
    |case| {
        let (left, right, expected) = case;
        assert_eq!(Mode(left).is_subset_of(&Mode(right)), expected);
    }
);

table_test!(
    mode_parse_zero_forms,
    [("0", 0), ("00", 0), ("000", 0), ("0o0", 0), ("0o000", 0)],
    |case| {
        let (text, value) = case;
        assert_eq!(Mode::parse_octal(text), Some(Mode(value)));
    }
);

table_test!(
    mode_parse_representative_octal,
    [
        ("1", 0o001),
        ("7", 0o007),
        ("10", 0o010),
        ("76", 0o076),
        ("076", 0o076),
        ("0o76", 0o076),
        ("777", 0o777),
        ("0o777", 0o777),
    ],
    |case| {
        let (text, value) = case;
        assert_eq!(Mode::parse_octal(text), Some(Mode(value)));
    }
);

#[test]
fn mode_parse_all_512_values_with_both_prefixes() {
    for value in 0u16..0o1000 {
        let bare = format!("{value:o}");
        let prefixed = format!("0o{value:o}");
        assert_eq!(Mode::parse_octal(&bare), Some(Mode(value)), "{bare}");
        assert_eq!(
            Mode::parse_octal(&prefixed),
            Some(Mode(value)),
            "{prefixed}"
        );
    }
}

table_test!(
    mode_parse_preserves_values_above_nine_bits,
    [
        ("1000", 0o1000),
        ("0o1000", 0o1000),
        ("1777", 0o1777),
        ("100000", 0o100000),
        ("177777", u16::MAX),
    ],
    |case| {
        let (text, value) = case;
        assert_eq!(Mode::parse_octal(text), Some(Mode(value)));
    }
);

table_test!(
    mode_parse_rejects_digit_eight_or_nine,
    ["8", "9", "078", "0o8", "0o79", "128", "999"],
    |text| {
        assert_eq!(Mode::parse_octal(text), None, "{text}");
    }
);

table_test!(
    mode_parse_rejects_empty_and_negative,
    ["", "-1", "-0", "0o", "0o-1"],
    |text| {
        assert_eq!(Mode::parse_octal(text), None, "{text:?}");
    }
);

table_test!(
    mode_parse_rejects_whitespace,
    [" 76", "76 ", "7 6", "\t76", "76\n", "0o 76"],
    |text| {
        assert_eq!(Mode::parse_octal(text), None, "{text:?}");
    }
);

table_test!(
    mode_parse_rejects_uppercase_prefix,
    ["0O76", "0O0", "0O777"],
    |text| {
        assert_eq!(Mode::parse_octal(text), None, "{text}");
    }
);

table_test!(
    mode_parse_accepts_unsigned_plus,
    [("+0", 0), ("+7", 0o007), ("0o+76", 0o076)],
    |case| {
        let (text, value) = case;
        assert_eq!(Mode::parse_octal(text), Some(Mode(value)));
    }
);

table_test!(
    mode_parse_rejects_u16_overflow,
    ["200000", "0o200000", "777777", "1000000"],
    |text| {
        assert_eq!(Mode::parse_octal(text), None, "{text}");
    }
);

// ---------------------------------------------------------------------------
// ServicePath boundaries and whitespace
// ---------------------------------------------------------------------------

table_test!(
    service_path_accepts_absolute_shapes,
    [
        "/",
        "/a",
        "/a/b",
        "//a",
        "/a/",
        "/a:b#c?d=e",
        "/.hidden",
        "/a//b"
    ],
    |text| {
        let path = ServicePath::parse(text).expect(text);
        assert_eq!(path.as_str(), text);
    }
);

table_test!(
    service_path_accepts_exact_byte_boundaries,
    [127usize, 128],
    |len| {
        let text = format!("/{}", "a".repeat(len - 1));
        assert_eq!(text.len(), len);
        assert_eq!(ServicePath::parse(&text).unwrap().as_str(), text);
    }
);

table_test!(
    service_path_rejects_overlong_values,
    [129usize, 130, 256, 1024],
    |len| {
        let text = format!("/{}", "a".repeat(len - 1));
        assert!(ServicePath::parse(&text).is_none(), "len={len}");
    }
);

table_test!(
    service_path_rejects_empty_and_relative,
    ["", "a", "a/b", ".", "..", "~/a", "C:/a"],
    |text| {
        assert!(ServicePath::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    service_path_rejects_ascii_spaces,
    ["/a b", " /a", "/a ", "/ ", "/a\tb", "/a\nb", "/a\rb"],
    |text| {
        assert!(ServicePath::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    service_path_rejects_unicode_whitespace,
    ["/a\u{00a0}b", "/a\u{2003}b", "/\u{2028}", "/\u{3000}"],
    |text| {
        assert!(ServicePath::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    service_path_accepts_unicode_non_whitespace,
    ["/café", "/服务", "/😀", "/a\u{200b}b"],
    |text| {
        assert_eq!(ServicePath::parse(text).unwrap().as_str(), text);
    }
);

#[test]
fn service_path_length_is_measured_in_bytes() {
    let exact = format!("/{}x", "é".repeat(63));
    let over = format!("/{}", "é".repeat(64));
    assert_eq!(exact.len(), ServicePath::MAX_LEN);
    assert_eq!(over.len(), ServicePath::MAX_LEN + 1);
    assert!(ServicePath::parse(&exact).is_some());
    assert!(ServicePath::parse(&over).is_none());
}

// ---------------------------------------------------------------------------
// Sha256Digest parsing and matching
// ---------------------------------------------------------------------------

table_test!(
    sha256_digest_accepts_zero_and_ff,
    [("00".repeat(32), [0u8; 32]), ("ff".repeat(32), [0xff; 32])],
    |case| {
        let (text, bytes) = case;
        let digest = Sha256Digest::parse(&text).unwrap();
        assert_eq!(digest.as_bytes(), &bytes);
        assert_eq!(digest.as_str(), text);
    }
);

table_test!(
    sha256_digest_decodes_mixed_case_nibbles,
    [
        ("aB".repeat(32), [0xabu8; 32]),
        ("Cd".repeat(32), [0xcdu8; 32]),
        ("eF".repeat(32), [0xefu8; 32]),
    ],
    |case| {
        let (text, bytes) = case;
        let digest = Sha256Digest::parse(&text).unwrap();
        assert_eq!(digest.as_bytes(), &bytes);
        assert_eq!(digest.as_str(), text.to_ascii_lowercase());
    }
);

table_test!(
    sha256_digest_decodes_byte_order,
    [
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                0x1c, 0x1d, 0x1e, 0x1f,
            ],
        ),
        (
            "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0",
            [
                0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2,
                0xf1, 0xf0, 0xef, 0xee, 0xed, 0xec, 0xeb, 0xea, 0xe9, 0xe8, 0xe7, 0xe6, 0xe5, 0xe4,
                0xe3, 0xe2, 0xe1, 0xe0,
            ],
        ),
    ],
    |case| {
        let (text, bytes) = case;
        assert_eq!(Sha256Digest::parse(text).unwrap().as_bytes(), &bytes);
    }
);

table_test!(
    sha256_digest_rejects_short_lengths,
    [
        "",
        "0",
        "ab",
        &"00".repeat(31),
        &"00".repeat(62),
        &"00".repeat(63)
    ],
    |text| {
        assert!(Sha256Digest::parse(&text).is_none(), "len={}", text.len());
    }
);

table_test!(
    sha256_digest_rejects_long_lengths,
    ["00".repeat(65), "00".repeat(66), "00".repeat(128)],
    |text| {
        assert!(Sha256Digest::parse(&text).is_none(), "len={}", text.len());
    }
);

table_test!(
    sha256_digest_rejects_non_hex_at_any_position,
    [
        format!("g{}", "0".repeat(63)),
        format!("{}g{}", "0".repeat(31), "0".repeat(32)),
        format!("{}g", "0".repeat(63)),
        format!("{}-", "0".repeat(63)),
        format!("{}é", "0".repeat(62)),
    ],
    |text| {
        assert_eq!(text.len(), 64);
        assert!(Sha256Digest::parse(&text).is_none(), "{text:?}");
    }
);

table_test!(
    sha256_digest_matches_known_vectors,
    [
        (
            "",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
    ],
    |case| {
        let (message, expected) = case;
        let digest = Sha256Digest::parse(expected).unwrap();
        assert!(digest.matches(message.as_bytes()));
        assert_eq!(sha256_hex(&sha256(message.as_bytes())), expected);
    }
);

table_test!(
    sha256_known_padding_and_multiblock_vectors,
    [
        (
            55,
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        ),
        (
            56,
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
        ),
        (
            63,
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
        ),
        (
            64,
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        ),
        (
            65,
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
        ),
        (
            1000,
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3",
        ),
    ],
    |case| {
        let (len, expected) = case;
        let input = vec![b'a'; len];
        let digest = sha256(&input);
        assert_eq!(sha256_hex(&digest), expected, "len={len}");
        assert!(Sha256Digest::parse(expected).unwrap().matches(&input));
    }
);

table_test!(
    sha256_digest_rejects_other_messages,
    [
        b"".as_slice(),
        b"abd".as_slice(),
        b"ABC".as_slice(),
        b"abc\0".as_slice()
    ],
    |message| {
        let digest =
            Sha256Digest::parse("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap();
        assert!(!digest.matches(message));
    }
);

// ---------------------------------------------------------------------------
// PciAddress syntax and bounds
// ---------------------------------------------------------------------------

table_test!(
    pci_address_accepts_minimum_and_maximum,
    [
        ("00:00.0", 0x00, 0x00, 0x0),
        ("ff:1f.7", 0xff, 0x1f, 0x7),
        ("0:0.0", 0x00, 0x00, 0x0),
        ("a:1f.7", 0x0a, 0x1f, 0x7),
        ("FF:1F.7", 0xff, 0x1f, 0x7),
    ],
    |case| {
        let (text, bus, device, function) = case;
        assert_eq!(
            PciAddress::parse(text),
            Some(PciAddress {
                bus,
                device,
                function
            })
        );
    }
);

table_test!(
    pci_address_rejects_device_above_1f,
    [
        ("00:20.0", false),
        ("00:1f.0", true),
        ("ff:ff.7", false),
        ("00:100.0", false),
    ],
    |case| {
        let (text, valid) = case;
        assert_eq!(PciAddress::parse(text).is_some(), valid, "{text}");
    }
);

table_test!(
    pci_address_rejects_function_above_seven,
    [
        ("00:00.7", true),
        ("00:1f.8", false),
        ("00:00.f", false),
        ("00:00.10", false)
    ],
    |case| {
        let (text, valid) = case;
        assert_eq!(PciAddress::parse(text).is_some(), valid, "{text}");
    }
);

table_test!(
    pci_address_rejects_bus_above_u8,
    [
        ("00:00.0", true),
        ("ff:00.0", true),
        ("100:00.0", false),
        ("1ff:00.0", false),
        ("-1:00.0", false),
    ],
    |case| {
        let (text, valid) = case;
        assert_eq!(PciAddress::parse(text).is_some(), valid, "{text}");
    }
);

table_test!(
    pci_address_rejects_malformed_separators,
    [
        "",
        "00",
        "00.1f.2",
        "00:1f2",
        "00::1f.2",
        "00:1f.2.3",
        ":1f.2",
        "00:.2",
        "00:1f."
    ],
    |text| {
        assert!(PciAddress::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    pci_address_rejects_whitespace,
    [
        " 00:1f.2",
        "00:1f.2 ",
        "00 :1f.2",
        "00: 1f.2",
        "00:1f. 2",
        "00:1f.2\n"
    ],
    |text| {
        assert!(PciAddress::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    pci_address_display_is_canonical,
    [
        (0x00, 0x00, 0x0, "00:00.0"),
        (0x0a, 0x0b, 0x7, "0a:0b.7"),
        (0xff, 0x1f, 0x7, "ff:1f.7"),
    ],
    |case| {
        let (bus, device, function, expected) = case;
        assert_eq!(
            PciAddress {
                bus,
                device,
                function
            }
            .to_string(),
            expected
        );
    }
);

// ---------------------------------------------------------------------------
// Grant parsing, canonicalisation, and size overflow
// ---------------------------------------------------------------------------

table_test!(
    grant_bare_paths_are_read_only,
    [
        ("/", "/"),
        ("/a", "/a"),
        ("/a/b", "/a/b"),
        (" /trimmed ", "/trimmed")
    ],
    |case| {
        let (text, path) = case;
        assert_eq!(
            Grant::parse(text).unwrap().kind,
            GrantKind::Path {
                service: ServicePath::parse(path).unwrap(),
                write: false
            }
        );
    }
);

table_test!(
    grant_path_suffixes_select_access,
    [
        ("/a", "/a", false),
        ("/a:ro", "/a", false),
        ("/a:rw", "/a", true),
        ("path:/a", "/a", false),
        ("path:/a:ro", "/a", false),
        ("path:/a:rw", "/a", true),
        (" path:/a:rw ", "/a", true),
    ],
    |case| {
        let (text, path, write) = case;
        assert_eq!(
            Grant::parse(text).unwrap().kind,
            GrantKind::Path {
                service: ServicePath(path.into()),
                write
            }
        );
    }
);

table_test!(
    grant_rejects_invalid_paths,
    [
        "",
        "path:",
        "path:relative",
        "path:/a b",
        "path:/a\tb",
        "relative:rw"
    ],
    |text| {
        assert!(Grant::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    grant_irq_accepts_decimal_u32_boundaries,
    [("irq:0", 0), ("irq:5", 5), ("irq:4294967295", u32::MAX)],
    |case| {
        let (text, irq) = case;
        assert_eq!(Grant::parse(text).unwrap().kind, GrantKind::Irq(irq));
    }
);

table_test!(
    grant_irq_rejects_malformed_values,
    [
        "irq:",
        "irq:-1",
        "irq:4294967296",
        "irq:0x10",
        "irq:1.0",
        "irq: 5",
        "IRQ:5"
    ],
    |text| {
        assert!(Grant::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    grant_pci_accepts_valid_addresses,
    [
        ("pci:00:00.0", 0x00, 0x00, 0x0),
        ("pci:ff:1f.7", 0xff, 0x1f, 0x7)
    ],
    |case| {
        let (text, bus, device, function) = case;
        assert_eq!(
            Grant::parse(text).unwrap().kind,
            GrantKind::Pci(PciAddress {
                bus,
                device,
                function
            })
        );
    }
);

table_test!(
    grant_pci_rejects_invalid_addresses,
    [
        "pci:",
        "pci:00:20.0",
        "pci:00:00.8",
        "pci:100:00.0",
        "pci: 00:00.0",
        "PCI:00:00.0"
    ],
    |text| {
        assert!(Grant::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    grant_dma_accepts_bare_decimal_sizes,
    [
        ("dma:0", 0),
        ("dma:1", 1),
        ("dma:00042", 42),
        ("dma:18446744073709551615", u64::MAX)
    ],
    |case| {
        let (text, bytes) = case;
        assert_eq!(Grant::parse(text).unwrap().kind, GrantKind::Dma(bytes));
    }
);

table_test!(
    grant_dma_accepts_binary_suffixes_in_both_cases,
    [
        ("dma:1K", 1024),
        ("dma:1k", 1024),
        ("dma:2M", 2 * 1024 * 1024),
        ("dma:2m", 2 * 1024 * 1024),
        ("dma:3G", 3 * 1024 * 1024 * 1024),
        ("dma:3g", 3 * 1024 * 1024 * 1024),
    ],
    |case| {
        let (text, bytes) = case;
        assert_eq!(Grant::parse(text).unwrap().kind, GrantKind::Dma(bytes));
    }
);

table_test!(
    grant_dma_trims_only_outer_size_whitespace,
    [("dma: 1K ", 1024), ("dma:\t2m\n", 2 * 1024 * 1024)],
    |case| {
        let (text, bytes) = case;
        assert_eq!(Grant::parse(text).unwrap().kind, GrantKind::Dma(bytes));
    }
);

table_test!(
    grant_dma_rejects_malformed_sizes,
    [
        "dma:",
        "dma:K",
        "dma:1T",
        "dma:1.5K",
        "dma:0x10",
        "dma:-1",
        "dma:1 K",
        "dma:18446744073709551616",
    ],
    |text| {
        assert!(Grant::parse(text).is_none(), "{text:?}");
    }
);

table_test!(
    grant_dma_accepts_largest_multiples_before_overflow,
    [
        ("dma:18014398509481983K", 18_014_398_509_481_983 * 1024),
        ("dma:17592186044415M", 17_592_186_044_415 * 1024 * 1024),
        ("dma:17179869183G", 17_179_869_183 * 1024 * 1024 * 1024),
    ],
    |case| {
        let (text, bytes) = case;
        assert_eq!(Grant::parse(text).unwrap().kind, GrantKind::Dma(bytes));
    }
);

table_test!(
    grant_dma_rejects_first_overflowing_multiples,
    [
        "dma:18014398509481984K",
        "dma:17592186044416M",
        "dma:17179869184G",
    ],
    |text| {
        assert!(Grant::parse(text).is_none(), "{text}");
    }
);

table_test!(
    grant_canonical_form_roundtrips,
    [
        ("path:/a:rw", "path:/a:rw"),
        ("/a", "path:/a:ro"),
        ("irq:0005", "irq:5"),
        ("pci:a:b.7", "pci:0a:0b.7"),
        ("dma:2M", "dma:2097152"),
    ],
    |case| {
        let (input, expected) = case;
        let grant = Grant::parse(input).unwrap();
        assert_eq!(grant.as_str(), expected);
        assert_eq!(Grant::parse(&grant.as_str()), Some(grant));
    }
);

// ---------------------------------------------------------------------------
// Family, Profile, Selection, RestartPolicy, and exit classification
// ---------------------------------------------------------------------------

table_test!(
    family_known_metadata,
    [
        ("SYS", Family::Sys, 0, 0o777, true, "SYS"),
        ("DRV", Family::Drv, 1, 0o076, true, "DRV"),
        ("FS", Family::Fs, 2, 0o076, true, "FS"),
        ("NET", Family::Net, 3, 0o076, true, "NET"),
        ("WASM", Family::Wasm, 4, 0o006, false, "WASM"),
        ("USR", Family::Usr, 5, 0o004, false, "USR"),
    ],
    |case| {
        let (name, family, id, ceiling, system, canonical) = case;
        let parsed = Family::from_name(name);
        assert_eq!(parsed, family);
        assert_eq!(parsed.id(), Some(id));
        assert_eq!(parsed.ceiling(), Some(Mode(ceiling)));
        assert_eq!(parsed.system_range(), system);
        assert_eq!(parsed.as_str(), canonical);
    }
);

table_test!(
    family_unknown_names_are_preserved,
    ["", "sys", "Sys", " SYS", "FOO", "NET "],
    |name| {
        let family = Family::from_name(name);
        assert_eq!(family, Family::Unknown(name.into()));
        assert_eq!(family.id(), None);
        assert_eq!(family.ceiling(), None);
        assert!(!family.system_range());
        assert_eq!(family.as_str(), name);
    }
);

table_test!(
    profile_names_are_case_insensitive,
    [
        ("full", Profile::Full),
        ("FULL", Profile::Full),
        ("Full", Profile::Full),
        ("minimal", Profile::Minimal),
        ("MINIMAL", Profile::Minimal),
        ("rescue", Profile::Rescue),
        ("ReScUe", Profile::Rescue),
    ],
    |case| {
        let (name, profile) = case;
        assert_eq!(Profile::from_name(name), Some(profile));
        assert_eq!(profile.as_str(), name.to_ascii_lowercase());
    }
);

table_test!(
    profile_rejects_unknown_or_padded_names,
    ["", "default", "min", " rescue", "rescue ", "full\n"],
    |name| {
        assert_eq!(Profile::from_name(name), None, "{name:?}");
    }
);

table_test!(
    selection_spec_parses_aliases_and_deduplicates,
    [
        ("target=full", Profile::Full, Vec::<String>::new()),
        ("profile=minimal", Profile::Minimal, Vec::<String>::new()),
        (
            "target=full disable=telnet,web,telnet,,webrtc",
            Profile::Full,
            vec!["telnet".into(), "web".into(), "webrtc".into()],
        ),
        (
            "target=minimal target=rescue disable=a disable=b,a",
            Profile::Rescue,
            vec!["a".into(), "b".into()],
        ),
    ],
    |case| {
        let (spec, profile, disabled) = case;
        let selection = Selection::from_spec(spec).unwrap();
        assert_eq!(selection.profile, profile);
        assert_eq!(selection.disabled, disabled);
    }
);

table_test!(
    selection_spec_rejects_unknown_tokens,
    [
        "bogus=1",
        "target=nope",
        "profile=",
        "disable=a bogus",
        "TARGET=full"
    ],
    |spec| {
        assert!(Selection::from_spec(spec).is_err(), "{spec:?}");
    }
);

table_test!(
    kernel_cmdline_last_valid_target_wins,
    [
        ("init.target=minimal init.target=rescue", Profile::Rescue),
        ("init.target=minimal init.target=nope", Profile::Minimal),
        ("init.target=nope", Profile::Full),
        ("quiet\0init.target=full\0root=/dev/vda", Profile::Full),
    ],
    |case| {
        let (spec, profile) = case;
        assert_eq!(Selection::from_kernel_cmdline(spec).profile, profile);
    }
);

table_test!(
    kernel_cmdline_unions_disables_and_ignores_unrelated_keys,
    [
        (
            "console=ttyS0 init.disable=telnet,web init.disable=web,webrtc",
            vec!["telnet".into(), "web".into(), "webrtc".into()],
        ),
        (
            "init.disable=a\0init.disable=b,a,,",
            vec!["a".into(), "b".into()],
        ),
        ("root=/dev/vda noise", Vec::<String>::new()),
    ],
    |case| {
        let (spec, disabled) = case;
        let selection = Selection::from_kernel_cmdline(spec);
        assert_eq!(selection.disabled, disabled);
    }
);

table_test!(
    restart_policy_names_and_canonical_forms,
    [
        ("always", RestartPolicy::Always),
        ("on-failure", RestartPolicy::OnFailure),
        ("on_failure", RestartPolicy::OnFailure),
        ("never", RestartPolicy::Never),
    ],
    |case| {
        let (name, policy) = case;
        assert_eq!(RestartPolicy::from_name(name), Some(policy));
        let canonical = policy.as_str();
        assert_eq!(RestartPolicy::from_name(canonical), Some(policy));
    }
);

table_test!(
    restart_policy_rejects_unknown_case_and_padding,
    ["", "Always", "ON-FAILURE", "sometimes", " always", "never "],
    |name| {
        assert_eq!(RestartPolicy::from_name(name), None, "{name:?}");
    }
);

table_test!(
    restart_policy_decision_matrix,
    [
        (RestartPolicy::Always, ExitKind::Normal(0), true),
        (RestartPolicy::Always, ExitKind::Normal(1), true),
        (RestartPolicy::Always, ExitKind::Signal(9), true),
        (RestartPolicy::Always, ExitKind::Stopped(19), false),
        (RestartPolicy::Always, ExitKind::Continued, false),
        (RestartPolicy::OnFailure, ExitKind::Normal(0), false),
        (RestartPolicy::OnFailure, ExitKind::Normal(255), true),
        (RestartPolicy::OnFailure, ExitKind::Signal(11), true),
        (RestartPolicy::OnFailure, ExitKind::Stopped(19), false),
        (RestartPolicy::OnFailure, ExitKind::Continued, false),
        (RestartPolicy::Never, ExitKind::Normal(0), false),
        (RestartPolicy::Never, ExitKind::Normal(1), false),
        (RestartPolicy::Never, ExitKind::Signal(9), false),
        (RestartPolicy::Never, ExitKind::Stopped(19), false),
        (RestartPolicy::Never, ExitKind::Continued, false),
    ],
    |case| {
        let (policy, kind, expected) = case;
        assert_eq!(policy.should_restart(kind), expected);
    }
);

table_test!(
    wait_status_classification,
    [
        (0, ExitKind::Normal(0)),
        (3 << 8, ExitKind::Normal(3)),
        (255 << 8, ExitKind::Normal(255)),
        (9, ExitKind::Signal(9)),
        (0x7f, ExitKind::Stopped(0)),
        ((19 << 8) | 0x7f, ExitKind::Stopped(19)),
        (0xffff, ExitKind::Continued),
        (0x1ffff, ExitKind::Continued),
        (-1, ExitKind::Continued),
    ],
    |case| {
        let (status, expected) = case;
        assert_eq!(classify(status), expected);
    }
);

table_test!(
    exit_kind_flags,
    [
        (ExitKind::Normal(0), true, true),
        (ExitKind::Normal(1), true, false),
        (ExitKind::Signal(9), true, false),
        (ExitKind::Stopped(19), false, false),
        (ExitKind::Continued, false, false),
    ],
    |case| {
        let (kind, is_exit, is_success) = case;
        assert_eq!(kind.is_exit(), is_exit);
        assert_eq!(kind.is_success(), is_success);
    }
);

// ---------------------------------------------------------------------------
// Parser sections, values, diagnostics, and comments
// ---------------------------------------------------------------------------

#[test]
fn parser_empty_input_uses_defaults() {
    let parsed = parse_config("");
    assert!(parsed.silos.is_empty());
    assert!(parsed.diagnostics.is_empty());
    assert_eq!(parsed.policy, Policy::default());
    assert_eq!(parsed.policy.admin_allow, allow(&["s9vm-vmm"]));
    assert_eq!(DEFAULT_ADMIN_ALLOW, &["s9vm-vmm"]);
}

#[test]
fn parser_silo_defaults_and_source_line() {
    let silo = one_silo("[[silos]]\n");
    assert_eq!(silo.line, 1);
    assert!(silo.name.is_empty());
    assert_eq!(silo.family, Family::Usr);
    assert_eq!(silo.mode, Ok(Mode(0)));
    assert_eq!(silo.sid, Sid::Auto);
    assert!(!silo.admin);
    assert!(!silo.graphics.enabled);
    assert_eq!(silo.dma, init_config::Dma::default());
    assert_eq!(silo.restart, RestartPolicy::Always);
    assert!(!silo.critical);
    assert_eq!(silo.max_restarts, 3);
    assert!(silo.strates.is_empty());
}

table_test!(
    parser_preserves_silo_order_and_lines,
    [
        (
            "[[silos]]\nname='a'\n[[silos]]\nname='b'\n",
            vec!["a", "b"],
            vec![1, 3]
        ),
        (
            "\n# c\n[[silos]]\n[[silos]] # c\n",
            vec!["", ""],
            vec![3, 4]
        ),
    ],
    |case| {
        let (toml, expected_names, expected_lines) = case;
        let parsed = parse_config(toml);
        assert_eq!(
            parsed
                .silos
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            expected_names
        );
        assert_eq!(
            parsed.silos.iter().map(|s| s.line).collect::<Vec<_>>(),
            expected_lines
        );
    }
);

#[test]
fn parser_multiple_strate_tables_reset_target() {
    let parsed = parse_config(
        "[[silos]]\n[[silos.strates]]\nname='runtime'\ntarget_strate='svc'\ntype='wasm-runtime'\n[[silos.strates]]\nname='app'\ntype='wasm-app'\n",
    );
    assert_eq!(parsed.silos[0].strates.len(), 2);
    assert_eq!(parsed.silos[0].strates[0].line, 2);
    assert_eq!(parsed.silos[0].strates[1].line, 6);
    assert_eq!(parsed.silos[0].strates[0].target.0, "svc");
    assert_eq!(parsed.silos[0].strates[1].target.0, "default");
    assert_eq!(
        parsed.silos[0].strates[1].kind,
        StrateKind::WasmApp {
            runtime: init_config::StrateRef("default".into())
        }
    );
}

#[test]
fn parser_strate_before_silo_is_diagnosed_and_ignored() {
    let parsed = parse_config("[[silos.strates]]\nname='orphan'\n");
    assert!(parsed.silos.is_empty());
    assert_eq!(parsed.diagnostics.len(), 2);
    assert_eq!(parsed.diagnostics[0].line, 1);
    assert_eq!(
        parsed.diagnostics[0].message,
        "config: [[silos.strates]] before any [[silos]], ignored\n"
    );
    assert_eq!(parsed.diagnostics[1].line, 2);
    assert!(parsed.diagnostics[1]
        .message
        .contains("key 'name' outside any [[silos]]"));
}

table_test!(
    parser_reports_and_ignores_unknown_sections,
    ["[extra]", "[[extra]]", "[", "[[silos.extra]]"],
    |section| {
        let toml = format!("[[silos]]\nname='before'\n{section}\nname='leak'\n");
        let parsed = parse_config(&toml);
        assert_eq!(parsed.silos[0].name, "before");
        assert_eq!(parsed.diagnostics.len(), 1);
        assert_eq!(parsed.diagnostics[0].line, 3);
        assert!(parsed.diagnostics[0]
            .message
            .contains(&format!("unsupported section '{section}'")));
    }
);

table_test!(
    parser_keys_outside_silos_are_diagnosed,
    [("name='x'", "name"), ("mode='076'", "mode")],
    |case| {
        let (line, key) = case;
        let parsed = parse_config(line);
        assert!(parsed.silos.is_empty());
        assert_eq!(parsed.diagnostics.len(), 1);
        assert_eq!(parsed.diagnostics[0].line, 1);
        assert!(parsed.diagnostics[0]
            .message
            .contains(&format!("key '{key}' outside any [[silos]]")));
    }
);

#[test]
fn parser_ignores_non_assignment_lines() {
    let parsed = parse_config("[[silos]]\nnot an assignment\nname='ok'\n=\n");
    assert_eq!(parsed.silos[0].name, "ok");
    assert!(parsed.diagnostics.is_empty());
}

table_test!(
    parser_comments_do_not_truncate_quoted_hashes,
    [
        ("name = \"a#b\" # tail", "a#b"),
        ("name = 'a#b' # tail", "a#b"),
        ("name = \"a\\\"#b\" # tail", "a\\\"#b"),
        ("name = \"a\\\\#b\" # tail", "a\\\\#b"),
    ],
    |case| {
        let (line, expected) = case;
        let silo = one_silo(&format!("[[silos]]\n{line}\n"));
        assert_eq!(silo.name, expected);
    }
);

table_test!(
    parser_unterminated_strings_report_source_line,
    ["name = \"abc", "name = 'abc"],
    |line| {
        let parsed = parse_config(&format!("\n[[silos]]\n{line}\n"));
        assert_eq!(parsed.diagnostics.len(), 1);
        assert_eq!(parsed.diagnostics[0].line, 3);
        assert!(parsed.diagnostics[0]
            .message
            .contains("unterminated string"));
        assert!(parsed.silos[0].name.is_empty());
    }
);

table_test!(
    parser_policy_allowlist_syntaxes,
    [
        ("admin_allow = [\"a\", 'b', c]", vec!["a", "b", "c"]),
        ("admin_allow = 'a b,a'", vec!["a", "b", "a"]),
        ("admin_allow = []", Vec::<&str>::new()),
    ],
    |case| {
        let (line, expected) = case;
        let parsed = parse_config(&format!("[policy]\n{line}\n"));
        assert_eq!(parsed.policy.admin_allow, expected);
        assert!(parsed.diagnostics.is_empty());
    }
);

table_test!(
    parser_policy_targets,
    [
        ("full", Some(Profile::Full)),
        ("MINIMAL", Some(Profile::Minimal)),
        ("nope", None)
    ],
    |case| {
        let (target, expected) = case;
        let parsed = parse_config(&format!("[policy]\ntarget='{target}'\n"));
        assert_eq!(
            parsed.policy.selection.profile,
            expected.unwrap_or(Profile::Full)
        );
        assert_eq!(parsed.diagnostics.is_empty(), expected.is_some());
        if expected.is_none() {
            assert!(parsed.diagnostics[0]
                .message
                .contains("unknown policy target 'nope'"));
        }
    }
);

#[test]
fn parser_policy_unknown_key_does_not_leak_into_silo() {
    let parsed = parse_config(
        "[[silos]]\nname='svc'\n[policy]\nadmin_allow=['svc']\nbogus='x'\nname='leak'\n",
    );
    assert_eq!(parsed.silos[0].name, "svc");
    assert_eq!(parsed.policy.admin_allow, vec!["svc"]);
    assert_eq!(parsed.diagnostics.len(), 2);
    assert!(parsed.diagnostics[0]
        .message
        .contains("unknown policy key 'bogus'"));
    assert!(parsed.diagnostics[1]
        .message
        .contains("unknown policy key 'name'"));
}

table_test!(
    parser_boolean_spellings,
    [
        ("true", true),
        ("True", true),
        ("TRUE", true),
        ("1", true),
        ("yes", true),
        ("on", true),
        ("false", false),
        ("0", false),
        ("no", false),
        ("off", false),
        ("anything", false),
    ],
    |case| {
        let (text, expected) = case;
        let silo = one_silo(&format!("[[silos]]\nadmin={text}\ncritical={text}\n"));
        assert_eq!(silo.admin, expected, "{text}");
        assert_eq!(silo.critical, expected, "{text}");
    }
);

table_test!(
    parser_numeric_overflow_and_malformed_values_fall_back,
    [
        (
            "65535",
            "4294967295",
            "4294967295",
            "255",
            (65535, u32::MAX, u32::MAX, 255)
        ),
        ("bad", "-1", "4294967296", "256", (0, 0, 0, 3)),
        ("1.5", "0x10", "", "bad", (0, 0, 0, 3)),
    ],
    |case| {
        let (sessions, ttl, domains, restarts, expected) = case;
        let silo = one_silo(&format!(
            "[[silos]]\ngraphics_max_sessions={sessions}\ngraphics_session_ttl_sec={ttl}\ndma_max_domains={domains}\nmax_restarts={restarts}\n"
        ));
        assert_eq!(
            (
                silo.graphics.max_sessions,
                silo.graphics.session_ttl_sec,
                silo.dma.max_domains,
                silo.max_restarts
            ),
            expected
        );
    }
);

table_test!(
    parser_dma_u64_auto_numbers,
    [
        ("18446744073709551615", u64::MAX),
        ("0xffffffffffffffff", u64::MAX),
        ("0X100", 256),
        ("0", 0),
        ("0x", 0),
        ("18446744073709551616", 0),
        ("-1", 0),
    ],
    |case| {
        let (text, expected) = case;
        let silo = one_silo(&format!(
            "[[silos]]\ndma_max_bytes={text}\ndma_iova_base={text}\ndma_iova_limit={text}\n"
        ));
        assert_eq!(silo.dma.max_bytes, expected, "{text}");
        assert_eq!(silo.dma.iova_base, expected, "{text}");
        assert_eq!(silo.dma.iova_limit, expected, "{text}");
    }
);

table_test!(
    parser_sid_values,
    [
        ("42", Sid::Auto),
        ("0", Sid::Fixed(0)),
        ("4294967295", Sid::Fixed(u32::MAX)),
        ("\"123\"", Sid::Fixed(123)),
        ("nope", Sid::Invalid("nope".into())),
        ("4294967296", Sid::Invalid("4294967296".into())),
        ("-1", Sid::Invalid("-1".into())),
    ],
    |case| {
        let (text, expected) = case;
        assert_eq!(SID_AUTO_SENTINEL, 42);
        let silo = one_silo(&format!("[[silos]]\nsid={text}\n"));
        assert_eq!(silo.sid, expected);
    }
);

table_test!(
    parser_list_syntaxes,
    [
        ("[\"/a\", \"/b\"]", vec!["/a", "/b"]),
        ("'/a /b'", vec!["/a", "/b"]),
        ("/a, /b", vec!["/a", "/b"]),
        ("\"/a,/b\"", vec!["/a", "/b"]),
        ("/a /a", vec!["/a", "/a"]),
    ],
    |case| {
        let (value, expected) = case;
        let silo = one_silo(&format!("[[silos]]\nprovides={value}\n"));
        assert_eq!(
            silo.provides
                .iter()
                .map(|path| path.as_str())
                .collect::<Vec<_>>(),
            expected
        );
    }
);

#[test]
fn parser_mixed_invalid_service_paths_are_ignored_individually() {
    let parsed = parse_config(
        "[[silos]]\nprovides=[\"/ok\", \"relative\", \"/also\"]\nrequires=[\"bad\", \"/need\"]\n",
    );
    assert_eq!(parsed.silos[0].provides.len(), 2);
    assert_eq!(parsed.silos[0].requires.len(), 1);
    assert_eq!(parsed.diagnostics.len(), 2);
    assert_eq!(parsed.diagnostics[0].line, 2);
    assert_eq!(parsed.diagnostics[1].line, 3);
    assert!(parsed.diagnostics[0]
        .message
        .contains("invalid service path 'relative'"));
    assert!(parsed.diagnostics[1]
        .message
        .contains("invalid service path 'bad'"));
}

#[test]
fn parser_mixed_invalid_grants_are_ignored_individually() {
    let parsed = parse_config(
        "[[silos]]\ngrants=[\"irq:5\", \"io:7\", \"dma:1K\", \"dma:18446744073709551616\"]\n",
    );
    assert_eq!(parsed.silos[0].grants.len(), 2);
    assert_eq!(parsed.diagnostics.len(), 2);
    assert!(parsed.diagnostics[0]
        .message
        .contains("unknown grant 'io:7'"));
    assert!(parsed.diagnostics[1]
        .message
        .contains("unknown grant 'dma:18446744073709551616'"));
}

table_test!(
    parser_invalid_sha256_is_scoped_and_diagnosed,
    [
        ("[[silos]]\nname='s'\nsha256='bad'\n", "for silo s"),
        (
            "[[silos]]\nname='s'\n[[silos.strates]]\nname='t'\nsha256='bad'\n",
            "for strate t",
        ),
    ],
    |case| {
        let (toml, scope) = case;
        let parsed = parse_config(toml);
        assert!(parsed.silos[0].sha256.is_none());
        if parsed.silos[0].strates.is_empty() {
            assert!(parsed.diagnostics[0].message.contains(scope));
        } else {
            assert!(parsed.silos[0].strates[0].sha256.is_none());
            assert!(parsed.diagnostics[0].message.contains(scope));
        }
    }
);

#[test]
fn parser_unknown_restart_policy_keeps_default_and_diagnoses() {
    let parsed = parse_config("[[silos]]\nrestart='sometimes'\n");
    assert_eq!(parsed.silos[0].restart, RestartPolicy::Always);
    assert_eq!(parsed.diagnostics.len(), 1);
    assert_eq!(
        parsed.diagnostics[0].message,
        "config: unknown restart policy 'sometimes', using 'always'\n"
    );
}

table_test!(
    parser_fault_policy_names_and_numbers,
    [
        ("log", init_config::FaultPolicy::Log),
        ("notify", init_config::FaultPolicy::Notify),
        ("kill", init_config::FaultPolicy::Kill),
        ("panic", init_config::FaultPolicy::Panic),
        ("0", init_config::FaultPolicy::Log),
        ("1", init_config::FaultPolicy::Notify),
        ("2", init_config::FaultPolicy::Kill),
        ("3", init_config::FaultPolicy::Panic),
        ("4", init_config::FaultPolicy::Log),
        ("bogus", init_config::FaultPolicy::Log),
    ],
    |case| {
        let (text, expected) = case;
        let silo = one_silo(&format!("[[silos]]\ndma_fault_policy='{text}'\n"));
        assert_eq!(silo.dma.fault_policy, expected);
        assert_eq!(
            expected.to_u8(),
            match expected {
                init_config::FaultPolicy::Log => 0,
                init_config::FaultPolicy::Notify => 1,
                init_config::FaultPolicy::Kill => 2,
                init_config::FaultPolicy::Panic => 3,
            }
        );
    }
);

// ---------------------------------------------------------------------------
// Validation: family/admin/mode/grant policy
// ---------------------------------------------------------------------------

#[test]
fn validation_family_ceiling_exhaustive_matrix() {
    let families = [
        ("SYS", 0o777),
        ("DRV", 0o076),
        ("FS", 0o076),
        ("NET", 0o076),
        ("WASM", 0o006),
        ("USR", 0o004),
    ];
    for (family, ceiling) in families {
        for bits in 0u16..0o1000 {
            let def = silo_def("svc", family, &format!("{bits:o}"));
            let result = validate_silo(&def);
            assert_eq!(
                result.is_ok(),
                Mode(bits).is_subset_of(&Mode(ceiling)),
                "family={family}, mode={bits:o}"
            );
        }
    }
}

table_test!(
    validation_returns_family_metadata,
    [
        ("SYS", 0o777, 0, true),
        ("DRV", 0o076, 1, true),
        ("FS", 0o040, 2, true),
        ("NET", 0o004, 3, true),
        ("WASM", 0o006, 4, false),
        ("USR", 0o004, 5, false),
    ],
    |case| {
        let (family, mode, id, system) = case;
        let checked = validate_silo(&silo_def("svc", family, &format!("{mode:o}"))).unwrap();
        assert_eq!(checked.family_id, id);
        assert_eq!(checked.mode, Mode(mode));
        assert_eq!(checked.system_range, system);
    }
);

table_test!(
    validation_rejects_modes_above_family_ceiling,
    [
        ("DRV", "700"),
        ("FS", "700"),
        ("NET", "700"),
        ("WASM", "010"),
        ("USR", "002"),
    ],
    |case| {
        let (family, mode) = case;
        let error = validate_silo(&silo_def("greedy", family, mode)).unwrap_err();
        assert_eq!(error.line, 7);
        assert!(error.message.contains("exceeds family ceiling"));
    }
);

#[test]
fn validation_unknown_family_diagnostic_is_exact() {
    let error = validate_silo(&silo_def("weird", "FOO", "000")).unwrap_err();
    assert_eq!(error.line, 7);
    assert_eq!(
        error.message,
        "Invalid family 'FOO' for silo weird, skipped\n"
    );
}

#[test]
fn validation_invalid_mode_diagnostic_is_exact() {
    let mut def = silo_def("bad", "NET", "000");
    def.mode = Err("999".into());
    let error = validate_silo(&def).unwrap_err();
    assert_eq!(error.line, 7);
    assert_eq!(
        error.message,
        "CONFIG ERROR: invalid mode '999' for silo bad, skipped\n"
    );
}

table_test!(
    validation_admin_accepts_only_allowlisted_sys,
    [
        ("s9vm-vmm", "SYS", DEFAULT_ADMIN_ALLOW, true),
        ("custom", "SYS", &["custom"], true),
        ("s9vm-vmm", "SYS", &[], false),
        ("S9VM-VMM", "SYS", DEFAULT_ADMIN_ALLOW, false),
    ],
    |case| {
        let (name, family, allowed, valid) = case;
        let mut def = silo_def(name, family, "700");
        def.admin = true;
        let allowlist: Vec<String> = allowed.iter().map(|s| (*s).into()).collect();
        assert_eq!(
            validate_silo_with_allowlist(&def, &allowlist).is_ok(),
            valid
        );
    }
);

table_test!(
    validation_admin_rejects_every_non_sys_family,
    ["DRV", "FS", "NET", "WASM", "USR"],
    |family| {
        let mut def = silo_def("admin", family, "000");
        def.admin = true;
        let error = validate_silo_with_allowlist(&def, &allow(&["admin"])).unwrap_err();
        assert!(error.message.contains("admin requested for non-SYS"));
    }
);

#[test]
fn validation_admin_outside_allowlist_diagnostic_is_exact() {
    let mut def = silo_def("root", "SYS", "700");
    def.admin = true;
    let error = validate_silo_with_allowlist(&def, &[]).unwrap_err();
    assert_eq!(
        error.message,
        "SECURITY VIOLATION: admin silo root is not in the admin_allow list, skipped\n"
    );
}

table_test!(
    validation_read_only_path_grant_allowed_for_every_family,
    ["SYS", "DRV", "FS", "NET", "WASM", "USR"],
    |family| {
        let mut def = silo_def("reader", family, "000");
        def.grants.push(Grant::parse("/data").unwrap());
        assert!(validate_silo(&def).is_ok(), "{family}");
    }
);

table_test!(
    validation_write_path_grant_follows_registry_write_ceiling,
    [
        ("SYS", true),
        ("DRV", true),
        ("FS", true),
        ("NET", true),
        ("WASM", true),
        ("USR", false),
    ],
    |case| {
        let (family, valid) = case;
        let mut def = silo_def("writer", family, "000");
        def.grants.push(Grant::parse("/data:rw").unwrap());
        assert_eq!(validate_silo(&def).is_ok(), valid, "{family}");
        if !valid {
            let error = validate_silo(&def).unwrap_err();
            assert!(error.message.contains("write grant 'path:/data:rw'"));
        }
    }
);

table_test!(
    validation_hardware_grants_are_host_only,
    [
        ("irq:5", "SYS", true),
        ("pci:00:1f.2", "SYS", true),
        ("dma:1M", "SYS", true),
        ("irq:5", "DRV", true),
        ("pci:00:1f.2", "DRV", true),
        ("dma:1M", "DRV", true),
        ("irq:5", "FS", false),
        ("pci:00:1f.2", "NET", false),
        ("dma:1M", "WASM", false),
        ("irq:5", "USR", false),
    ],
    |case| {
        let (grant, family, valid) = case;
        let mut def = silo_def("host", family, "000");
        def.grants.push(Grant::parse(grant).unwrap());
        assert_eq!(validate_silo(&def).is_ok(), valid, "{family} {grant}");
    }
);

table_test!(
    validation_rejects_structurally_duplicate_grants,
    [
        vec!["/a", "path:/a:ro"],
        vec!["irq:5", "irq:05"],
        vec!["dma:1K", "dma:1024"],
        vec!["pci:a:b.7", "pci:0a:0b.7"],
    ],
    |grants| {
        let mut def = silo_def("dup", "SYS", "000");
        for grant in grants {
            def.grants.push(Grant::parse(grant).unwrap());
        }
        let error = validate_silo(&def).unwrap_err();
        assert!(error.message.contains("duplicate grant"));
    }
);

#[test]
fn validation_returns_first_failure_in_historic_order() {
    let mut unknown = silo_def("x", "FOO", "999");
    unknown.admin = true;
    assert!(validate_silo(&unknown)
        .unwrap_err()
        .message
        .contains("Invalid family"));

    let mut invalid_mode = silo_def("x", "NET", "999");
    invalid_mode.mode = Err("999".into());
    invalid_mode.admin = true;
    assert!(validate_silo(&invalid_mode)
        .unwrap_err()
        .message
        .contains("invalid mode"));

    let mut non_sys_admin = silo_def("x", "NET", "700");
    non_sys_admin.admin = true;
    non_sys_admin.grants.push(Grant::parse("irq:1").unwrap());
    assert!(validate_silo(&non_sys_admin)
        .unwrap_err()
        .message
        .contains("admin requested for non-SYS"));
}

// ---------------------------------------------------------------------------
// BootPlan: SIDs, reservations, selection, dependencies, and strates
// ---------------------------------------------------------------------------

#[test]
fn boot_plan_empty_config_adds_exact_mandatory_fallbacks() {
    let plan = plan_of("");
    assert_eq!(names(&plan), vec!["bus", "network", "dhcp-client"]);
    assert_eq!(plan.diagnostics.len(), 3);
    assert!(plan.diagnostics.iter().all(|d| d.line == 0));
    let bus = planned(&plan, "bus").unwrap();
    assert_eq!(bus.sid, SID_SYSTEM_FIRST);
    assert_eq!(bus.strates[0].name, "strate-bus");
    assert_eq!(bus.strates[0].binary, "/initfs/strate-bus");
    assert_eq!(planned(&plan, "network").unwrap().sid, 101);
    assert_eq!(planned(&plan, "dhcp-client").unwrap().sid, 102);
}

#[test]
fn ensure_required_silos_is_exhaustive_and_idempotent() {
    let required = ["bus", "network", "dhcp-client"];
    for mask in 0u8..8 {
        let mut silos: Vec<SiloDef> = required
            .iter()
            .enumerate()
            .filter(|(index, _)| mask & (1 << index) != 0)
            .map(|(_, name)| silo_def(name, "NET", "076"))
            .collect();
        let mut diagnostics = Vec::new();
        ensure_required_silos(&mut silos, &mut diagnostics);
        assert_eq!(silos.len(), 3, "mask={mask}");
        assert_eq!(diagnostics.len(), 3 - mask.count_ones() as usize);
        for name in required {
            assert_eq!(silos.iter().filter(|s| s.name == name).count(), 1);
        }
        let before = silos.len();
        let diagnostic_count = diagnostics.len();
        ensure_required_silos(&mut silos, &mut diagnostics);
        assert_eq!(silos.len(), before);
        assert_eq!(diagnostics.len(), diagnostic_count);
    }
}

table_test!(
    merge_overlay_adds_only_missing_names,
    [
        ("alpha", vec!["alpha", "beta"], 0),
        ("beta", vec!["alpha", "beta"], 0),
        ("gamma", vec!["alpha", "beta", "gamma"], 1),
    ],
    |case| {
        let (overlay_name, expected_names, added) = case;
        let mut base = vec![
            silo_def("alpha", "NET", "076"),
            silo_def("beta", "NET", "076"),
        ];
        let overlay = vec![silo_def(overlay_name, "NET", "076")];
        assert_eq!(merge_overlay(&mut base, overlay), added);
        assert_eq!(
            base.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            expected_names
        );
    }
);

#[test]
fn boot_plan_no_dependencies_preserves_declaration_order() {
    let plan = plan_of(
        "[[silos]]\nname='z'\nfamily='NET'\nmode='076'\n[[silos]]\nname='a'\nfamily='NET'\nmode='076'\n[[silos]]\nname='m'\nfamily='NET'\nmode='076'\n",
    );
    let order = names(&plan);
    assert!(position(&plan, "z") < position(&plan, "a"));
    assert!(position(&plan, "a") < position(&plan, "m"));
    assert_eq!(order.len(), 6);
}

#[test]
fn boot_plan_topologically_orders_reverse_chain() {
    let plan = plan_of(
        "[[silos]]\nname='leaf'\nfamily='NET'\nmode='076'\nrequires=['/mid']\n[[silos]]\nname='mid'\nfamily='NET'\nmode='076'\nprovides=['/mid']\nrequires=['/root']\n[[silos]]\nname='root'\nfamily='NET'\nmode='076'\nprovides=['/root']\n",
    );
    assert!(position(&plan, "root") < position(&plan, "mid"));
    assert!(position(&plan, "mid") < position(&plan, "leaf"));
    assert!(!has_diagnostic(&plan, "unprovided"));
}

#[test]
fn boot_plan_uses_strate_services_for_ordering_and_aggregation() {
    let plan = plan_of(
        "[[silos]]\nname='consumer'\nfamily='NET'\nmode='076'\n[[silos.strates]]\nname='c'\nrequires=['/p']\n[[silos]]\nname='provider'\nfamily='NET'\nmode='076'\n[[silos.strates]]\nname='p'\nprovides=['/p']\n",
    );
    assert!(position(&plan, "provider") < position(&plan, "consumer"));
    assert_eq!(planned(&plan, "consumer").unwrap().requires.len(), 1);
    assert_eq!(planned(&plan, "provider").unwrap().provides.len(), 1);
}

#[test]
fn boot_plan_allows_self_provided_requirement() {
    let plan = plan_of(
        "[[silos]]\nname='self'\nfamily='NET'\nmode='076'\nprovides=['/self']\nrequires=['/self']\n",
    );
    assert!(planned(&plan, "self").is_some());
    assert!(!has_diagnostic(&plan, "unprovided"));
}

#[test]
fn boot_plan_unknown_requirement_drops_only_dependent() {
    let plan = plan_of(
        "[[silos]]\nname='orphan'\nfamily='NET'\nmode='076'\nrequires=['/missing']\n[[silos]]\nname='independent'\nfamily='NET'\nmode='076'\n",
    );
    assert!(planned(&plan, "orphan").is_none());
    assert!(planned(&plan, "independent").is_some());
    assert!(has_diagnostic(
        &plan,
        "requires unprovided service '/missing'"
    ));
}

#[test]
fn boot_plan_dependency_cycle_drops_all_members() {
    let plan = plan_of(
        "[[silos]]\nname='beta'\nfamily='NET'\nmode='076'\nprovides=['/b']\nrequires=['/a']\n[[silos]]\nname='alpha'\nfamily='NET'\nmode='076'\nprovides=['/a']\nrequires=['/b']\n",
    );
    assert!(planned(&plan, "alpha").is_none());
    assert!(planned(&plan, "beta").is_none());
    assert!(has_diagnostic(
        &plan,
        "dependency cycle among silos: alpha, beta"
    ));
}

#[test]
fn boot_plan_cycle_drop_cascades_to_dependents() {
    let plan = plan_of(
        "[[silos]]\nname='alpha'\nfamily='NET'\nmode='076'\nprovides=['/a']\nrequires=['/b']\n[[silos]]\nname='beta'\nfamily='NET'\nmode='076'\nprovides=['/b']\nrequires=['/a']\n[[silos]]\nname='leaf'\nfamily='NET'\nmode='076'\nrequires=['/a']\n",
    );
    assert!(planned(&plan, "leaf").is_none());
    assert!(has_diagnostic(&plan, "leaf depends on dropped silo alpha"));
}

#[test]
fn boot_plan_duplicate_provider_drops_later_silo() {
    let plan = plan_of(
        "[[silos]]\nname='first'\nfamily='NET'\nmode='076'\nprovides=['/shared']\n[[silos]]\nname='second'\nfamily='NET'\nmode='076'\nprovides=['/shared']\n[[silos]]\nname='consumer'\nfamily='NET'\nmode='076'\nrequires=['/shared']\n",
    );
    assert!(planned(&plan, "first").is_some());
    assert!(planned(&plan, "second").is_none());
    assert!(planned(&plan, "consumer").is_some());
    assert!(position(&plan, "first") < position(&plan, "consumer"));
    assert!(has_diagnostic(
        &plan,
        "provided by multiple silos, second skipped"
    ));
}

#[test]
fn boot_plan_invalid_provider_cannot_satisfy_dependency() {
    let plan = plan_of(
        "[[silos]]\nname='bad'\nfamily='FOO'\nmode='000'\nprovides=['/p']\n[[silos]]\nname='consumer'\nfamily='NET'\nmode='076'\nrequires=['/p']\n",
    );
    assert!(planned(&plan, "bad").is_none());
    assert!(planned(&plan, "consumer").is_none());
    assert!(has_diagnostic(&plan, "Invalid family 'FOO'"));
    assert!(has_diagnostic(&plan, "requires unprovided service '/p'"));
}

table_test!(
    boot_plan_profile_selection_matrix,
    [
        (
            "full",
            "admin_allow=[]",
            vec!["sys", "drv", "fs", "net", "wasm", "usr", "extra"],
        ),
        ("minimal", "admin_allow=[]", vec!["sys", "drv", "fs", "net"],),
        ("rescue", "admin_allow=['extra']", vec!["sys", "extra"],),
    ],
    |case| {
        let (profile, policy_line, expected) = case;
        let toml = format!(
            "[[silos]]\nname='sys'\nfamily='SYS'\nmode='700'\n[[silos]]\nname='drv'\nfamily='DRV'\nmode='076'\n[[silos]]\nname='fs'\nfamily='FS'\nmode='076'\n[[silos]]\nname='net'\nfamily='NET'\nmode='076'\n[[silos]]\nname='wasm'\nfamily='WASM'\nmode='006'\n[[silos]]\nname='usr'\nfamily='USR'\nmode='004'\n[[silos]]\nname='extra'\nfamily='USR'\nmode='004'\n[policy]\ntarget='{profile}'\n{policy_line}\n"
        );
        let plan = plan_with_policy(&toml);
        for name in ["sys", "drv", "fs", "net", "wasm", "usr", "extra"] {
            assert_eq!(
                planned(&plan, name).is_some(),
                expected.contains(&name),
                "{profile} {name}"
            );
        }
    }
);

#[test]
fn boot_plan_disable_overrides_profile_and_required_presence() {
    let plan = plan_with_policy(
        "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\n[[silos]]\nname='keep'\nfamily='NET'\nmode='076'\n[policy]\ntarget='full'\ndisable=['bus']\n",
    );
    assert!(planned(&plan, "bus").is_none());
    assert!(planned(&plan, "keep").is_some());
    assert!(planned(&plan, "network").is_some());
    assert!(planned(&plan, "dhcp-client").is_some());
}

#[test]
fn boot_plan_auto_sids_use_separate_family_ranges() {
    let plan = plan_of(
        "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='sys-auto'\nfamily='SYS'\nmode='700'\nsid=42\n[[silos]]\nname='user-auto'\nfamily='USR'\nmode='004'\nsid=42\n",
    );
    assert_eq!(planned(&plan, "sys-auto").unwrap().sid, SID_SYSTEM_FIRST);
    assert_eq!(planned(&plan, "user-auto").unwrap().sid, SID_USER_FIRST);
}

#[test]
fn boot_plan_auto_allocation_skips_later_fixed_sids() {
    let plan = plan_of(
        "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='auto-a'\nfamily='NET'\nmode='076'\n[[silos]]\nname='pinned'\nfamily='NET'\nmode='076'\nsid=100\n[[silos]]\nname='auto-b'\nfamily='NET'\nmode='076'\n",
    );
    assert_eq!(planned(&plan, "auto-a").unwrap().sid, 101);
    assert_eq!(planned(&plan, "pinned").unwrap().sid, 100);
    assert_eq!(planned(&plan, "auto-b").unwrap().sid, 102);
}

table_test!(
    boot_plan_auto_allocation_skips_fixed_sid_boundaries,
    [
        ("NET", SID_SYSTEM_FIRST - 1, SID_SYSTEM_FIRST),
        ("NET", SID_SYSTEM_FIRST, SID_SYSTEM_FIRST + 1),
        ("NET", SID_USER_FIRST - 1, SID_SYSTEM_FIRST),
        ("USR", SID_USER_FIRST - 1, SID_USER_FIRST),
        ("USR", SID_USER_FIRST, SID_USER_FIRST + 1),
        ("USR", u32::MAX, SID_USER_FIRST),
    ],
    |case| {
        let (family, fixed, expected) = case;
        let mode = if family == "NET" { "076" } else { "004" };
        let toml = format!(
            "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='pinned'\nfamily='{family}'\nmode='{mode}'\nsid={fixed}\n[[silos]]\nname='auto'\nfamily='{family}'\nmode='{mode}'\n"
        );
        let plan = plan_of(&toml);
        assert_eq!(planned(&plan, "pinned").unwrap().sid, fixed);
        assert_eq!(planned(&plan, "auto").unwrap().sid, expected);
    }
);

table_test!(
    boot_plan_reserved_sids_advance_cursors,
    [
        (vec![], SID_SYSTEM_FIRST),
        (vec![100u32], 101),
        (vec![100, 101], 102),
        (vec![101, 100], 102),
        (vec![100, 100], 101),
        (vec![SID_SYSTEM_FIRST - 1], SID_SYSTEM_FIRST),
        (vec![SID_USER_FIRST], SID_SYSTEM_FIRST),
        (vec![u32::MAX], SID_SYSTEM_FIRST),
    ],
    |case| {
        let (reserved, expected) = case;
        let toml = "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='auto'\nfamily='NET'\nmode='076'\n";
        let plan = plan_with_reserved(toml, &reserved);
        let sid = planned(&plan, "auto")
            .unwrap_or_else(|| panic!("missing auto for {reserved:?}: {plan:?}"))
            .sid;
        assert_eq!(sid, expected, "{reserved:?}");
    }
);

table_test!(
    boot_plan_reserved_user_sids_advance_user_cursor,
    [
        (vec![], SID_USER_FIRST),
        (vec![1000u32], 1001),
        (vec![1001, 1000], 1002),
        (vec![SID_SYSTEM_FIRST - 1], SID_USER_FIRST),
        (vec![SID_USER_FIRST - 1], SID_USER_FIRST),
        (vec![u32::MAX - 1], u32::MAX),
    ],
    |case| {
        let (reserved, expected) = case;
        let toml = "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='auto'\nfamily='USR'\nmode='004'\n";
        let plan = plan_with_reserved(toml, &reserved);
        let sid = planned(&plan, "auto")
            .unwrap_or_else(|| panic!("missing auto for {reserved:?}: {plan:?}"))
            .sid;
        assert_eq!(sid, expected, "{reserved:?}");
    }
);

#[test]
fn boot_plan_reserved_u32_max_exhausts_only_user_range() {
    let plan = plan_with_reserved(
        "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='auto-system'\nfamily='NET'\nmode='076'\n[[silos]]\nname='auto-user'\nfamily='USR'\nmode='004'\n",
        &[u32::MAX],
    );
    assert_eq!(planned(&plan, "auto-system").unwrap().sid, SID_SYSTEM_FIRST);
    assert!(planned(&plan, "auto-user").is_none());
    assert!(has_diagnostic(
        &plan,
        "user sid range exhausted, silo auto-user skipped"
    ));
}

#[test]
fn boot_plan_system_range_exhaustion_skips_auto_without_crossing_into_user_range() {
    let plan = plan_with_reserved(
        "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='auto-system'\nfamily='NET'\nmode='076'\n[[silos]]\nname='auto-user'\nfamily='USR'\nmode='004'\n",
        &[SID_USER_FIRST - 1],
    );
    assert!(planned(&plan, "auto-system").is_none());
    assert_eq!(planned(&plan, "auto-user").unwrap().sid, SID_USER_FIRST);
    assert!(has_diagnostic(
        &plan,
        "system sid range exhausted, silo auto-system skipped"
    ));
}

#[test]
fn boot_plan_user_range_exhaustion_skips_fixed_sid_collisions_at_u32_max() {
    let plan = plan_with_reserved(
        "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='pinned'\nfamily='USR'\nmode='004'\nsid=4294967295\n[[silos]]\nname='auto-a'\nfamily='USR'\nmode='004'\n[[silos]]\nname='auto-b'\nfamily='USR'\nmode='004'\n",
        &[u32::MAX - 1],
    );
    assert_eq!(planned(&plan, "pinned").unwrap().sid, u32::MAX);
    assert!(planned(&plan, "auto-a").is_none());
    assert!(planned(&plan, "auto-b").is_none());
    assert!(has_diagnostic(
        &plan,
        "user sid range exhausted, silo auto-a skipped"
    ));
    assert!(has_diagnostic(
        &plan,
        "user sid range exhausted, silo auto-b skipped"
    ));
}

#[test]
fn boot_plan_fixed_sid_colliding_with_reservation_is_skipped() {
    let plan = plan_with_reserved(
        "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='pinned'\nfamily='NET'\nmode='076'\nsid=100\n",
        &[100],
    );
    assert!(planned(&plan, "pinned").is_none());
    assert!(has_diagnostic(
        &plan,
        "sid 100 is already used, silo pinned skipped"
    ));
}

#[test]
fn boot_plan_duplicate_fixed_sid_skips_second_declaration() {
    let plan = plan_of(
        "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='one'\nfamily='NET'\nmode='076'\nsid=600\n[[silos]]\nname='two'\nfamily='NET'\nmode='076'\nsid=600\n",
    );
    assert!(planned(&plan, "one").is_some());
    assert!(planned(&plan, "two").is_none());
    assert!(has_diagnostic(
        &plan,
        "sid 600 is already used, silo two skipped"
    ));
}

table_test!(
    boot_plan_fixed_sids_accept_u32_boundaries,
    [(0u32, 0), (u32::MAX, u32::MAX)],
    |case| {
        let (fixed, expected) = case;
        let toml = format!(
            "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n[[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n[[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n[[silos]]\nname='fixed'\nfamily='NET'\nmode='076'\nsid={fixed}\n"
        );
        let plan = plan_of(&toml);
        assert_eq!(planned(&plan, "fixed").unwrap().sid, expected);
    }
);

#[test]
fn boot_plan_invalid_sid_is_skipped_with_source_line() {
    let plan = plan_of("[[silos]]\nname='bad'\nfamily='NET'\nmode='076'\nsid='nope'\n");
    assert!(planned(&plan, "bad").is_none());
    let diagnostic = plan
        .diagnostics
        .iter()
        .find(|d| d.message.contains("invalid sid 'nope'"))
        .unwrap();
    assert_eq!(diagnostic.line, 1);
}

#[test]
fn boot_plan_restart_fields_propagate_to_all_strates() {
    let plan = plan_of(
        "[[silos]]\nname='svc'\nfamily='NET'\nmode='076'\nrestart='on_failure'\ncritical=true\nmax_restarts=7\n[[silos.strates]]\nname='a'\ntype='elf'\n[[silos.strates]]\nname='b'\ntype='wasm-runtime'\n",
    );
    let silo = planned(&plan, "svc").unwrap();
    assert_eq!(silo.restart, RestartPolicy::OnFailure);
    assert!(silo.critical);
    assert_eq!(silo.max_restarts, 7);
    assert_eq!(silo.strates.len(), 2);
    for strate in &silo.strates {
        assert_eq!(strate.restart, RestartPolicy::OnFailure);
        assert!(strate.critical);
        assert_eq!(strate.max_restarts, 7);
    }
}

#[test]
fn boot_plan_unknown_strate_is_ignored_without_dropping_siblings() {
    let plan = plan_of(
        "[[silos]]\nname='svc'\nfamily='NET'\nmode='076'\n[[silos.strates]]\nname='good'\ntype='elf'\n[[silos.strates]]\nname='bad'\ntype='quantum'\n",
    );
    let silo = planned(&plan, "svc").unwrap();
    assert_eq!(silo.strates.len(), 1);
    assert_eq!(silo.strates[0].name, "good");
    assert!(has_diagnostic(
        &plan,
        "Strate 'bad': unknown type 'quantum', ignored"
    ));
}

table_test!(
    boot_plan_wasm_app_runtime_label_resolution,
    [("missing", "missing"), ("", "default")],
    |case| {
        let (target, expected) = case;
        let toml = format!(
            "[[silos]]\nname='wasm'\nfamily='WASM'\nmode='006'\n[[silos.strates]]\nname='app'\ntype='wasm-app'\ntarget_strate='{target}'\n"
        );
        let plan = plan_of(&toml);
        assert_eq!(
            planned(&plan, "wasm").unwrap().strates[0].kind,
            PlannedKind::WasmApp {
                service_label: expected.into()
            }
        );
    }
);

#[test]
fn boot_plan_aggregates_grants_and_silo_digest() {
    let digest = sha256_hex(&sha256(b"main"));
    let plan = plan_of(&format!(
        "[[silos]]\nname='svc'\nfamily='DRV'\nmode='076'\nsha256='{digest}'\ngrants=['irq:1']\n[[silos.strates]]\nname='worker'\ntype='elf'\ngrants=['dma:1K', '/cfg:rw']\n"
    ));
    let silo = planned(&plan, "svc").unwrap();
    assert_eq!(silo.sha256.unwrap().as_str(), digest);
    assert_eq!(silo.grants.len(), 3);
    assert_eq!(silo.strates[0].grants.len(), 2);
}

// ---------------------------------------------------------------------------
// Backoff and restart budgets
// ---------------------------------------------------------------------------

#[test]
fn backoff_defaults() {
    let backoff = Backoff::new();
    assert_eq!(backoff.base_ms, 100);
    assert_eq!(backoff.cap_ms, 30_000);
    assert_eq!(backoff.delay_ms(), 100);
    assert_eq!(Backoff::default(), backoff);
}

#[test]
fn backoff_doubles_until_cap() {
    let mut backoff = Backoff::new();
    let expected = [
        100, 200, 400, 800, 1600, 3200, 6400, 12800, 25600, 30000, 30000,
    ];
    for delay in expected {
        assert_eq!(backoff.next(), delay);
    }
}

#[test]
fn backoff_delay_does_not_consume_attempt() {
    let mut backoff = Backoff::new();
    for _ in 0..5 {
        assert_eq!(backoff.delay_ms(), 100);
    }
    assert_eq!(backoff.next(), 100);
    for _ in 0..5 {
        assert_eq!(backoff.delay_ms(), 200);
    }
    assert_eq!(backoff.next(), 200);
}

table_test!(
    backoff_respects_custom_base_and_cap,
    [
        (0, 30_000, 0),
        (1, 1, 1),
        (1000, 500, 500),
        (100, 0, 0),
        (u32::MAX, u32::MAX, u32::MAX),
    ],
    |case| {
        let (base, cap, expected) = case;
        let mut backoff = Backoff::new();
        backoff.base_ms = base;
        backoff.cap_ms = cap;
        assert_eq!(backoff.delay_ms(), expected);
        assert_eq!(backoff.next(), expected);
    }
);

#[test]
fn backoff_saturates_instead_of_overflowing() {
    let mut backoff = Backoff::new();
    backoff.base_ms = 2_000_000_000;
    backoff.cap_ms = u32::MAX;
    assert_eq!(backoff.next(), 2_000_000_000);
    assert_eq!(backoff.next(), 4_000_000_000);
    assert_eq!(backoff.next(), u32::MAX);
    for _ in 0..40 {
        assert_eq!(backoff.next(), u32::MAX);
    }
}

#[test]
fn backoff_reset_restores_first_delay() {
    let mut backoff = Backoff::new();
    for _ in 0..20 {
        backoff.next();
    }
    assert_eq!(backoff.delay_ms(), 30_000);
    backoff.reset();
    assert_eq!(backoff.delay_ms(), 100);
    assert_eq!(backoff.next(), 100);
}

#[test]
fn restart_budget_defaults_and_custom_caps() {
    let default = RestartBudget::new();
    assert_eq!(default.max_restarts, 3);
    assert_eq!(default.window_ms, 60_000);
    assert_eq!(default.stable_ms, 60_000);
    assert_eq!(RestartBudget::default(), default);
    for cap in [0u8, 1, 3, 255] {
        let budget = RestartBudget::with_max(cap);
        assert_eq!(budget.max_restarts, cap);
        assert_eq!(budget.window_ms, 60_000);
        assert_eq!(budget.stable_ms, 60_000);
    }
}

#[test]
fn restart_budget_window_boundary_is_inclusive() {
    let budget = RestartBudget::with_max(3);
    let restarts = [59_999u64, 60_000, 60_001, 120_001];
    assert_eq!(budget.window_count(120_000, &restarts), 3);
    assert!(budget.is_exhausted(120_000, &restarts));
    assert_eq!(budget.window_count(0, &[0, 1]), 2);
}

#[test]
fn restart_budget_is_rolling() {
    let budget = RestartBudget::with_max(2);
    let restarts = [1_000u64, 2_000];
    assert!(budget.is_exhausted(3_000, &restarts));
    assert!(!budget.is_exhausted(61_001, &restarts));
    assert_eq!(budget.window_count(61_001, &restarts), 1);
}

#[test]
fn restart_budget_zero_cap_is_immediately_exhausted() {
    let budget = RestartBudget::with_max(0);
    assert!(budget.is_exhausted(0, &[]));
    assert!(budget.is_exhausted(u64::MAX, &[]));
}

#[test]
fn restart_budget_max_cap_counts_all_255_entries() {
    let budget = RestartBudget::with_max(255);
    let restarts: Vec<u64> = (0..255).collect();
    assert_eq!(budget.window_count(255, &restarts), 255);
    assert!(!budget.is_exhausted(255, &restarts[..254]));
    assert!(budget.is_exhausted(255, &restarts));
}

#[test]
fn restart_budget_stability_boundary_and_clock_reversal() {
    let budget = RestartBudget::new();
    assert!(!budget.is_stable(69_999, 10_000));
    assert!(budget.is_stable(70_000, 10_000));
    assert!(budget.is_stable(70_001, 10_000));
    assert!(!budget.is_stable(9_999, 10_000));
    let zero_stable = RestartBudget {
        stable_ms: 0,
        ..RestartBudget::new()
    };
    assert!(zero_stable.is_stable(9_999, 10_000));
}

// ---------------------------------------------------------------------------
// Regression tests: security / bounds hardening
// ---------------------------------------------------------------------------

#[test]
fn mode_above_nine_bits_is_rejected() {
    let mut def = silo_def("wide", "SYS", "777");
    def.mode = Ok(Mode(0o1000));
    let err = validate_silo(&def).unwrap_err();
    assert!(
        err.message.contains("exceeds family ceiling"),
        "{}",
        err.message
    );
    let mut def = silo_def("wide", "USR", "000");
    def.mode = Ok(Mode(0o1777));
    assert!(validate_silo(&def).is_err());
}

table_test!(
    service_path_rejects_traversal_and_controls,
    ["/../etc", "/a/../b", "/a\0b", "/a\u{1}b"],
    |text| {
        assert!(ServicePath::parse(text).is_none(), "{text:?}");
    }
);

#[test]
fn strate_grants_are_validated_with_silo_grants() {
    let plan = plan_of(
        "[[silos]]\nname='wasm'\nfamily='WASM'\nmode='006'\n\
         [[silos.strates]]\nname='app'\ntype='elf'\ngrants=['irq:5']\n",
    );
    assert!(planned(&plan, "wasm").is_none());
    assert!(plan
        .diagnostics
        .iter()
        .any(|d| d.message.contains("grant 'irq:5' not allowed")));

    let plan = plan_of(
        "[[silos]]\nname='usr'\nfamily='USR'\nmode='004'\n\
         [[silos.strates]]\nname='app'\ntype='elf'\ngrants=['/data:rw']\n",
    );
    assert!(planned(&plan, "usr").is_none());
    assert!(plan
        .diagnostics
        .iter()
        .any(|d| d.message.contains("write grant 'path:/data:rw'")));

    let plan = plan_of(
        "[[silos]]\nname='drv'\nfamily='DRV'\nmode='076'\ngrants=['irq:1']\n\
         [[silos.strates]]\nname='app'\ntype='elf'\ngrants=['irq:01']\n",
    );
    assert!(planned(&plan, "drv").is_none());
    assert!(plan
        .diagnostics
        .iter()
        .any(|d| d.message.contains("duplicate grant")));
}

#[test]
fn duplicate_silo_names_drop_the_later_definition() {
    let plan = plan_of(
        "[[silos]]\nname='dup'\nfamily='NET'\nmode='076'\nsid=500\n\
         [[silos]]\nname='dup'\nfamily='NET'\nmode='076'\nsid=501\n",
    );
    let dups: Vec<&init_config::PlannedSilo> =
        plan.silos.iter().filter(|s| s.name == "dup").collect();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].sid, 500);
    assert!(plan
        .diagnostics
        .iter()
        .any(|d| d.message.contains("duplicate silo name 'dup'")));
}

#[test]
fn parser_enforces_size_and_table_bounds() {
    use init_config::parse::{MAX_CONFIG_BYTES, MAX_DIAGNOSTICS, MAX_SILOS, MAX_STRATES_PER_SILO};

    let oversized = "a".repeat(MAX_CONFIG_BYTES + 1);
    let parsed = parse_config(&oversized);
    assert!(parsed.silos.is_empty());
    assert!(parsed
        .diagnostics
        .iter()
        .any(|d| d.message.contains("exceeds maximum")));

    let mut many = String::new();
    for i in 0..MAX_SILOS + 2 {
        many.push_str(&format!(
            "[[silos]]\nname='s{i}'\nfamily='NET'\nmode='076'\n"
        ));
    }
    let parsed = parse_config(&many);
    assert_eq!(parsed.silos.len(), MAX_SILOS);
    assert!(parsed
        .diagnostics
        .iter()
        .any(|d| d.message.contains("more than")));

    let mut strates = String::from("[[silos]]\nname='s'\nfamily='NET'\nmode='076'\n");
    for i in 0..MAX_STRATES_PER_SILO + 1 {
        strates.push_str(&format!(
            "[[silos.strates]]\nname='t{i}'\nbinary='/initfs/x'\ntype='elf'\n"
        ));
    }
    let parsed = parse_config(&strates);
    assert_eq!(parsed.silos.len(), 1);
    assert_eq!(parsed.silos[0].strates.len(), MAX_STRATES_PER_SILO);
    assert!(parsed
        .diagnostics
        .iter()
        .any(|d| d.message.contains("more than")));

    let mut noisy = String::from("[[silos]]\nname='s'\nfamily='NET'\nmode='076'\n");
    for _ in 0..MAX_DIAGNOSTICS + 32 {
        noisy.push_str("provides=['relative']\n");
    }
    let parsed = parse_config(&noisy);
    assert!(parsed.diagnostics.len() <= MAX_DIAGNOSTICS);
}

#[test]
fn reload_live_reservation_allows_fixed_sid_for_owning_silo() {
    let toml = "[[silos]]\nname='bus'\nfamily='DRV'\nmode='076'\nsid=500\n\
                [[silos]]\nname='network'\nfamily='NET'\nmode='076'\nsid=501\n\
                [[silos]]\nname='dhcp-client'\nfamily='NET'\nmode='076'\nsid=502\n\
                [[silos]]\nname='pinned'\nfamily='NET'\nmode='076'\nsid=600\n\
                [[silos]]\nname='auto'\nfamily='NET'\nmode='076'\n";
    let mut parsed = parse_config(toml);
    let live = [(600u32, "pinned")];
    let plan = build_plan_with_reserved_live(
        core::mem::take(&mut parsed.silos),
        parsed.diagnostics,
        Policy::default(),
        &live,
    );
    assert_eq!(planned(&plan, "pinned").unwrap().sid, 600);
    let auto = planned(&plan, "auto").unwrap().sid;
    assert_ne!(auto, 600);
    assert!(auto >= SID_SYSTEM_FIRST);

    let mut parsed = parse_config(toml);
    let live = [(600u32, "someone-else")];
    let plan = build_plan_with_reserved_live(
        core::mem::take(&mut parsed.silos),
        parsed.diagnostics,
        Policy::default(),
        &live,
    );
    assert!(planned(&plan, "pinned").is_none());
    assert!(has_diagnostic(
        &plan,
        "sid 600 is already used, silo pinned skipped"
    ));
}
