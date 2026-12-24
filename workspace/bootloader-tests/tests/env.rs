use bootloader_tests::env::{push_line, push_raw, write_nul, CAPACITY};

#[test]
fn push_line_writes_only_complete_lines() {
    let mut buf = [0xAAu8; 8];
    let mut len = 0usize;
    assert!(push_line(&mut buf, &mut len, 7, "abc"));
    assert_eq!(&buf[..4], b"abc\n");
    assert_eq!(len, 4);
    // "def" plus newline would reach byte 8, one past the NUL limit (7).
    assert!(!push_line(&mut buf, &mut len, 7, "def"));
    assert_eq!(len, 4);
    assert_eq!(buf[4], 0xAA);
    // Exactly filling the limit still leaves the final byte for the NUL.
    assert!(push_line(&mut buf, &mut len, 7, "xy"));
    assert_eq!(len, 7);
    write_nul(&mut buf, len);
    assert_eq!(buf[7], 0);
    assert_eq!(&buf[..7], b"abc\nxy\n");
}

#[test]
fn push_line_rejects_injection_and_overflow() {
    let mut buf = [0u8; 16];
    let mut len = 0usize;
    for line in ["a\nb", "a\0b"] {
        assert!(!push_line(&mut buf, &mut len, 15, line));
        assert_eq!(len, 0);
    }
    len = usize::MAX;
    assert!(!push_line(&mut buf, &mut len, 15, "x"));
    assert_eq!(len, usize::MAX);
    let mut empty = [];
    let mut empty_len = 0usize;
    assert!(!push_line(&mut empty, &mut empty_len, usize::MAX, "x"));
    write_nul(&mut empty, 0);
}

#[test]
fn loader_defaults_survive_a_full_user_environment() {
    let mut loader = [0u8; 512];
    let mut loader_len = 0usize;
    let loader_limit = loader.len() - 1;
    assert!(push_line(
        &mut loader,
        &mut loader_len,
        loader_limit,
        "loader=strat9-bootloader-uefi"
    ));
    assert!(push_line(
        &mut loader,
        &mut loader_len,
        loader_limit,
        "loader.paging=wx-uc-v1"
    ));
    let loader_bytes = loader[..loader_len].to_vec();

    let mut env = [0u8; CAPACITY];
    let mut len = 0usize;
    let env_limit = env.len() - 1;
    let user_limit = env_limit - loader_bytes.len();
    let mut lines = 0usize;
    while push_line(
        &mut env,
        &mut len,
        user_limit,
        &format!("user.key{}=value", lines),
    ) {
        lines += 1;
        if lines > 1000 {
            panic!("user environment never filled");
        }
    }
    assert!(lines > 100, "expected hundreds of user lines, got {lines}");
    assert!(push_raw(
        &mut env,
        &mut len,
        env_limit,
        &loader_bytes
    ));
    write_nul(&mut env, len);
    let text = core::str::from_utf8(&env[..len]).unwrap();
    assert!(text.ends_with("loader=strat9-bootloader-uefi\nloader.paging=wx-uc-v1\n"));
    assert!(text.starts_with("user.key0=value\n"));
    assert_eq!(env[len], 0);
    // Every accepted line is complete; the last byte before the loader block
    // is a newline, never a truncated key or UTF-8 sequence.
    let user = &text[..len - loader_bytes.len()];
    assert!(user.is_empty() || user.ends_with('\n'));
}
