use super::*;

#[test]
fn test_name_conflicts() {
    assert!(names_conflict("Foo", "foo"));
    assert!(names_conflict("café", "cafe\u{301}"));
    assert!(names_conflict("CON", "CON."));
    assert!(!names_conflict("a", "b"));
    // Full Unicode case folding, not just lowercase()
    for (a, b) in [
        ("Σ", "σ"),
        ("Σ", "ς"),
        ("σ", "ς"),
        ("s", "ſ"),
        ("µ", "μ"),
        ("µ", "Μ"),
        ("ß", "ss"),
        ("ﬀ", "ff"),
    ] {
        assert!(names_conflict(a, b), "{a} / {b}");
        assert_eq!(name_collision_key(a), name_collision_key(b), "{a} / {b}");
    }
}

#[test]
fn test_windows_reserved_name() {
    for name in [
        "CON", "con.txt", "NUL", "COM1", "lpt9.log", "COM¹", "CONOUT$",
    ] {
        assert!(is_windows_reserved_name(name), "{name}");
    }
    for name in ["console", "COM0", "file.txt", "NUL2"] {
        assert!(!is_windows_reserved_name(name), "{name}");
    }
}

#[test]
fn test_glob_key() {
    assert!(glob("", ""));
    assert!(glob(".*", ".git"));
    assert!(glob("abc", "abc"));
    assert!(glob("a*c", "abc"));
    assert!(glob("a?c", "abc"));
    assert!(glob("a*c", "abbc"));
    assert!(glob("*c", "abc"));
    assert!(glob("a*", "abc"));
    assert!(glob("?c", "bc"));
    assert!(glob("a?", "ab"));
    assert!(!glob("abc", "adc"));
    assert!(!glob("abc", "abcd"));
    assert!(!glob("a?c", "abbc"));
    assert!(!glob("*.log", "log"));
    assert!(glob("*.abc-cba", "xyz.abc-cba"));
    assert!(glob("*.abc-cba", "123.xyz.abc-cba"));
    assert!(glob("*.log", ".log"));
    assert!(glob("*.log", "a.log"));
    assert!(glob("*/", "abc/"));
    assert!(!glob("*/", "abc"));
}

#[test]
fn test_join_within() {
    let base = if cfg!(windows) {
        Path::new(r"C:\srv\assets")
    } else {
        Path::new("/srv/assets")
    };
    assert_eq!(join_within(base, "index.js"), Some(base.join("index.js")));
    assert_eq!(
        join_within(base, "css/index.css"),
        Some(base.join("css/index.css"))
    );
    // An operand that `Path::join` treats as replacing the base is refused.
    let escape = if cfg!(windows) {
        "C:secret"
    } else {
        "/etc/passwd"
    };
    assert_eq!(join_within(base, escape), None);
    // `starts_with` is lexical, so `..` must be rejected explicitly.
    assert_eq!(join_within(base, ".."), None);
    assert_eq!(join_within(base, "a/../secret"), None);
    assert_eq!(join_within(base, "a/../../secret"), None);
}

#[test]
fn test_to_last_modified_out_of_range() {
    assert!(to_last_modified(UNIX_EPOCH).is_some());
    assert!(to_last_modified(UNIX_EPOCH - Duration::from_secs(1)).is_none());
    assert!(to_last_modified(UNIX_EPOCH + Duration::from_secs(253_402_300_799)).is_some());
    assert!(to_last_modified(UNIX_EPOCH + Duration::from_secs(253_402_300_800)).is_none());
}

#[test]
fn test_parse_range() {
    assert_eq!(parse_range("bytes=0-499", 500), Some(vec![(0, 499)]));
    assert_eq!(parse_range("bytes=0-", 500), Some(vec![(0, 499)]));
    assert_eq!(parse_range("bytes=299-", 500), Some(vec![(299, 499)]));
    assert_eq!(parse_range("bytes=-500", 500), Some(vec![(0, 499)]));
    assert_eq!(parse_range("bytes=-300", 500), Some(vec![(200, 499)]));
    assert_eq!(
        parse_range("bytes=0-199, 100-399, 400-, -200", 500),
        Some(vec![(0, 199), (100, 399), (400, 499), (300, 499)])
    );
    // RFC 9110 §14.1.2: last-pos >= size is clamped to size - 1
    assert_eq!(parse_range("bytes=0-500", 500), Some(vec![(0, 499)]));
    assert_eq!(parse_range("bytes=0-999", 500), Some(vec![(0, 499)]));
    assert_eq!(parse_range("bytes=300-999", 500), Some(vec![(300, 499)]));
    assert_eq!(
        parse_range("bytes=0-199, 300-999", 500),
        Some(vec![(0, 199), (300, 499)])
    );
    // issue #735: 5-byte file
    assert_eq!(parse_range("bytes=0-5", 5), Some(vec![(0, 4)]));
    assert_eq!(parse_range("bytes=0-9", 5), Some(vec![(0, 4)]));
    assert_eq!(parse_range("bytes=5-", 5), None);
    // RFC 9110 §14.1.2: a suffix longer than the file selects the whole file
    assert_eq!(parse_range("bytes=-501", 500), Some(vec![(0, 499)]));
    assert_eq!(parse_range("bytes=-65536", 18), Some(vec![(0, 17)]));
    // A zero-length representation has no representable byte range; the
    // server ignores Range for it and answers 200 (RFC 9110 §14.2).
    assert_eq!(parse_range("bytes=-5", 0), None);
    assert_eq!(parse_range("bytes=0-199,", 500), None);
    // RFC 9110 §14.1.1: unsatisfiable ranges are skipped as long as one
    // range of the set is satisfiable
    assert_eq!(parse_range("bytes=0-199, 500-", 500), Some(vec![(0, 199)]));
    assert_eq!(
        parse_range("bytes=500-, 600-699, 0-199, -0", 500),
        Some(vec![(0, 199)])
    );
    assert_eq!(parse_range("bytes=500-, 600-699, -0", 500), None);
    // a malformed range still invalidates the whole set
    assert_eq!(parse_range("bytes=0-199, 600-x", 500), None);
    assert_eq!(parse_range("bytes=0-199, 600-599", 500), None);
    // strict parsing (used by X-Update-Range) requires every range to be
    // satisfiable
    assert_eq!(
        parse_range_strict("bytes=0-199, 100-399", 500),
        Some(vec![(0, 199), (100, 399)])
    );
    assert_eq!(parse_range_strict("bytes=0-199, 500-", 500), None);
    assert_eq!(parse_range_strict("bytes=500-, 0-199", 500), None);
    assert_eq!(parse_range_strict("bytes=0-199, -0", 500), None);
    // a zero-length suffix range is unsatisfiable and must not underflow
    assert_eq!(parse_range("bytes=-0", 500), None);
    assert_eq!(parse_range("bytes=-0", 0), None);
    assert_eq!(parse_range("bytes=0-", 0), None);
    assert_eq!(parse_range("bytes=0-0", 0), None);
    // duplicate ranges are ignored
    assert_eq!(parse_range("bytes=0-9, 0-9, 0-9", 500), Some(vec![(0, 9)]));
    // too many ranges are rejected to bound the work of a single request
    let too_many = (0..MAX_RANGES + 1)
        .map(|i| format!("{}-{}", i * 2, i * 2 + 1))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(parse_range(&format!("bytes={too_many}"), 1000), None);
}
