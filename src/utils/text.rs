use super::*;

pub fn encode_uri(v: &str) -> String {
    let mut output = String::with_capacity(v.len());
    for (index, part) in v.split('/').enumerate() {
        if index > 0 {
            output.push('/');
        }
        urlencoding::Encoded::new(part).append_to(&mut output);
    }
    output
}

pub fn decode_uri(v: &str) -> Option<Cow<'_, str>> {
    percent_encoding::percent_decode(v.as_bytes())
        .decode_utf8()
        .ok()
}

/// Whether `value` uses NTFS alternate data stream syntax.
///
/// On Windows `:` in a path component addresses an alternate data stream
/// (`file:stream`, `file:stream:$DATA`, `file::$DATA`, ...). dufs does not
/// support ADS paths: they are filesystem aliases of their base entry and must
/// never bypass the base entry's path rules. Rejecting every component that
/// contains `:` removes that alias surface before authorization. Other
/// platforms allow `:` in ordinary file names and are unaffected.
pub fn contains_ntfs_stream_syntax(value: &str) -> bool {
    cfg!(windows) && value.contains(':')
}

/// Whether a single path component is safe to use on the current platform.
///
/// Callers match existing directory entries exactly first, but this check is
/// not limited to names that do not exist yet: Windows request parsing and
/// case-rename resolution also validate candidate components with it.
/// Rejecting Win32 aliases and invalid names prevents the platform from
/// silently rewriting a name (`foo.` -> `foo`), addressing a device (`NUL`)
/// or treating a colon as an alternate data stream.
pub fn is_valid_new_component(value: &str) -> bool {
    if value.is_empty() || value == "." || value == ".." || value.contains('\0') {
        return false;
    }
    if !cfg!(windows) {
        return true;
    }
    if value.contains(['\\', '/', ':', '<', '>', '"', '|', '?', '*']) {
        return false;
    }
    if value.chars().any(|c| c.is_control()) {
        return false;
    }
    if value.ends_with('.') || value.ends_with(' ') {
        return false;
    }
    !is_windows_reserved_name(value)
}

/// Whether a name is a Win32 reserved device name, with or without extension.
pub fn is_windows_reserved_name(value: &str) -> bool {
    let stem = value
        .split('.')
        .next()
        .unwrap_or(value)
        .trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let rest = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    matches!(
        rest,
        Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    )
}

/// Best-effort key for detecting common name collisions in configuration and
/// authorization rules.
///
/// This is not a complete model of any filesystem's name lookup rules and is
/// not used to authorize requests. Filesystems also fold or normalize names in
/// ways not represented here (for example ext4/f2fs casefold removal of
/// Default_Ignorable_Code_Point characters), and those limits are documented
/// in SECURITY.md.
pub fn name_collision_key(value: &str) -> String {
    fold_uname(value).trim_end_matches(['.', ' ']).to_string()
}

/// Whether `a` and `b` are case- or normalization-equivalent spellings of the
/// same path component on common case-insensitive / normalization-insensitive
/// filesystems.
pub fn names_case_equivalent(a: &str, b: &str) -> bool {
    fold_uname(a) == fold_uname(b)
}

pub(crate) fn fold_uname(value: &str) -> String {
    let normalized: String = value.nfc().collect();
    let folded: String = normalized.as_str().case_fold().collect();
    folded.nfc().collect()
}

/// Whether two path component names may collide under the best-effort key
/// above. Used to reject obviously ambiguous authorization rules; it is not a
/// security boundary for filesystem aliases.
pub fn names_conflict(a: &str, b: &str) -> bool {
    a == b || name_collision_key(a) == name_collision_key(b) || a.eq_ignore_ascii_case(b)
}

pub fn get_file_name(path: &Path) -> &str {
    path.file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
}

pub fn try_get_file_name(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(|| anyhow!("Failed to get file name of `{}`", path.display()))
}

#[cfg(test)]
pub fn glob(pattern: &str, target: &str) -> bool {
    let Ok(pat) = ::glob::Pattern::new(pattern) else {
        return false;
    };
    pat.matches(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_uri_preserves_segments_and_matches_urlencoding() {
        let legacy = |value: &str| {
            value
                .split('/')
                .map(urlencoding::encode)
                .collect::<Vec<_>>()
                .join("/")
        };
        let cases = [
            "",
            "/",
            "a/b",
            "a//b/",
            "hello world.txt",
            "100%.txt",
            "a?b#c&d=e+f",
            r"a\b\c",
            "中文/😀 file",
            "\t\r\n",
            "AZaz09-_.~",
            "!*'()@$,;=:[]",
            "café",
        ];
        for value in cases {
            assert_eq!(encode_uri(value), legacy(value), "{value:?}");
        }
        assert_eq!(
            encode_uri("中文/😀 file"),
            "%E4%B8%AD%E6%96%87/%F0%9F%98%80%20file"
        );
        assert_eq!(encode_uri("a//b"), "a//b");
    }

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
    fn decode_uri_rejects_invalid_utf8() {
        assert!(decode_uri("%FF").is_none());
        assert_eq!(decode_uri("%E4%B8%AD").unwrap(), "中");
        assert_eq!(decode_uri("hello%20world").unwrap(), "hello world");
    }

    #[test]
    fn is_valid_new_component_rejects_unsafe_names() {
        for name in ["", ".", "..", "a\0b"] {
            assert!(!is_valid_new_component(name), "{name:?}");
        }
        for name in ["hello.txt", "中文"] {
            assert!(is_valid_new_component(name), "{name:?}");
        }
        assert_eq!(is_valid_new_component("a:b"), !cfg!(windows));
        #[cfg(windows)]
        for name in ["CON", "file.", "file ", "a<b", "a|b"] {
            assert!(!is_valid_new_component(name), "{name:?}");
        }
    }

    #[test]
    fn try_get_file_name_errors_without_file_name() {
        assert!(try_get_file_name(Path::new("/")).is_err());
        assert_eq!(
            try_get_file_name(Path::new("/dir/file.txt")).unwrap(),
            "file.txt"
        );
        assert_eq!(contains_ntfs_stream_syntax("a:b"), cfg!(windows));
    }
}
