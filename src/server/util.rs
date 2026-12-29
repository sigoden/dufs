use super::*;
use std::collections::HashMap;

pub(crate) fn is_head_only(method: &Method) -> bool {
    *method == Method::HEAD || *method == Method::OPTIONS
}

pub(crate) fn system_time_to_millis(time: &SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn render_html_template(
    template: &str,
    uri_prefix: &str,
    assets_prefix: &str,
) -> String {
    template
        .replace("__ASSETS_PREFIX__", &format!("{uri_prefix}{assets_prefix}"))
        .replace("__PATH_PREFIX__", uri_prefix)
}

pub(crate) fn normalize_path(path: &Path) -> String {
    let path = path.to_str().unwrap_or_default();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

pub(crate) async fn ensure_path_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if fs::symlink_metadata(parent).await.is_err() {
            fs::create_dir_all(&parent).await?;
        }
    }
    Ok(())
}

/// Whether the direct parent collection of `path` already exists and is a
/// directory. WebDAV MKCOL/COPY/MOVE must not create missing intermediate
/// collections (RFC 4918 sections 9.3.1, 9.8.5, 9.9.4).
pub(crate) async fn parent_dir_exists(path: &Path) -> bool {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            fs::metadata(parent).await.is_ok_and(|meta| meta.is_dir())
        }
        _ => true,
    }
}

/// Parse the WebDAV `Overwrite` header (RFC 4918 section 10.6). The `T`/`F`
/// literals are case-insensitive; any other value is rejected rather than
/// treated as an implicit overwrite.
pub(crate) fn parse_overwrite(headers: &HeaderMap) -> Option<bool> {
    let value = match headers.get("overwrite") {
        Some(value) => value.as_bytes(),
        None => return Some(true),
    };
    if value.eq_ignore_ascii_case(b"T") {
        Some(true)
    } else if value.eq_ignore_ascii_case(b"F") {
        Some(false)
    } else {
        None
    }
}

/// Whether `path` is a symlink, or a directory containing one at any depth.
///
/// `MOVE` relocates a link without changing its text, so a relative target can
/// begin resolving somewhere else after the move. This check lets the caller
/// refuse such moves when path authorization is enabled.
pub(crate) async fn contains_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path).await {
        Ok(meta) if meta.is_symlink() => true,
        Ok(meta) if meta.is_dir() => {
            let path = path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                WalkDir::new(path)
                    .follow_links(false)
                    .into_iter()
                    .any(|entry| match entry {
                        Ok(entry) => entry.file_type().is_symlink(),
                        // An unreadable subtree could hide a link; fail closed.
                        Err(_) => true,
                    })
            })
            .await
            // Fail closed if the blocking task cannot run.
            .unwrap_or(true)
        }
        _ => false,
    }
}

pub(crate) async fn copy_new_file(src: &Path, dest: &Path) -> std::io::Result<()> {
    let mut src_file = fs::File::open(src).await?;
    let permissions = src_file.metadata().await?.permissions();
    let mut dest_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .await?;
    if let Err(err) = io::copy(&mut src_file, &mut dest_file).await {
        drop(dest_file);
        let _ = fs::remove_file(dest).await;
        return Err(err);
    }
    drop(dest_file);
    if let Err(err) = fs::set_permissions(dest, permissions).await {
        let _ = fs::remove_file(dest).await;
        return Err(err);
    }
    Ok(())
}

#[derive(Debug, Default, Clone)]
pub(crate) struct HiddenPatterns {
    patterns: Vec<HiddenPattern>,
}

#[derive(Debug, Clone)]
struct HiddenPattern {
    full: Option<::glob::Pattern>,
    dir_only: Option<::glob::Pattern>,
}

impl HiddenPatterns {
    pub(crate) fn new(patterns: &[String]) -> Self {
        let patterns = patterns
            .iter()
            .map(|value| {
                let dir_only = value
                    .strip_suffix('/')
                    .and_then(|value| ::glob::Pattern::new(value).ok());
                HiddenPattern {
                    full: ::glob::Pattern::new(value).ok(),
                    dir_only,
                }
            })
            .collect();
        Self { patterns }
    }

    pub(crate) fn matches(&self, file_name: &str, is_dir: bool) -> bool {
        self.patterns.iter().any(|pattern| {
            if is_dir {
                if let Some(dir_only) = &pattern.dir_only {
                    return dir_only.matches(file_name);
                }
            }
            pattern
                .full
                .as_ref()
                .is_some_and(|pattern| pattern.matches(file_name))
        })
    }
}

pub(crate) fn parse_upload_offset(
    headers: &HeaderMap<HeaderValue>,
    size: u64,
) -> Result<Option<u64>> {
    let Some(value) = headers.get("x-update-range") else {
        return Ok(None);
    };
    let err = || anyhow!("Invalid X-Update-Range Header");
    let value = value.to_str().map_err(|_| err())?;
    if value == "append" {
        return Ok(Some(size));
    }
    if let Some(offset) = parse_explicit_append_offset(value, size) {
        return Ok(Some(offset));
    }
    // Unlike GET, reject the whole header if any range is unsatisfiable so an
    // out-of-bounds first range cannot fall through to a later valid range.
    let ranges = parse_range_strict(value, size).ok_or_else(err)?;
    let (start, _) = ranges.first().ok_or_else(err)?;
    Ok(Some(*start))
}

/// Parse `bytes=<size>-` or `bytes=<size>-<end>` as an append at EOF.
pub(crate) fn parse_explicit_append_offset(value: &str, size: u64) -> Option<u64> {
    let (unit, range) = value.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    if range.contains(',') {
        return None;
    }
    let (start, end) = range.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    if start != size {
        return None;
    }
    if !end.is_empty() {
        let end: u64 = end.parse().ok()?;
        if end < start {
            return None;
        }
    }
    Some(size)
}

#[derive(Debug, Default, Clone)]
pub(crate) struct QueryParams(HashMap<String, String>);

impl QueryParams {
    pub(crate) fn parse(query: &str) -> Self {
        Self(
            form_urlencoded::parse(query.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
        )
    }

    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Whether `name` is present as a valueless flag (e.g. `?json`).
    pub(crate) fn flag(&self, name: &str) -> bool {
        self.get(name).is_some_and(str::is_empty)
    }

    pub(crate) fn set_flag(&mut self, name: &str) {
        self.0.insert(name.to_string(), String::new());
    }

    pub(crate) fn sort(&self, default: SortBy) -> SortBy {
        self.get("sort")
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    }

    pub(crate) fn order(&self, default: SortOrder) -> SortOrder {
        self.get("order")
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range_headers(value: &str) -> HeaderMap<HeaderValue> {
        let mut headers = HeaderMap::new();
        headers.insert("x-update-range", value.parse().unwrap());
        headers
    }

    #[test]
    fn render_html_template_replaces_assets_before_path_prefix() {
        assert_eq!(
            render_html_template(
                "<a href=\"__PATH_PREFIX__\"><img src=\"__ASSETS_PREFIX__x.png\"></a>",
                "/files/",
                "__dufs_v1__/"
            ),
            "<a href=\"/files/\"><img src=\"/files/__dufs_v1__/x.png\"></a>"
        );
        // Replacing assets first means a token embedded in the URI prefix is
        // not expanded a second time.
        assert_eq!(
            render_html_template("__ASSETS_PREFIX__", "__ASSETS_PREFIX__", "x/"),
            "__ASSETS_PREFIX__x/"
        );
    }

    #[test]
    fn parse_overwrite_accepts_case_insensitive_boolean_literals() {
        assert_eq!(parse_overwrite(&HeaderMap::new()), Some(true));

        for (value, expected) in [
            ("T", Some(true)),
            ("t", Some(true)),
            ("F", Some(false)),
            ("f", Some(false)),
            ("true", None),
            ("0", None),
            (" T", None),
            ("", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("overwrite", value.parse().unwrap());
            assert_eq!(parse_overwrite(&headers), expected, "{value:?}");
        }
    }

    #[test]
    fn parse_explicit_append_requires_exact_eof_start() {
        assert_eq!(parse_explicit_append_offset("bytes=10-", 10), Some(10));
        assert_eq!(parse_explicit_append_offset("bytes=10-20", 10), Some(10));
        assert_eq!(parse_explicit_append_offset("bytes=10-10", 10), Some(10));
        assert_eq!(parse_explicit_append_offset("bytes=10-9", 10), None);
        assert_eq!(parse_explicit_append_offset("bytes=9-", 10), None);
        assert_eq!(parse_explicit_append_offset("bytes=11-", 10), None);
        assert_eq!(parse_explicit_append_offset("bytes=10-20,11-12", 10), None);
        assert_eq!(parse_explicit_append_offset("items=10-", 10), None);
        assert_eq!(parse_explicit_append_offset("bytes=x-", 10), None);
        assert_eq!(parse_explicit_append_offset("Bytes=10-", 10), Some(10));
    }

    #[test]
    fn parse_upload_offset_supports_append_and_strict_ranges() {
        assert_eq!(parse_upload_offset(&HeaderMap::new(), 20).unwrap(), None);
        assert_eq!(
            parse_upload_offset(&range_headers("append"), 20).unwrap(),
            Some(20)
        );
        assert_eq!(
            parse_upload_offset(&range_headers("bytes=20-"), 20).unwrap(),
            Some(20)
        );
        assert_eq!(
            parse_upload_offset(&range_headers("bytes=5-8"), 20).unwrap(),
            Some(5)
        );
        assert_eq!(
            parse_upload_offset(&range_headers("Bytes=20-"), 20).unwrap(),
            Some(20)
        );
        assert_eq!(
            parse_upload_offset(&range_headers("Bytes=5-8"), 20).unwrap(),
            Some(5)
        );
        // The whole header is rejected when an earlier range is out of bounds.
        assert!(parse_upload_offset(&range_headers("bytes=25-,0-5"), 20).is_err());
        assert!(parse_upload_offset(&range_headers("bytes=0-5,25-"), 20).is_err());
        assert!(parse_upload_offset(&range_headers("bytes=5-3"), 20).is_err());
        assert!(parse_upload_offset(&range_headers("bytes=0-5,"), 20).is_err());

        let mut headers = HeaderMap::new();
        headers.insert("x-update-range", HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(parse_upload_offset(&headers, 20).is_err());
    }

    fn compiled_hidden(patterns: &[&str]) -> HiddenPatterns {
        HiddenPatterns::new(&patterns.iter().map(|v| v.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn is_hidden_matches_files_directories_and_directory_only_patterns() {
        let hidden = compiled_hidden(&["*.tmp", ".git", "private/", "cache*"]);
        assert!(hidden.matches("draft.tmp", false));
        assert!(hidden.matches(".git", true));
        // A trailing slash only matches directories.
        assert!(hidden.matches("private", true));
        assert!(!hidden.matches("private", false));
        assert!(hidden.matches("cache-data", true));
        assert!(!hidden.matches("public.txt", false));
        assert!(!compiled_hidden(&[]).matches("anything", false));
    }

    #[test]
    fn invalid_hidden_patterns_never_match() {
        let hidden = compiled_hidden(&["[", "dir/["]);
        assert!(!hidden.matches("[", false));
        assert!(!hidden.matches("anything", true));
        assert!(!hidden.matches("dir", true));
    }

    #[test]
    fn query_params_decode_flags_and_sort_defaults() {
        let params = QueryParams::parse("flag&empty=&encoded=a%20b&plus=a+b&sort=size&order=desc");
        assert!(params.flag("flag"));
        assert!(params.contains("empty"));
        // An explicit empty value is indistinguishable from a valueless flag.
        assert!(params.flag("empty"));
        assert_eq!(params.get("encoded"), Some("a b"));
        assert_eq!(params.get("plus"), Some("a b"));
        assert_eq!(params.get("missing"), None);
        assert_eq!(params.sort(SortBy::Name), SortBy::Size);
        assert_eq!(params.order(SortOrder::Asc), SortOrder::Desc);

        let invalid = QueryParams::parse("flag=1&sort=unknown&order=unknown");
        assert!(!invalid.flag("flag"));
        assert_eq!(invalid.sort(SortBy::Mtime), SortBy::Mtime);
        assert_eq!(invalid.order(SortOrder::Desc), SortOrder::Desc);

        let mut params = QueryParams::default();
        params.set_flag("json");
        assert!(params.flag("json"));
        params.set_flag("json");
        assert_eq!(params.get("json"), Some(""));
    }

    #[tokio::test]
    async fn copy_new_file_copies_contents_without_overwriting() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        let src = dir.child("src.txt");
        let dest = dir.child("dest.txt");
        src.write_str("source data").unwrap();

        copy_new_file(src.path(), dest.path()).await.unwrap();
        assert_eq!(std::fs::read_to_string(dest.path()).unwrap(), "source data");

        let other = dir.child("other.txt");
        other.write_str("replacement").unwrap();
        assert!(copy_new_file(other.path(), dest.path()).await.is_err());
        assert_eq!(std::fs::read_to_string(dest.path()).unwrap(), "source data");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn contains_symlink_detects_direct_and_nested_links() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        let tree = dir.child("tree");
        tree.child("a/b/file.txt").write_str("x").unwrap();
        assert!(!contains_symlink(tree.path()).await);
        assert!(!contains_symlink(&dir.path().join("missing")).await);

        let file = tree.child("a/b/file.txt");
        assert!(!contains_symlink(file.path()).await);
        symlink("file.txt", tree.path().join("a/link")).unwrap();
        assert!(contains_symlink(tree.path()).await);
        assert!(contains_symlink(&tree.path().join("a/link")).await);
        assert!(contains_symlink(&tree.path().join("a")).await);
        assert!(!contains_symlink(&tree.path().join("a/b")).await);

        let dangling = dir.child("dangling");
        symlink("missing", dangling.path()).unwrap();
        assert!(contains_symlink(dangling.path()).await);
    }
}
