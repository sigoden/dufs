use super::*;
use headers::Header;

/// Build an ETag from file metadata without reading the file contents.
/// Nanosecond mtime and, on Unix, device/inode reduce collisions between files.
pub(crate) fn etag_from_metadata(meta: &Metadata) -> Option<String> {
    let mtime = meta.modified().ok()?;
    let timestamp = mtime
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    let size = meta.len();

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(format!(
            r#""{timestamp}-{size}-{:x}-{:x}""#,
            meta.dev(),
            meta.ino()
        ))
    }

    #[cfg(not(unix))]
    {
        Some(format!(r#""{timestamp}-{size}""#))
    }
}

#[derive(Default)]
pub(crate) struct CacheHeaders {
    pub(crate) etag: Option<ETag>,
    pub(crate) last_modified: Option<LastModified>,
}

pub(crate) fn extract_cache_headers(meta: &Metadata) -> CacheHeaders {
    let mtime = meta.modified().ok().or_else(|| meta.created().ok());
    let etag = etag_from_metadata(meta).and_then(|etag| etag.parse::<ETag>().ok());
    let last_modified = mtime.and_then(to_last_modified);
    CacheHeaders {
        etag,
        last_modified,
    }
}

/// Insert the cache and representation headers shared by file `200` and `304`
/// responses.
pub(crate) fn insert_file_cache_headers(
    headers: &mut HeaderMap<HeaderValue>,
    cache_headers: &CacheHeaders,
) {
    headers.typed_insert(CacheControl::new().with_no_cache());
    if let Some(etag) = &cache_headers.etag {
        headers.typed_insert(etag.clone());
    }
    if let Some(last_modified) = cache_headers.last_modified {
        headers.typed_insert(last_modified);
    }
    headers.typed_insert(AcceptRanges::bytes());
}

/// Evaluate `If-Range` for a GET Range request (RFC 9110 §13.1.5).
///
/// Entity-tags use strong comparison. HTTP-dates are parsed in any of the
/// formats receivers must accept (RFC 9110 §5.6.7) and must exactly equal the
/// current `Last-Modified` value, not merely be earlier than or equal to it.
/// Returns `true` when the Range header may be processed; `false` means the
/// client's copy is stale and Range must be ignored in favor of a full 200
/// response.
pub(crate) fn if_range_matches(
    headers: &HeaderMap<HeaderValue>,
    cache_headers: &CacheHeaders,
) -> bool {
    let Some(value) = headers.get(IF_RANGE) else {
        return true;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let value = value.trim_ascii();
    if value.starts_with('"') || value.starts_with("W/") {
        return value
            .parse::<ETag>()
            .map(|tag| !IfRange::etag(tag).is_modified(cache_headers.etag.as_ref(), None))
            .unwrap_or(false);
    }

    let Some(last_modified) = cache_headers.last_modified else {
        return false;
    };
    let Ok(value) = HeaderValue::from_str(value) else {
        return false;
    };
    let Ok(parsed) = LastModified::decode(&mut std::iter::once(&value)) else {
        return false;
    };
    parsed == last_modified
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Precondition {
    Passed,
    NotModified,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotModifiedPolicy {
    /// GET/HEAD: a matching `If-None-Match` or an unchanged
    /// `If-Modified-Since` produces `304 Not Modified`.
    Allow,
    /// All other methods: a matching `If-None-Match` produces
    /// `412 Precondition Failed` instead.
    Reject,
}

/// Evaluate the conditional request headers against the current representation.
///
/// `exists` is the existence of the target representation, independent from
/// whether validators such as `ETag` or `Last-Modified` could be produced.
/// `*` preconditions only depend on `exists`.
///
/// `not_modified` controls how a matching `If-None-Match` or an unchanged
/// `If-Modified-Since` is reported.
pub(crate) fn evaluate_preconditions(
    headers: &HeaderMap<HeaderValue>,
    exists: bool,
    cache_headers: &CacheHeaders,
    not_modified: NotModifiedPolicy,
) -> Precondition {
    let if_match = headers.typed_get::<IfMatch>();
    if let Some(if_match) = &if_match {
        let passed = if if_match.is_any() {
            exists
        } else {
            cache_headers
                .etag
                .as_ref()
                .is_some_and(|etag| if_match.precondition_passes(etag))
        };
        if !passed {
            return Precondition::Failed;
        }
    }

    // If-Match takes precedence over If-Unmodified-Since.
    if if_match.is_none() {
        if let (Some(if_unmodified_since), Some(last_modified)) = (
            headers.typed_get::<IfUnmodifiedSince>(),
            cache_headers.last_modified,
        ) {
            if !if_unmodified_since.precondition_passes(last_modified.into()) {
                return Precondition::Failed;
            }
        }
    }

    let if_none_match = headers.typed_get::<IfNoneMatch>();
    if let Some(if_none_match) = &if_none_match {
        let matched = if if_none_match == &IfNoneMatch::any() {
            exists
        } else {
            cache_headers
                .etag
                .as_ref()
                .is_some_and(|etag| !if_none_match.precondition_passes(etag))
        };
        if matched {
            return match not_modified {
                NotModifiedPolicy::Allow => Precondition::NotModified,
                NotModifiedPolicy::Reject => Precondition::Failed,
            };
        }
    }

    // If-None-Match takes precedence over If-Modified-Since.
    if if_none_match.is_none() && not_modified == NotModifiedPolicy::Allow {
        if let (Some(if_modified_since), Some(last_modified)) = (
            headers.typed_get::<IfModifiedSince>(),
            cache_headers.last_modified,
        ) {
            if !if_modified_since.is_modified(last_modified.into()) {
                return Precondition::NotModified;
            }
        }
    }

    Precondition::Passed
}

/// Check conditional headers, writing a `304` or `412` response when the
/// request must stop. Returns whether the request may proceed.
pub(crate) fn check_preconditions(
    headers: &HeaderMap<HeaderValue>,
    exists: bool,
    cache_headers: &CacheHeaders,
    not_modified: NotModifiedPolicy,
    res: &mut Response,
) -> bool {
    match evaluate_preconditions(headers, exists, cache_headers, not_modified) {
        Precondition::Passed => true,
        Precondition::NotModified => {
            insert_file_cache_headers(res.headers_mut(), cache_headers);
            *res.status_mut() = StatusCode::NOT_MODIFIED;
            false
        }
        Precondition::Failed => {
            DufsErrorCode::PreconditionFailed.respond(res);
            false
        }
    }
}

/// Target state used to evaluate conditional headers for a WebDAV operation.
pub(crate) struct PreconditionTarget<'a> {
    pub(crate) meta: Option<&'a Metadata>,
    pub(crate) exists: bool,
}

/// Check conditional headers against a target path. Used by the WebDAV
/// methods, where a failed `If-None-Match` must yield `412`, not `304`.
///
/// `exists` is passed separately from `meta`: entry operations (`DELETE`,
/// `MOVE`) still see an existing entry when target metadata is unavailable,
/// such as for a dangling symlink, while representation operations require
/// target metadata.
pub(crate) fn check_preconditions_for_meta(
    headers: &HeaderMap<HeaderValue>,
    meta: Option<&Metadata>,
    exists: bool,
    res: &mut Response,
) -> bool {
    let cache_headers = meta.map(extract_cache_headers).unwrap_or_default();
    check_preconditions(
        headers,
        exists,
        &cache_headers,
        NotModifiedPolicy::Reject,
        res,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IfCondition {
    StateToken { negated: bool },
    Etag { value: String, negated: bool },
}

#[derive(Debug)]
enum ParsedIfHeader {
    NoTag(Vec<Vec<IfCondition>>),
    Tagged(Vec<(String, Vec<Vec<IfCondition>>)>),
}

struct IfParser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> IfParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_quoted(&mut self, open: u8, close: u8) -> Result<String, ()> {
        if self.peek() != Some(open) {
            return Err(());
        }
        self.pos += 1;
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte == close {
                let value = std::str::from_utf8(&self.input[start..self.pos])
                    .map_err(|_| ())?
                    .to_string();
                self.pos += 1;
                return Ok(value);
            }
            self.pos += 1;
        }
        Err(())
    }

    /// Parse `[entity-tag]` (RFC 4918 §10.4.2 "Syntax"). The ETag itself is a quoted
    /// string with an optional `W/` prefix, so `]` may legally appear inside
    /// the quoted opaque tag.
    fn parse_etag(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'[') {
            return Err(());
        }
        self.pos += 1;
        let weak = self
            .input
            .get(self.pos..)
            .is_some_and(|r| r.starts_with(b"W/"));
        if weak {
            self.pos += 2;
        }
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte == b'"' {
                let opaque = std::str::from_utf8(&self.input[start..self.pos])
                    .map_err(|_| ())?
                    .to_string();
                self.pos += 1;
                if self.peek() != Some(b']') {
                    return Err(());
                }
                self.pos += 1;
                return Ok(if weak {
                    format!("W/\"{opaque}\"")
                } else {
                    format!("\"{opaque}\"")
                });
            }
            self.pos += 1;
        }
        Err(())
    }

    fn parse_condition(&mut self) -> Result<IfCondition, ()> {
        self.skip_ws();
        let not_keyword = self
            .input
            .get(self.pos..)
            .is_some_and(|rest| rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"Not"));
        let negated = if not_keyword
            && !self
                .input
                .get(self.pos + 3)
                .is_some_and(|byte| !matches!(byte, b' ' | b'\t' | b'<' | b'['))
        {
            self.pos += 3;
            self.skip_ws();
            true
        } else {
            false
        };
        match self.peek() {
            Some(b'<') => {
                let _ = self.parse_quoted(b'<', b'>')?;
                Ok(IfCondition::StateToken { negated })
            }
            Some(b'[') => Ok(IfCondition::Etag {
                value: self.parse_etag()?,
                negated,
            }),
            _ => Err(()),
        }
    }

    fn parse_list(&mut self) -> Result<Vec<IfCondition>, ()> {
        self.skip_ws();
        if self.peek() != Some(b'(') {
            return Err(());
        }
        self.pos += 1;
        let mut conditions = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => conditions.push(self.parse_condition()?),
                None => return Err(()),
            }
        }
        if conditions.is_empty() {
            return Err(());
        }
        Ok(conditions)
    }

    fn parse_lists(&mut self) -> Result<Vec<Vec<IfCondition>>, ()> {
        let mut lists = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'(') {
                break;
            }
            lists.push(self.parse_list()?);
        }
        if lists.is_empty() {
            return Err(());
        }
        Ok(lists)
    }

    fn parse(mut self) -> Result<ParsedIfHeader, ()> {
        self.skip_ws();
        let parsed = if self.peek() == Some(b'<') {
            let mut tagged = Vec::new();
            while self.peek().is_some() {
                self.skip_ws();
                if self.peek().is_none() {
                    break;
                }
                let resource = self.parse_quoted(b'<', b'>')?;
                let lists = self.parse_lists()?;
                tagged.push((resource, lists));
            }
            if tagged.is_empty() {
                return Err(());
            }
            ParsedIfHeader::Tagged(tagged)
        } else {
            let lists = self.parse_lists()?;
            self.skip_ws();
            if self.pos != self.input.len() {
                return Err(());
            }
            ParsedIfHeader::NoTag(lists)
        };
        Ok(parsed)
    }
}

fn dav_etag_from_meta(meta: &Metadata) -> Option<String> {
    if meta.is_file() {
        etag_from_metadata(meta)
    } else {
        None
    }
}

fn strip_weak_etag(value: &str) -> &str {
    value.strip_prefix("W/").unwrap_or(value)
}

fn if_etag_matches(candidate: &str, current: Option<&str>) -> bool {
    let Some(current) = current else {
        return false;
    };
    strip_weak_etag(candidate) == strip_weak_etag(current)
}

fn if_list_passes(conditions: &[IfCondition], etag: Option<&str>) -> bool {
    conditions.iter().all(|condition| {
        let matched = match condition {
            // This server does not implement locking, so no state token can
            // match any resource.
            IfCondition::StateToken { .. } => false,
            IfCondition::Etag { value, .. } => if_etag_matches(value, etag),
        };
        match condition {
            IfCondition::StateToken { negated } | IfCondition::Etag { negated, .. } => {
                if *negated {
                    !matched
                } else {
                    matched
                }
            }
        }
    })
}

impl Server {
    async fn if_resource_etag(
        &self,
        tag: &str,
        headers: &HeaderMap<HeaderValue>,
        user: Option<&str>,
    ) -> Option<String> {
        let uri: Uri = tag.parse().ok()?;
        if let Some(authority) = uri.authority() {
            match headers.get("host").and_then(|value| value.to_str().ok()) {
                Some(host) if host.eq_ignore_ascii_case(authority.as_str()) => {}
                _ => return None,
            }
        }
        let relative = self.resolve_path(uri.path())?;
        let access = self
            .args
            .auth
            .guard_for(user, &relative, &Method::GET, &self.args.serve_path)
            .await?;
        let path = match self.resolve_fs_path(&relative).await {
            FsPathResolution::Found(path) => path,
            _ => return None,
        };
        if self
            .guard_root_contained(&path, RootGuardMode::Target)
            .await
        {
            return None;
        }
        let meta = fs::metadata(path).await.ok()?;
        // Mirror the GET/PROPFIND handlers: only regular files expose ETag
        // validators, and index-only access does not expose file content.
        if access.perm().indexonly() {
            return None;
        }
        dav_etag_from_meta(&meta)
    }

    /// Evaluate the WebDAV `If` header (RFC 4918 §10.4). Without locking, all
    /// state tokens are treated as non-matching, while ETag conditions still
    /// work. Returns `None` for a malformed header.
    pub(crate) async fn evaluate_if_header(
        &self,
        headers: &HeaderMap<HeaderValue>,
        meta: Option<&Metadata>,
        user: Option<&str>,
    ) -> Option<bool> {
        let mut values = headers.get_all("if").iter();
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        let value = value.to_str().ok()?;
        let parsed = IfParser::new(value).parse().ok()?;
        let request_etag = meta.and_then(dav_etag_from_meta);
        match parsed {
            ParsedIfHeader::NoTag(lists) => Some(
                lists
                    .iter()
                    .any(|list| if_list_passes(list, request_etag.as_deref())),
            ),
            ParsedIfHeader::Tagged(tagged) => {
                let mut passed = false;
                for (tag, lists) in tagged {
                    let etag = self.if_resource_etag(&tag, headers, user).await;
                    if lists
                        .iter()
                        .any(|list| if_list_passes(list, etag.as_deref()))
                    {
                        passed = true;
                        break;
                    }
                }
                Some(passed)
            }
        }
    }

    /// Evaluate the `If` header, responding with `412` on a failed condition or
    /// `400` on a malformed header. Returns whether the request may proceed.
    pub(crate) async fn check_if_header(
        &self,
        headers: &HeaderMap<HeaderValue>,
        meta: Option<&Metadata>,
        user: Option<&str>,
        res: &mut Response,
    ) -> bool {
        if !headers.contains_key("if") {
            return true;
        }
        match self.evaluate_if_header(headers, meta, user).await {
            Some(true) => true,
            Some(false) => {
                DufsErrorCode::PreconditionFailed.respond(res);
                false
            }
            None => {
                status_bad_request(res, "Invalid If header");
                false
            }
        }
    }

    /// Evaluate WebDAV conditional headers, checking `If` first so a failed or
    /// malformed `If` takes precedence over other conditional headers
    /// (RFC 9110 §13.2.1, RFC 4918 §10.4). Called only after all
    /// non-precondition validations have passed.
    pub(crate) async fn check_dav_preconditions(
        &self,
        headers: &HeaderMap<HeaderValue>,
        target: PreconditionTarget<'_>,
        user: Option<&str>,
        res: &mut Response,
    ) -> bool {
        self.check_if_header(headers, target.meta, user, res).await
            && check_preconditions_for_meta(headers, target.meta, target.exists, res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn cache(etag: Option<&str>, modified: Option<SystemTime>) -> CacheHeaders {
        CacheHeaders {
            etag: etag.map(|value| value.parse().unwrap()),
            last_modified: modified.and_then(to_last_modified),
        }
    }

    fn time(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn with_if_match(value: &str) -> HeaderMap<HeaderValue> {
        let mut headers = HeaderMap::new();
        headers.typed_insert(IfMatch::from(value.parse::<ETag>().unwrap()));
        headers
    }

    #[test]
    fn no_condition_headers_pass() {
        let headers = HeaderMap::new();
        assert_eq!(
            evaluate_preconditions(
                &headers,
                false,
                &CacheHeaders::default(),
                NotModifiedPolicy::Allow
            ),
            Precondition::Passed
        );
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(Some("\"abc\""), None),
                NotModifiedPolicy::Reject
            ),
            Precondition::Passed
        );
    }

    #[test]
    fn if_match_uses_existence_for_star_and_etag_for_specific_value() {
        let mut any = HeaderMap::new();
        any.insert("if-match", HeaderValue::from_static("*"));
        assert_eq!(
            evaluate_preconditions(
                &any,
                true,
                &CacheHeaders::default(),
                NotModifiedPolicy::Reject
            ),
            Precondition::Passed
        );
        assert_eq!(
            evaluate_preconditions(
                &any,
                false,
                &CacheHeaders::default(),
                NotModifiedPolicy::Reject
            ),
            Precondition::Failed
        );

        let specific = with_if_match("\"abc\"");
        assert_eq!(
            evaluate_preconditions(
                &specific,
                true,
                &cache(Some("\"abc\""), None),
                NotModifiedPolicy::Allow
            ),
            Precondition::Passed
        );
        assert_eq!(
            evaluate_preconditions(
                &specific,
                true,
                &cache(Some("\"other\""), None),
                NotModifiedPolicy::Allow
            ),
            Precondition::Failed
        );
        // A missing validator cannot satisfy a specific If-Match.
        assert_eq!(
            evaluate_preconditions(
                &specific,
                true,
                &CacheHeaders::default(),
                NotModifiedPolicy::Allow
            ),
            Precondition::Failed
        );
    }

    #[test]
    fn if_match_overrides_if_unmodified_since() {
        let modified = time(1_700_000_000);
        let mut headers = with_if_match("\"abc\"");
        headers.typed_insert(IfUnmodifiedSince::from(time(1_600_000_000)));
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(Some("\"abc\""), Some(modified)),
                NotModifiedPolicy::Reject
            ),
            Precondition::Passed
        );

        let mut headers = HeaderMap::new();
        headers.typed_insert(IfUnmodifiedSince::from(time(1_600_000_000)));
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(None, Some(modified)),
                NotModifiedPolicy::Reject
            ),
            Precondition::Failed
        );
        headers.typed_insert(IfUnmodifiedSince::from(time(1_800_000_000)));
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(None, Some(modified)),
                NotModifiedPolicy::Reject
            ),
            Precondition::Passed
        );
    }

    #[test]
    fn if_none_match_result_depends_on_method_and_existence() {
        let mut headers = HeaderMap::new();
        headers.insert("if-none-match", HeaderValue::from_static("*"));
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &CacheHeaders::default(),
                NotModifiedPolicy::Allow
            ),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &CacheHeaders::default(),
                NotModifiedPolicy::Reject
            ),
            Precondition::Failed
        );
        assert_eq!(
            evaluate_preconditions(
                &headers,
                false,
                &CacheHeaders::default(),
                NotModifiedPolicy::Allow
            ),
            Precondition::Passed
        );

        let mut headers = HeaderMap::new();
        headers.insert("if-none-match", HeaderValue::from_static("\"abc\""));
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(Some("\"abc\""), None),
                NotModifiedPolicy::Allow
            ),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(Some("\"other\""), None),
                NotModifiedPolicy::Allow
            ),
            Precondition::Passed
        );
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &CacheHeaders::default(),
                NotModifiedPolicy::Allow
            ),
            Precondition::Passed
        );
    }

    #[test]
    fn if_none_match_overrides_if_modified_since() {
        let modified = time(1_700_000_000);
        let mut headers = HeaderMap::new();
        headers.insert("if-none-match", HeaderValue::from_static("\"other\""));
        headers.typed_insert(IfModifiedSince::from(time(1_800_000_000)));
        // The ETag does not match, so If-Modified-Since must not turn it into 304.
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(Some("\"abc\""), Some(modified)),
                NotModifiedPolicy::Allow
            ),
            Precondition::Passed
        );
    }

    #[test]
    fn if_range_requires_exact_date_or_matching_strong_etag() {
        let modified = time(1_700_000_000);
        let cache_headers = cache(Some("\"abc\""), Some(modified));
        let mut encoded = Vec::new();
        cache_headers.last_modified.unwrap().encode(&mut encoded);
        let last_modified = encoded[0].to_str().unwrap();

        assert!(if_range_matches(&HeaderMap::new(), &cache_headers));

        let mut headers = HeaderMap::new();
        headers.insert(IF_RANGE, HeaderValue::from_static("\"abc\""));
        assert!(if_range_matches(&headers, &cache_headers));

        headers.insert(IF_RANGE, HeaderValue::from_static("W/\"abc\""));
        assert!(!if_range_matches(&headers, &cache_headers));

        headers.insert(IF_RANGE, HeaderValue::from_static("\"other\""));
        assert!(!if_range_matches(&headers, &cache_headers));

        // Exact Last-Modified matches in all HTTP-date formats RFC 9110
        // requires recipients to accept.
        for value in [
            last_modified,
            "Tuesday, 14-Nov-23 22:13:20 GMT",
            "Tue Nov 14 22:13:20 2023",
        ] {
            headers.insert(IF_RANGE, HeaderValue::from_str(value).unwrap());
            assert!(if_range_matches(&headers, &cache_headers), "{value}");
        }

        // RFC 9110 §13.1.5: neither an earlier nor a later date matches.
        headers.insert(
            IF_RANGE,
            HeaderValue::from_static("Tue, 14 Nov 2023 22:13:19 GMT"),
        );
        assert!(!if_range_matches(&headers, &cache_headers));
        headers.insert(
            IF_RANGE,
            HeaderValue::from_static("Tue, 14 Nov 2023 22:13:21 GMT"),
        );
        assert!(!if_range_matches(&headers, &cache_headers));

        // Date matching does not depend on an ETag being present or strong.
        let no_etag = cache(None, Some(modified));
        headers.insert(IF_RANGE, HeaderValue::from_str(last_modified).unwrap());
        assert!(if_range_matches(&headers, &no_etag));
        let weak_etag = cache(Some("W/\"abc\""), Some(modified));
        assert!(if_range_matches(&headers, &weak_etag));
    }

    #[test]
    fn if_modified_since_only_applies_to_get_and_head() {
        let modified = time(1_700_000_000);
        let mut headers = HeaderMap::new();
        headers.typed_insert(IfModifiedSince::from(modified));
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(None, Some(modified)),
                NotModifiedPolicy::Allow
            ),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(None, Some(modified)),
                NotModifiedPolicy::Reject
            ),
            Precondition::Passed
        );
        let mut headers = HeaderMap::new();
        headers.typed_insert(IfModifiedSince::from(time(1_600_000_000)));
        assert_eq!(
            evaluate_preconditions(
                &headers,
                true,
                &cache(None, Some(modified)),
                NotModifiedPolicy::Allow
            ),
            Precondition::Passed
        );
    }

    #[test]
    fn check_preconditions_writes_304_with_cache_headers() {
        let cache_headers = cache(Some("\"abc\""), Some(time(1_700_000_000)));
        let mut headers = HeaderMap::new();
        headers.insert("if-none-match", HeaderValue::from_static("\"abc\""));
        let mut res = Response::new(body_full(""));
        assert!(!check_preconditions(
            &headers,
            true,
            &cache_headers,
            NotModifiedPolicy::Allow,
            &mut res
        ));
        assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(res.headers().get("etag").unwrap(), "\"abc\"");
        assert_eq!(res.headers().get("cache-control").unwrap(), "no-cache");
        assert_eq!(res.headers().get("accept-ranges").unwrap(), "bytes");
        assert!(res.headers().contains_key("last-modified"));
    }

    #[test]
    fn check_preconditions_writes_412_on_failed_precondition() {
        let mut headers = HeaderMap::new();
        headers.insert("if-match", HeaderValue::from_static("\"other\""));
        let mut res = Response::new(body_full(""));
        assert!(!check_preconditions(
            &headers,
            true,
            &cache(Some("\"abc\""), None),
            NotModifiedPolicy::Allow,
            &mut res
        ));
        assert_eq!(res.status(), StatusCode::PRECONDITION_FAILED);
        assert_eq!(
            res.headers().get("x-dufs-error-code").unwrap(),
            "precondition-failed"
        );
        assert!(!res.headers().contains_key("etag"));
    }

    #[tokio::test]
    async fn check_preconditions_for_meta_distinguishes_entry_from_target() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        let file = dir.child("file.txt");
        file.write_str("data").unwrap();
        let meta = tokio::fs::metadata(file.path()).await.unwrap();

        let etag = extract_cache_headers(&meta).etag.unwrap();
        let mut headers = HeaderMap::new();
        headers.typed_insert(IfNoneMatch::from(etag));

        let mut res = Response::new(body_full(""));
        // An existing entry without target metadata has no ETag to match.
        assert!(check_preconditions_for_meta(&headers, None, true, &mut res));

        let mut res = Response::new(body_full(""));
        assert!(!check_preconditions_for_meta(
            &headers,
            Some(&meta),
            true,
            &mut res
        ));
        assert_eq!(res.status(), StatusCode::PRECONDITION_FAILED);
    }

    #[test]
    fn metadata_cache_headers_track_file_changes() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        let file = dir.child("file.txt");
        file.write_str("a").unwrap();
        let first = extract_cache_headers(&std::fs::metadata(file.path()).unwrap());
        assert!(first.etag.is_some());
        assert!(first.last_modified.is_some());

        file.write_str("longer content").unwrap();
        let second = extract_cache_headers(&std::fs::metadata(file.path()).unwrap());
        assert_ne!(first.etag, second.etag);
    }

    #[test]
    fn if_parser_accepts_and_rejects_edge_cases() {
        for valid in [
            "(<urn:uuid:1234>)",
            "(NOT [\"abc\"])",
            "([W/\"a]b\"])",
            "<http://example.com/file.txt> ([\"abc\"]) (<urn:uuid:1>)",
        ] {
            assert!(IfParser::new(valid).parse().is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "()",
            "(<urn:uuid:1234>) trailing",
            "([\"abc\")",
            "([invalid])",
            "<http://example.com/file.txt>",
        ] {
            assert!(IfParser::new(invalid).parse().is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn evaluate_if_header_rejects_multiple_and_cross_host_tags() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        let file = dir.child("file.txt");
        file.write_str("data").unwrap();
        let args = crate::cli::Args {
            serve_path: tokio::fs::canonicalize(dir.path()).await.unwrap(),
            uri_prefix: "/".to_string(),
            ..Default::default()
        };
        let server = Server::init(args, Arc::new(AtomicBool::new(true))).unwrap();
        let meta = std::fs::metadata(file.path()).unwrap();
        let etag = etag_from_metadata(&meta).unwrap();

        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("example.com"));
        headers.append("if", HeaderValue::from_static("([\"wrong\"])"));
        headers.append("if", HeaderValue::from_static("([\"wrong\"])"));
        assert_eq!(
            server.evaluate_if_header(&headers, Some(&meta), None).await,
            None
        );

        // A tagged resource on another authority must never expose an ETag.
        headers.clear();
        headers.insert("host", HeaderValue::from_static("example.com"));
        headers.insert(
            "if",
            HeaderValue::from_str(&format!("<http://other.com/file.txt> ([{etag}])")).unwrap(),
        );
        let tagged = format!("<http://other.com/file.txt> ([{etag}])");
        assert!(
            IfParser::new(&tagged).parse().is_ok(),
            "failed to parse {tagged}"
        );
        assert_eq!(
            server.evaluate_if_header(&headers, Some(&meta), None).await,
            Some(false)
        );

        // Matching host and ETag succeeds.
        headers.insert(
            "if",
            HeaderValue::from_str(&format!("<http://example.com/file.txt> ([{etag}])")).unwrap(),
        );
        assert_eq!(
            server.evaluate_if_header(&headers, Some(&meta), None).await,
            Some(true)
        );

        // Untagged Not with a wrong ETag passes.
        headers.insert("if", HeaderValue::from_static("(Not [\"wrong\"])"));
        assert_eq!(
            server.evaluate_if_header(&headers, Some(&meta), None).await,
            Some(true)
        );
    }
}
