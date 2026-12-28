#![allow(clippy::too_many_arguments)]
use super::*;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Precondition {
    Passed,
    NotModified,
    Failed,
}

/// Evaluate the conditional request headers against the current representation.
///
/// `exists` is the existence of the target representation, independent from
/// whether validators such as `ETag` or `Last-Modified` could be produced.
/// `*` preconditions only depend on `exists`.
///
/// `allow_not_modified` is true for GET/HEAD, where a matching `If-None-Match`
/// or an unchanged `If-Modified-Since` produces `304 Not Modified`. For all
/// other methods it produces `412 Precondition Failed` instead.
pub(crate) fn evaluate_preconditions(
    headers: &HeaderMap<HeaderValue>,
    exists: bool,
    cache_headers: &CacheHeaders,
    allow_not_modified: bool,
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
            return if allow_not_modified {
                Precondition::NotModified
            } else {
                Precondition::Failed
            };
        }
    }

    // If-None-Match takes precedence over If-Modified-Since.
    if if_none_match.is_none() && allow_not_modified {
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
    allow_not_modified: bool,
    res: &mut Response,
) -> bool {
    match evaluate_preconditions(headers, exists, cache_headers, allow_not_modified) {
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
    check_preconditions(headers, exists, &cache_headers, false, res)
}
