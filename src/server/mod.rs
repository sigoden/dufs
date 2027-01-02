use crate::auth::{
    www_authenticate, AccessControl, AccessPerm, EntryAccess, GuardOutcome, GuardRequest,
    GuardedAccess,
};
use crate::cli::Args;
use crate::cli::{SortBy, SortOrder};
use crate::error::{DufsErrorCode, DESTINATION_ENTRY_IS_DIR_HEADER, DESTINATION_IS_DIR_HEADER};
use crate::fs::{
    dest_parent_in_dir, has_unusable_ancestor, is_symlink_path, relative_path, resolve_target,
    resolve_target_rel, same_entry, same_target, symlink_move_would_loop, symlink_targets_entry,
    ResolvedTarget,
};
use crate::html::{detect_noscript, generate_noscript_html};
use crate::http::{
    body_full, drain_or_close_body, has_connection_close, IncomingStream, LengthLimitedStream,
};
use crate::http_logger::sanitize_log_value;
use crate::utils::{
    contains_ntfs_stream_syntax, decode_uri, encode_uri, fold_uname, get_file_name,
    is_valid_new_component, join_within, names_case_equivalent, parse_range, parse_range_strict,
    to_last_modified, try_get_file_name, RangeParse,
};

use anyhow::{anyhow, Result};
use async_deflate_zip::{CompressionLevel, EntryOptions, ZipWriter};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use futures_util::{pin_mut, TryStreamExt};
use headers::{
    AcceptRanges, AccessControlAllowOrigin, CacheControl, ContentLength, ContentType, ETag,
    HeaderMap, HeaderMapExt, IfMatch, IfModifiedSince, IfNoneMatch, IfRange, IfUnmodifiedSince,
    LastModified,
};
use http_body_util::{combinators::BoxBody, BodyExt, Limited, StreamBody};
use hyper::body::Frame;
use hyper::{
    body::{Body, Incoming},
    header::{
        HeaderValue, AUTHORIZATION, CONNECTION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, EXPECT, IF_RANGE, RANGE, TRANSFER_ENCODING,
    },
    Method, StatusCode, Uri,
};
use jiff::{fmt::rfc2822::DateTimePrinter, Timestamp};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::ffi::OsStr;
use std::fs::Metadata;
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf, MAIN_SEPARATOR};
use std::sync::atomic::{self, AtomicBool};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWrite};
use tokio::{fs, io};

use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;
use walkdir::{DirEntry, WalkDir};
use xml::escape::escape_str_pcdata;

mod handler;
mod listing;
mod model;
mod path;
mod precondition;
mod response;
mod util;

pub(crate) use self::listing::*;
pub(crate) use self::model::*;
pub(crate) use self::path::*;
pub(crate) use self::precondition::*;
pub(crate) use self::response::*;
pub(crate) use self::util::*;

pub type Request = hyper::Request<Incoming>;

pub(crate) type HeadRequest = hyper::Request<()>;

pub type Response = hyper::Response<BoxBody<Bytes, anyhow::Error>>;

pub struct CallOutcome {
    pub response: Response,
    pub linger_needed: bool,
}

const DAV_XML_BODY_LIMIT: usize = 1024 * 1024;

enum DavBodyError {
    TooLarge,
    Read(anyhow::Error),
}

/// Detect a request body without buffering arbitrary content. A chunked body
/// with zero chunks is not `is_end_stream()` before the first poll, so read up
/// to one byte to distinguish an empty body from a real payload.
async fn request_has_body(body: &mut Option<Incoming>) -> std::result::Result<bool, DavBodyError> {
    let Some(incoming) = body.take() else {
        return Ok(false);
    };
    if incoming.is_end_stream() {
        return Ok(false);
    }
    match Limited::new(incoming, 1).collect().await {
        Ok(collected) => Ok(!collected.to_bytes().is_empty()),
        Err(err) if err.is::<http_body_util::LengthLimitError>() => Ok(true),
        Err(err) => Err(DavBodyError::Read(anyhow::Error::msg(err))),
    }
}

fn request_declares_body(headers: &HeaderMap<HeaderValue>) -> bool {
    if headers.contains_key(TRANSFER_ENCODING) {
        return true;
    }
    headers.get_all(CONTENT_LENGTH).iter().any(|value| {
        value
            .to_str()
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .is_some_and(|length| length > 0)
    })
}

async fn reject_unexpected_dav_body(
    headers: &HeaderMap<HeaderValue>,
    expect_continue: bool,
    body: &mut Option<Incoming>,
    res: &mut Response,
) -> bool {
    // Polling the body while a 100-continue response is pending makes hyper
    // send `100 Continue` before the final rejection. Use the headers to
    // detect a declared body instead, so rejected requests get an immediate
    // 415 without inviting the client to upload.
    let has_body = if expect_continue && request_declares_body(headers) {
        true
    } else {
        match request_has_body(body).await {
            Ok(has_body) => has_body,
            Err(err) => {
                respond_dav_body_error(res, err);
                return true;
            }
        }
    };
    if !has_body {
        return false;
    }
    res.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    status_unsupported_media_type(res);
    true
}

async fn read_dav_body(body: &mut Option<Incoming>) -> std::result::Result<Bytes, DavBodyError> {
    let Some(incoming) = body.take() else {
        return Ok(Bytes::new());
    };
    match Limited::new(incoming, DAV_XML_BODY_LIMIT).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) if err.is::<http_body_util::LengthLimitError>() => Err(DavBodyError::TooLarge),
        Err(err) => Err(DavBodyError::Read(anyhow::Error::msg(err))),
    }
}

fn respond_dav_body_error(res: &mut Response, err: DavBodyError) {
    match err {
        DavBodyError::TooLarge => {
            res.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            status_payload_too_large(res);
        }
        DavBodyError::Read(err) => {
            log::debug!("failed to read WebDAV request body: {err}");
            res.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            DufsErrorCode::InternalError.respond(res);
        }
    }
}

/// Shared state for handlers that serve a request after authentication.
pub(crate) struct RequestContext<'a> {
    pub(crate) method: &'a Method,
    pub(crate) query: &'a QueryParams,
    pub(crate) headers: &'a HeaderMap<HeaderValue>,
    pub(crate) user: Option<String>,
    pub(crate) access_paths: GuardedAccess,
    pub(crate) via_token: bool,
}

impl RequestContext<'_> {
    pub(crate) fn head_only(&self) -> bool {
        is_head_only(self.method)
    }

    pub(crate) fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }
}

pub(crate) const INDEX_HTML: &str = include_str!("../../assets/index.html");

pub(crate) const INDEX_CSS: &str = include_str!("../../assets/index.css");

pub(crate) const INDEX_JS: &str = include_str!("../../assets/index.js");

pub(crate) const FAVICON_ICO: &[u8] = include_bytes!("../../assets/favicon.ico");

pub(crate) const INDEX_NAME: &str = "index.html";

pub(crate) const BUF_SIZE: usize = 65536;

pub(crate) const HEALTH_CHECK_PATH: &str = "__dufs__/health";

pub const MAX_SUBPATHS_COUNT: u64 = 1000;

pub struct Server {
    pub(crate) args: Args,
    pub(crate) assets_prefix: String,
    pub(crate) html: Cow<'static, str>,
    pub(crate) single_file_req_paths: Vec<String>,
    pub(crate) running: Arc<AtomicBool>,
    pub(crate) hidden: Arc<HiddenPatterns>,
}

impl Server {
    pub fn init(args: Args, running: Arc<AtomicBool>) -> Result<Self> {
        let assets_prefix = format!("__dufs_v{}__/", env!("CARGO_PKG_VERSION"));
        let single_file_req_paths = if args.path_is_file {
            vec![
                args.uri_prefix.to_string(),
                args.uri_prefix
                    .strip_suffix('/')
                    .unwrap_or(&args.uri_prefix)
                    .to_string(),
                encode_uri(&format!(
                    "{}{}",
                    args.uri_prefix,
                    get_file_name(&args.serve_path)
                )),
            ]
        } else {
            vec![]
        };
        let html = match args.assets.as_ref() {
            Some(path) => std::fs::read_to_string(path.join("index.html"))?,
            None => INDEX_HTML.to_string(),
        };
        let html = Cow::Owned(render_html_template(
            &html,
            &args.uri_prefix,
            &assets_prefix,
        ));
        let hidden = Arc::new(HiddenPatterns::new(&args.hidden));
        Ok(Self {
            args,
            running,
            single_file_req_paths,
            assets_prefix,
            html,
            hidden,
        })
    }

    pub async fn call(
        &self,
        req: Request,
        addr: Option<SocketAddr>,
    ) -> Result<CallOutcome, hyper::Error> {
        let skip_internal_log =
            self.args.set.skip_internal_log && self.is_internal_path(req.uri().path());
        let should_log = |status: StatusCode| !skip_internal_log || !status.is_success();
        let req_version = req.version();
        let (expect_continue, unsupported_expectation) = parse_expect(req.headers());
        let enable_cors = self.args.enable_cors;
        let mut http_log_data = self.args.http_logger.data(&req, addr);

        let (parts, body) = req.into_parts();
        let head_req = hyper::Request::from_parts(parts, ());
        let mut body = Some(body);
        let mut linger_needed = false;

        let mut res = if unsupported_expectation {
            // RFC 9110 §10.1.1: Expect is a comma-separated, case-insensitive
            // list; reject any expectation we do not support.
            let mut res = Response::default();
            DufsErrorCode::ExpectationFailed.respond(&mut res);
            http_log_data.insert("status".to_string(), res.status().as_u16().to_string());
            if should_log(res.status()) {
                self.args.http_logger.log(&http_log_data, None);
            }
            res
        } else {
            match self.handle(head_req, &mut body, expect_continue).await {
                Ok(res) => {
                    http_log_data.insert("status".to_string(), res.status().as_u16().to_string());
                    if should_log(res.status()) {
                        self.args.http_logger.log(&http_log_data, None);
                    }
                    res
                }
                Err(err) => {
                    let mut res = Response::default();
                    let status = StatusCode::INTERNAL_SERVER_ERROR;
                    *res.status_mut() = status;
                    // The request body may have been taken and partially consumed
                    // before the error (e.g. a failed upload), so make sure the
                    // client does not reuse a connection that is about to close.
                    if body.is_none() && req_version == hyper::Version::HTTP_11 {
                        res.headers_mut()
                            .insert(CONNECTION, HeaderValue::from_static("close"));
                        linger_needed = true;
                    }
                    http_log_data.insert("status".to_string(), status.as_u16().to_string());
                    self.args
                        .http_logger
                        .log(&http_log_data, Some(err.to_string()));
                    res
                }
            }
        };

        if let Some(remaining) = body {
            linger_needed = drain_or_close_body(
                remaining,
                req_version,
                expect_continue || unsupported_expectation,
                &mut res,
            )
            .await;
        } else if req_version == hyper::Version::HTTP_11 && has_connection_close(&res) {
            // A handler already took the body (for example to reject an
            // oversized or unexpected WebDAV XML body) and asked to close the
            // connection. Linger before dropping the socket so unread request
            // bytes cannot trigger a TCP reset that discards the response.
            linger_needed = true;
        }

        if enable_cors {
            add_cors(&mut res);
        }
        Ok(CallOutcome {
            response: res,
            linger_needed,
        })
    }

    fn is_internal_path(&self, path: &str) -> bool {
        self.resolve_path(path).is_some_and(|relative_path| {
            relative_path == HEALTH_CHECK_PATH || relative_path.starts_with(&self.assets_prefix)
        })
    }

    pub async fn handle(
        &self,
        req: HeadRequest,
        body: &mut Option<Incoming>,
        expect_continue: bool,
    ) -> Result<Response> {
        let mut res = Response::default();

        let req_path = req.uri().path();
        let headers = req.headers();
        let method = req.method().clone();

        let Some(relative_path) = self.resolve_path(req_path) else {
            DufsErrorCode::InvalidPath.respond(&mut res);
            return Ok(res);
        };

        if (method == Method::GET || method == Method::HEAD)
            && self
                .handle_internal(&relative_path, &method, headers, &mut res)
                .await?
        {
            return Ok(res);
        }

        let user_agent = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();

        let authorization = headers.get(AUTHORIZATION);
        let request_target = req.uri().to_string();

        let mut query_params = QueryParams::parse(req.uri().query().unwrap_or_default());

        let (user, access_paths, via_token) = match self
            .args
            .auth
            .guard(&GuardRequest {
                path: &relative_path,
                method: &method,
                request_target: &request_target,
                authorization,
                token: query_params.get("token"),
                root: &self.args.serve_path,
                digest_auth_timeout: self.args.set.digest_auth_timeout,
            })
            .await
        {
            GuardOutcome::Granted {
                user,
                access,
                via_token,
            } => (user, access, via_token),
            GuardOutcome::Unauthorized { stale } => {
                self.auth_reject(&mut res, stale)?;
                return Ok(res);
            }
            GuardOutcome::Forbidden => {
                DufsErrorCode::Forbidden.respond(&mut res);
                return Ok(res);
            }
        };

        if detect_noscript(user_agent) {
            query_params.set_flag("noscript");
        }

        if method.as_str() == "CHECKAUTH" {
            match user.clone() {
                Some(user) => {
                    *res.body_mut() = body_full(user);
                }
                None => {
                    if query_params.flag("login") || !access_paths.perm().readwrite() {
                        self.auth_reject(&mut res, false)?
                    } else {
                        *res.body_mut() = body_full("");
                    }
                }
            }
            return Ok(res);
        } else if method.as_str() == "LOGOUT" {
            self.auth_reject(&mut res, false)?;
            return Ok(res);
        }

        if query_params.flag("tokengen") {
            // A share token must not be able to mint another token, otherwise a
            // short-lived link could be renewed forever regardless of expiry.
            // Token generation is only meaningful for GET/HEAD; other methods
            // must not reach the handler, especially OPTIONS whose auth path
            // intentionally skips ACL resolution.
            if via_token || (method != Method::GET && method != Method::HEAD) {
                self.auth_reject(&mut res, false)?;
                return Ok(res);
            }
            self.handle_tokengen(&relative_path, user, &method, &mut res)
                .await?;
            return Ok(res);
        }

        // Only the PROPFIND branch mutates the context, downgrading anonymous
        // index-only directory access to read-only (see PROPFIND below).
        let mut ctx = RequestContext {
            method: &method,
            query: &query_params,
            headers,
            user,
            access_paths,
            via_token,
        };

        if self.args.path_is_file {
            if self
                .single_file_req_paths
                .iter()
                .any(|v| v.as_str() == req_path)
            {
                let file_name = get_file_name(&self.args.serve_path);
                let root = self
                    .args
                    .serve_path
                    .parent()
                    .unwrap_or_else(|| Path::new(""));
                if !self
                    .args
                    .auth
                    .can_access_file(ctx.user(), file_name, &method, root)
                    .await
                {
                    DufsErrorCode::Forbidden.respond(&mut res);
                    return Ok(res);
                }
                self.handle_send_file(&self.args.serve_path, ctx.headers, ctx.method, &mut res)
                    .await?;
            } else {
                self.handle_not_found(&ctx, &mut res).await?;
            }
            return Ok(res);
        }
        let path = match self.resolve_fs_path(&relative_path).await {
            FsPathResolution::Found(path) => path,
            FsPathResolution::Alias => {
                DufsErrorCode::Forbidden.respond(&mut res);
                return Ok(res);
            }
            FsPathResolution::Invalid => {
                DufsErrorCode::InvalidPath.respond(&mut res);
                return Ok(res);
            }
        };
        let path = path.as_path();

        let entry_meta = fs::symlink_metadata(path).await.ok();
        let entry_exists = entry_meta.is_some();
        let entry_is_symlink = entry_meta
            .as_ref()
            .is_some_and(|meta| meta.file_type().is_symlink());
        let meta = match entry_meta {
            Some(meta) if meta.file_type().is_symlink() => fs::metadata(path).await.ok(),
            meta => meta,
        };
        let target_miss = meta.is_none();
        let entry_miss = !entry_exists;
        let (is_dir, is_file, size) = match &meta {
            Some(meta) => (meta.is_dir(), meta.is_file(), meta.len()),
            None => (false, false, 0),
        };
        let is_symlink_dir = entry_is_symlink && is_dir;

        let allow_upload = self.args.allow_upload;
        let allow_delete = self.args.allow_delete;
        let allow_search = self.args.allow_search;
        let allow_archive = self.args.allow_archive;
        let render_index = self.args.render_index;
        let render_spa = self.args.render_spa;
        let render_try_index = self.args.render_try_index;
        let allow = allow_methods(
            ctx.access_paths.perm(),
            allow_upload,
            allow_delete,
            AllowTarget {
                is_dir,
                is_file,
                is_symlink_dir,
                entry_miss,
                target_miss,
            },
        );

        let guard_root = match method.as_str() {
            "MOVE" | "DELETE" | "MKCOL" => {
                self.guard_root_contained(path, RootGuardMode::FinalSymlinkEntry)
                    .await
            }
            "COPY" => {
                self.guard_root_contained(path, RootGuardMode::CopyEntry)
                    .await
            }
            _ => self.guard_root_contained(path, RootGuardMode::Target).await,
        };
        if guard_root {
            self.handle_not_found(&ctx, &mut res).await?;
            return Ok(res);
        }
        // WebDAV `If` is evaluated inside each method branch after its
        // non-precondition checks. GET/HEAD/OPTIONS keep their existing
        // conditional handling; share-token authentication only applies to
        // GET/HEAD, so tagged resource lookups never run for token requests.
        match &method {
            &Method::GET | &Method::HEAD => {
                if is_dir {
                    if render_try_index {
                        if allow_archive && ctx.query.flag("zip") {
                            self.handle_zip_dir(path, &ctx, &mut res).await?;
                        } else if allow_search && ctx.query.contains("q") {
                            self.handle_search_dir(path, &ctx, &mut res).await?;
                        } else {
                            self.handle_render_index(path, &ctx, &mut res).await?;
                        }
                    } else if render_index || render_spa {
                        self.handle_render_index(path, &ctx, &mut res).await?;
                    } else if ctx.query.flag("zip") {
                        if !allow_archive {
                            DufsErrorCode::ArchiveDisabled.respond(&mut res);
                            return Ok(res);
                        }
                        self.handle_zip_dir(path, &ctx, &mut res).await?;
                    } else if allow_search && ctx.query.contains("q") {
                        self.handle_search_dir(path, &ctx, &mut res).await?;
                    } else {
                        self.handle_list_dir(path, true, &ctx, &mut res).await?;
                    }
                } else if is_file {
                    if ctx.access_paths.perm().indexonly() {
                        DufsErrorCode::Forbidden.respond(&mut res);
                    } else if ctx.query.flag("json") {
                        self.handle_file_json(path, &ctx, &mut res).await?;
                    } else if ctx.query.flag("edit") {
                        self.handle_edit_file(path, DataKind::Edit, &ctx, &mut res)
                            .await?;
                    } else if ctx.query.flag("view") {
                        self.handle_edit_file(path, DataKind::View, &ctx, &mut res)
                            .await?;
                    } else if ctx.query.flag("hash") {
                        if self.args.allow_hash {
                            self.handle_hash_file(path, ctx.method, &mut res).await?;
                        } else {
                            DufsErrorCode::HashDisabled.respond(&mut res);
                        }
                    } else {
                        self.handle_send_file(path, ctx.headers, ctx.method, &mut res)
                            .await?;
                    }
                } else if entry_miss && ctx.query.flag("edit") && ctx.query.flag("new") {
                    if req_path.ends_with('/') {
                        self.handle_not_found(&ctx, &mut res).await?;
                    } else {
                        self.handle_new_file(path, &ctx, &mut res).await?;
                    }
                } else if render_spa {
                    self.handle_render_spa(path, &ctx, &mut res).await?;
                } else if allow_upload && req_path.ends_with('/') {
                    self.handle_list_dir(path, false, &ctx, &mut res).await?;
                } else {
                    self.handle_not_found(&ctx, &mut res).await?;
                }
            }
            &Method::OPTIONS => {
                set_webdav_headers(&mut res, Some(allow.clone()));
            }
            &Method::PUT => {
                if is_dir {
                    DufsErrorCode::IsADirectory.respond(&mut res);
                } else if !allow_upload {
                    DufsErrorCode::UploadDisabled.respond(&mut res);
                } else if headers.contains_key(CONTENT_RANGE) {
                    // Partial PUT is not supported; ignoring the header would
                    // replace the whole file with the partial content.
                    DufsErrorCode::PartialPutNotSupported.respond(&mut res);
                } else if !allow_delete && size > 0 {
                    DufsErrorCode::DeleteDisabled.respond(&mut res);
                } else if self
                    .check_dav_preconditions(
                        headers,
                        PreconditionTarget {
                            meta: meta.as_ref(),
                            exists: meta.is_some(),
                        },
                        ctx.user(),
                        &mut res,
                    )
                    .await
                {
                    self.handle_upload(path, None, headers, ctx.user(), body, &mut res)
                        .await?;
                }
            }
            &Method::PATCH => {
                if target_miss {
                    status_not_found(&mut res);
                } else if !allow_upload {
                    DufsErrorCode::UploadDisabled.respond(&mut res);
                } else {
                    let offset = match parse_upload_offset(headers, size) {
                        Ok(v) => v,
                        Err(err) => {
                            DufsErrorCode::InvalidUploadOffset
                                .respond_with(&mut res, &err.to_string());
                            return Ok(res);
                        }
                    };
                    match offset {
                        Some(offset) => {
                            if offset < size && !allow_delete {
                                DufsErrorCode::DeleteDisabled.respond(&mut res);
                                return Ok(res);
                            }
                            if !self
                                .check_dav_preconditions(
                                    headers,
                                    PreconditionTarget {
                                        meta: meta.as_ref(),
                                        exists: meta.is_some(),
                                    },
                                    ctx.user(),
                                    &mut res,
                                )
                                .await
                            {
                                return Ok(res);
                            }
                            self.handle_upload(
                                path,
                                Some((offset, offset == size)),
                                headers,
                                ctx.user(),
                                body,
                                &mut res,
                            )
                            .await?;
                        }
                        None => {
                            DufsErrorCode::MissingUploadOffset.respond(&mut res);
                        }
                    }
                }
            }
            &Method::DELETE => {
                if !allow_delete {
                    DufsErrorCode::DeleteDisabled.respond(&mut res);
                } else if !entry_miss {
                    // This checks the request path's rule tree; a directory
                    // symlink is still subject to stricter rules configured
                    // below its own link path even though its target subtree
                    // is not traversed.
                    if is_dir && Self::has_restricted_descendant(&ctx.access_paths) {
                        DufsErrorCode::ReadonlyDescendant.respond(&mut res);
                    } else if !reject_unexpected_dav_body(headers, expect_continue, body, &mut res)
                        .await
                        && self
                            .check_dav_preconditions(
                                headers,
                                PreconditionTarget {
                                    meta: meta.as_ref(),
                                    exists: entry_exists,
                                },
                                ctx.user(),
                                &mut res,
                            )
                            .await
                    {
                        self.handle_delete(path, &mut res).await?
                    }
                } else {
                    status_not_found(&mut res);
                }
            }
            method => match method.as_str() {
                "PROPFIND" => {
                    if is_dir {
                        if ctx.access_paths.perm().indexonly() && authorization.is_none() {
                            // see https://github.com/sigoden/dufs/issues/229
                            ctx.access_paths = GuardedAccess::new(AccessPerm::ReadOnly);
                        }
                        let Some(depth) = handler::DavDepth::parse_propfind(headers) else {
                            DufsErrorCode::InvalidDepth.respond(&mut res);
                            return Ok(res);
                        };
                        if handler::reject_propfind_infinite_depth(depth, &mut res) {
                            return Ok(res);
                        }
                        let body = match read_dav_body(body).await {
                            Ok(body) => body,
                            Err(err) => {
                                respond_dav_body_error(&mut res, err);
                                return Ok(res);
                            }
                        };
                        let request = match handler::parse_propfind_body(&body) {
                            Ok(request) => request,
                            Err(handler::PropfindBodyError::TooManyProperties) => {
                                status_bad_request(
                                    &mut res,
                                    "Too many properties in PROPFIND request (max 32)",
                                );
                                return Ok(res);
                            }
                            Err(handler::PropfindBodyError::Invalid) => {
                                status_bad_request(&mut res, "Invalid PROPFIND XML body");
                                return Ok(res);
                            }
                        };
                        if !self
                            .check_dav_preconditions(
                                headers,
                                PreconditionTarget {
                                    meta: meta.as_ref(),
                                    exists: meta.is_some(),
                                },
                                ctx.user(),
                                &mut res,
                            )
                            .await
                        {
                            return Ok(res);
                        }
                        self.handle_propfind_dir(path, depth, &request, &ctx, &mut res)
                            .await?;
                    } else if is_file {
                        if ctx.access_paths.perm().indexonly() {
                            DufsErrorCode::Forbidden.respond(&mut res);
                            return Ok(res);
                        }
                        // RFC 4918 §10.2: Depth is ignored for resources without
                        // internal members (regular files).
                        let body = match read_dav_body(body).await {
                            Ok(body) => body,
                            Err(err) => {
                                respond_dav_body_error(&mut res, err);
                                return Ok(res);
                            }
                        };
                        let request = match handler::parse_propfind_body(&body) {
                            Ok(request) => request,
                            Err(handler::PropfindBodyError::TooManyProperties) => {
                                status_bad_request(
                                    &mut res,
                                    "Too many properties in PROPFIND request (max 32)",
                                );
                                return Ok(res);
                            }
                            Err(handler::PropfindBodyError::Invalid) => {
                                status_bad_request(&mut res, "Invalid PROPFIND XML body");
                                return Ok(res);
                            }
                        };
                        if !self
                            .check_dav_preconditions(
                                headers,
                                PreconditionTarget {
                                    meta: meta.as_ref(),
                                    exists: meta.is_some(),
                                },
                                ctx.user(),
                                &mut res,
                            )
                            .await
                        {
                            return Ok(res);
                        }
                        self.handle_propfind_file(path, &request, &mut res).await?;
                    } else {
                        status_not_found(&mut res);
                    }
                }
                "PROPPATCH" => {
                    if !allow_upload {
                        DufsErrorCode::UploadDisabled.respond(&mut res);
                    } else if !target_miss {
                        let body = match read_dav_body(body).await {
                            Ok(body) => body,
                            Err(err) => {
                                respond_dav_body_error(&mut res, err);
                                return Ok(res);
                            }
                        };
                        let props = match handler::parse_proppatch_body(&body) {
                            Ok(props) => props,
                            Err(handler::ProppatchBodyError::TooManyProperties) => {
                                status_bad_request(
                                    &mut res,
                                    "Too many properties in PROPPATCH request (max 32)",
                                );
                                return Ok(res);
                            }
                            Err(handler::ProppatchBodyError::Invalid) => {
                                status_bad_request(&mut res, "Invalid PROPPATCH XML body");
                                return Ok(res);
                            }
                        };
                        if self
                            .check_dav_preconditions(
                                headers,
                                PreconditionTarget {
                                    meta: meta.as_ref(),
                                    exists: meta.is_some(),
                                },
                                ctx.user(),
                                &mut res,
                            )
                            .await
                        {
                            self.handle_proppatch(req_path, props, &mut res).await?;
                        }
                    } else {
                        status_not_found(&mut res);
                    }
                }
                "MKCOL" => {
                    if !allow_upload {
                        DufsErrorCode::UploadDisabled.respond(&mut res);
                    } else if !entry_miss {
                        DufsErrorCode::AlreadyExists
                            .respond_method_not_allowed(&mut res, &allow_without(&allow, "MKCOL"));
                    } else if !reject_unexpected_dav_body(headers, expect_continue, body, &mut res)
                        .await
                        && self
                            .check_dav_preconditions(
                                headers,
                                PreconditionTarget {
                                    meta: meta.as_ref(),
                                    exists: meta.is_some(),
                                },
                                ctx.user(),
                                &mut res,
                            )
                            .await
                    {
                        self.handle_mkcol(path, &allow, &mut res).await?;
                    }
                }
                "COPY" => {
                    if !allow_upload {
                        DufsErrorCode::UploadDisabled.respond(&mut res);
                    } else if entry_miss {
                        status_not_found(&mut res);
                    } else if !reject_unexpected_dav_body(headers, expect_continue, body, &mut res)
                        .await
                    {
                        self.handle_copy(
                            path,
                            &req,
                            &ctx,
                            PreconditionTarget {
                                meta: meta.as_ref(),
                                exists: meta.is_some(),
                            },
                            &mut res,
                        )
                        .await?
                    }
                }
                "MOVE" => {
                    if !allow_upload {
                        DufsErrorCode::UploadDisabled.respond(&mut res);
                    } else if !allow_delete {
                        DufsErrorCode::DeleteDisabled.respond(&mut res);
                    } else if entry_miss {
                        status_not_found(&mut res);
                    } else if is_dir && Self::has_restricted_descendant(&ctx.access_paths) {
                        DufsErrorCode::ReadonlyDescendant.respond(&mut res);
                    } else if !reject_unexpected_dav_body(headers, expect_continue, body, &mut res)
                        .await
                    {
                        self.handle_move(
                            path,
                            &req,
                            &ctx,
                            PreconditionTarget {
                                meta: meta.as_ref(),
                                exists: entry_exists,
                            },
                            &mut res,
                        )
                        .await?
                    }
                }
                _ => {
                    // RFC 9110 §15.6.2: unrecognized/unimplemented methods
                    // belong with 501, not 405 (which requires an Allow header).
                    DufsErrorCode::NotImplemented.respond(&mut res);
                }
            },
        }
        Ok(res)
    }
}

/// Parse the `Expect` header field per RFC 9110 §10.1.1.
///
/// Returns `(expect_continue, unsupported)` where `expect_continue` says
/// `100-continue` was requested and `unsupported` says at least one other
/// expectation was requested (or the field value was not valid text).
fn parse_expect(headers: &HeaderMap<HeaderValue>) -> (bool, bool) {
    let mut expect_continue = false;
    let mut unsupported = false;
    for value in headers.get_all(EXPECT) {
        let Ok(value) = value.to_str() else {
            unsupported = true;
            continue;
        };
        for expectation in value.split(',') {
            let expectation = expectation.trim_ascii();
            if expectation.is_empty() {
                continue;
            }
            if expectation.eq_ignore_ascii_case("100-continue") {
                expect_continue = true;
            } else {
                unsupported = true;
            }
        }
    }
    (expect_continue, unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_expect_handles_case_list_and_unknown_members() {
        let headers = HeaderMap::new();
        assert_eq!(parse_expect(&headers), (false, false));

        let mut headers = HeaderMap::new();
        headers.insert(EXPECT, HeaderValue::from_static("100-continue"));
        assert_eq!(parse_expect(&headers), (true, false));

        let mut headers = HeaderMap::new();
        headers.insert(EXPECT, HeaderValue::from_static("100-CONTINUE"));
        assert_eq!(parse_expect(&headers), (true, false));

        let mut headers = HeaderMap::new();
        headers.insert(EXPECT, HeaderValue::from_static("100-continue, "));
        assert_eq!(parse_expect(&headers), (true, false));

        let mut headers = HeaderMap::new();
        headers.insert(EXPECT, HeaderValue::from_static("bogus"));
        assert_eq!(parse_expect(&headers), (false, true));

        let mut headers = HeaderMap::new();
        headers.insert(EXPECT, HeaderValue::from_static("100-continue, bogus"));
        assert_eq!(parse_expect(&headers), (true, true));

        let mut headers = HeaderMap::new();
        headers.append(EXPECT, HeaderValue::from_static("100-continue"));
        headers.append(EXPECT, HeaderValue::from_static("other"));
        assert_eq!(parse_expect(&headers), (true, true));

        let mut headers = HeaderMap::new();
        headers.insert(EXPECT, HeaderValue::from_static("100-continue;foo=bar"));
        assert_eq!(parse_expect(&headers), (false, true));

        let mut headers = HeaderMap::new();
        headers.insert(EXPECT, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(parse_expect(&headers), (false, true));
    }

    #[test]
    fn request_declares_body_detects_chunked_and_positive_content_length() {
        let mut headers = HeaderMap::new();
        assert!(!request_declares_body(&headers));

        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert!(request_declares_body(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert!(!request_declares_body(&headers));

        headers.append(CONTENT_LENGTH, HeaderValue::from_static("5"));
        assert!(request_declares_body(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(!request_declares_body(&headers));
    }

    #[test]
    fn respond_dav_body_error_sets_status_and_connection_close() {
        assert_eq!(DAV_XML_BODY_LIMIT, 1024 * 1024);

        let mut res = Response::default();
        respond_dav_body_error(&mut res, DavBodyError::TooLarge);
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(res.headers()[CONNECTION], "close");

        let mut res = Response::default();
        respond_dav_body_error(&mut res, DavBodyError::Read(anyhow!("broken stream")));
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(res.headers()[CONNECTION], "close");
    }
}
