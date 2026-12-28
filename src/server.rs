#![allow(clippy::too_many_arguments)]

use crate::args::{SortBy, SortOrder};
use crate::auth::{www_authenticate, AccessControl, AccessPerm, EntryAccess, GuardedAccess};
use crate::error::{DufsErrorCode, DESTINATION_ENTRY_IS_DIR_HEADER, DESTINATION_IS_DIR_HEADER};
use crate::http_logger::sanitize_log_value;
use crate::http_utils::{body_full, drain_or_close_body, IncomingStream, LengthLimitedStream};
use crate::noscript::{detect_noscript, generate_noscript_html};
use crate::path_utils::{
    dest_parent_in_dir, has_unusable_ancestor, is_symlink_path, relative_path, resolve_target,
    resolve_target_rel, same_entry, same_target, symlink_move_would_loop, symlink_targets_entry,
    ResolvedTarget,
};
use crate::utils::{
    contains_ntfs_stream_syntax, decode_uri, encode_uri, get_file_name, glob,
    is_valid_new_component, join_within, names_case_equivalent, parse_range, to_last_modified,
    try_get_file_name,
};
use crate::Args;

use anyhow::{anyhow, Result};
use async_deflate_zip::{CompressionLevel, EntryOptions, ZipWriter};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use futures_util::{pin_mut, TryStreamExt};
use headers::{
    AcceptRanges, AccessControlAllowOrigin, CacheControl, ContentLength, ContentType, ETag,
    HeaderMap, HeaderMapExt, IfMatch, IfModifiedSince, IfNoneMatch, IfRange, IfUnmodifiedSince,
    LastModified, Range,
};
use http_body_util::{combinators::BoxBody, BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::{
    body::Incoming,
    header::{
        HeaderValue, AUTHORIZATION, CONNECTION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, EXPECT, RANGE,
    },
    Method, StatusCode, Uri,
};
use jiff::{fmt::rfc2822::DateTimePrinter, Timestamp};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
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

pub type Request = hyper::Request<Incoming>;
type HeadRequest = hyper::Request<()>;
pub type Response = hyper::Response<BoxBody<Bytes, anyhow::Error>>;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const INDEX_CSS: &str = include_str!("../assets/index.css");
const INDEX_JS: &str = include_str!("../assets/index.js");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/favicon.ico");
const INDEX_NAME: &str = "index.html";
const BUF_SIZE: usize = 65536;
const HEALTH_CHECK_PATH: &str = "__dufs__/health";
pub const MAX_SUBPATHS_COUNT: u64 = 1000;

enum FsPathResolution {
    Found(PathBuf),
    Alias,
    Invalid,
}

struct DestPath {
    path: PathBuf,
    case_rename: bool,
}

/// How a path is checked against the served root when following symlinks.
#[derive(Clone, Copy)]
enum RootGuardMode {
    /// The path's final target must resolve inside the served root.
    Target,
    /// COPY sources: an unresolvable final symlink is still a directory entry
    /// inside its containing directory.
    CopyEntry,
    /// MOVE/DELETE/MKCOL: a final symlink is operated on as an entry
    /// regardless of where it points, so only the containing directory must be
    /// contained.
    FinalSymlinkEntry,
}

pub struct Server {
    args: Args,
    assets_prefix: String,
    html: Cow<'static, str>,
    single_file_req_paths: Vec<String>,
    running: Arc<AtomicBool>,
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
            Some(path) => Cow::Owned(std::fs::read_to_string(path.join("index.html"))?),
            None => Cow::Borrowed(INDEX_HTML),
        };
        Ok(Self {
            args,
            running,
            single_file_req_paths,
            assets_prefix,
            html,
        })
    }

    pub async fn call(
        self: Arc<Self>,
        req: Request,
        addr: Option<SocketAddr>,
    ) -> Result<(Response, bool), hyper::Error> {
        let uri = req.uri().clone();
        let req_version = req.version();
        let expect_continue = req
            .headers()
            .get(EXPECT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("100-continue"));
        let assets_prefix = &self.assets_prefix;
        let enable_cors = self.args.enable_cors;
        let mut http_log_data = self.args.http_logger.data(&req);
        if let Some(addr) = addr {
            http_log_data.insert("remote_addr".to_string(), addr.ip().to_string());
        }

        let (parts, body) = req.into_parts();
        let head_req = hyper::Request::from_parts(parts, ());
        let mut body = Some(body);
        let mut linger_needed = false;

        let mut res = match self.clone().handle(head_req, &mut body).await {
            Ok(res) => {
                http_log_data.insert("status".to_string(), res.status().as_u16().to_string());
                if !uri.path().starts_with(assets_prefix) {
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
        };

        if let Some(remaining) = body {
            linger_needed =
                drain_or_close_body(remaining, req_version, expect_continue, &mut res).await;
        }

        if enable_cors {
            add_cors(&mut res);
        }
        Ok((res, linger_needed))
    }

    pub async fn handle(
        self: Arc<Self>,
        req: HeadRequest,
        body: &mut Option<Incoming>,
    ) -> Result<Response> {
        let mut res = Response::default();

        let req_path = req.uri().path();
        let headers = req.headers();
        let method = req.method().clone();

        let relative_path = match self.resolve_path(req_path) {
            Some(v) => v,
            None => {
                DufsErrorCode::InvalidPath.respond(&mut res);
                return Ok(res);
            }
        };

        if (method == Method::GET || method == Method::HEAD)
            && self
                .handle_internal(&relative_path, method == Method::HEAD, headers, &mut res)
                .await?
        {
            return Ok(res);
        }

        let user_agent = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_lowercase())
            .unwrap_or_default();

        let authorization = headers.get(AUTHORIZATION);
        let request_target = req.uri().to_string();

        let query = req.uri().query().unwrap_or_default();
        let mut query_params: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        let (user, access_paths, via_token, stale) = self
            .args
            .auth
            .guard(
                &relative_path,
                &method,
                &request_target,
                authorization,
                query_params.get("token"),
                &self.args.serve_path,
                self.args.set.digest_auth_timeout,
            )
            .await;

        let (user, access_paths) = match (user, access_paths) {
            (None, None) => {
                self.auth_reject(&mut res, stale)?;
                return Ok(res);
            }
            (Some(_), None) => {
                DufsErrorCode::Forbidden.respond(&mut res);
                return Ok(res);
            }
            (x, Some(y)) => (x, y),
        };

        if detect_noscript(&user_agent) {
            query_params.insert("noscript".to_string(), String::new());
        }

        if method.as_str() == "CHECKAUTH" {
            match user.clone() {
                Some(user) => {
                    *res.body_mut() = body_full(user);
                }
                None => {
                    if has_query_flag(&query_params, "login") || !access_paths.perm().readwrite() {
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

        let head_only = method == Method::HEAD || method == Method::OPTIONS;

        if has_query_flag(&query_params, "tokengen") {
            // A share token must not be able to mint another token, otherwise a
            // short-lived link could be renewed forever regardless of expiry.
            // Token generation is only meaningful for GET/HEAD; other methods
            // must not reach the handler, especially OPTIONS whose auth path
            // intentionally skips ACL resolution.
            if via_token || (method != Method::GET && method != Method::HEAD) {
                self.auth_reject(&mut res, false)?;
                return Ok(res);
            }
            self.handle_tokengen(&relative_path, user, head_only, &mut res)
                .await?;
            return Ok(res);
        }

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
                    .can_access_file(user.as_deref(), file_name, &method, root)
                    .await
                {
                    DufsErrorCode::Forbidden.respond(&mut res);
                    return Ok(res);
                }
                self.handle_send_file(&self.args.serve_path, headers, head_only, &mut res)
                    .await?;
            } else {
                self.handle_not_found(&query_params, head_only, &mut res)
                    .await?;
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

        let meta = fs::metadata(path).await.ok();
        let entry_exists = fs::symlink_metadata(path).await.is_ok();
        let target_miss = meta.is_none();
        let entry_miss = !entry_exists;
        let (is_dir, is_file, size) = match &meta {
            Some(meta) => (meta.is_dir(), meta.is_file(), meta.len()),
            None => (false, false, 0),
        };

        let allow_upload = self.args.allow_upload;
        let allow_delete = self.args.allow_delete;
        let allow_search = self.args.allow_search;
        let allow_archive = self.args.allow_archive;
        let render_index = self.args.render_index;
        let render_spa = self.args.render_spa;
        let render_try_index = self.args.render_try_index;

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
            self.handle_not_found(&query_params, head_only, &mut res)
                .await?;
            return Ok(res);
        }

        match method {
            Method::GET | Method::HEAD => {
                if is_dir {
                    if render_try_index {
                        if allow_archive && has_query_flag(&query_params, "zip") {
                            if !allow_archive {
                                self.handle_not_found(&query_params, head_only, &mut res)
                                    .await?;
                                return Ok(res);
                            }
                            self.handle_zip_dir(
                                path,
                                head_only,
                                user.clone(),
                                access_paths,
                                &mut res,
                            )
                            .await?;
                        } else if allow_search && query_params.contains_key("q") {
                            self.handle_search_dir(
                                path,
                                &query_params,
                                head_only,
                                user,
                                access_paths,
                                &mut res,
                            )
                            .await?;
                        } else {
                            self.handle_render_index(
                                path,
                                &query_params,
                                headers,
                                head_only,
                                user,
                                access_paths,
                                &mut res,
                            )
                            .await?;
                        }
                    } else if render_index || render_spa {
                        self.handle_render_index(
                            path,
                            &query_params,
                            headers,
                            head_only,
                            user,
                            access_paths,
                            &mut res,
                        )
                        .await?;
                    } else if has_query_flag(&query_params, "zip") {
                        if !allow_archive {
                            DufsErrorCode::ArchiveDisabled.respond(&mut res);
                            return Ok(res);
                        }
                        self.handle_zip_dir(path, head_only, user.clone(), access_paths, &mut res)
                            .await?;
                    } else if allow_search && query_params.contains_key("q") {
                        self.handle_search_dir(
                            path,
                            &query_params,
                            head_only,
                            user,
                            access_paths,
                            &mut res,
                        )
                        .await?;
                    } else {
                        self.handle_ls_dir(
                            path,
                            true,
                            &query_params,
                            head_only,
                            user,
                            access_paths,
                            &mut res,
                        )
                        .await?;
                    }
                } else if is_file {
                    if access_paths.perm().indexonly() {
                        DufsErrorCode::Forbidden.respond(&mut res);
                    } else if has_query_flag(&query_params, "json") {
                        self.handle_file_json(
                            path,
                            head_only,
                            &access_paths,
                            user.as_deref(),
                            &mut res,
                        )
                        .await?;
                    } else if has_query_flag(&query_params, "edit") {
                        self.handle_edit_file(
                            path,
                            DataKind::Edit,
                            head_only,
                            user,
                            &access_paths,
                            &mut res,
                        )
                        .await?;
                    } else if has_query_flag(&query_params, "view") {
                        self.handle_edit_file(
                            path,
                            DataKind::View,
                            head_only,
                            user,
                            &access_paths,
                            &mut res,
                        )
                        .await?;
                    } else if has_query_flag(&query_params, "hash") {
                        if self.args.allow_hash {
                            self.handle_hash_file(path, head_only, &mut res).await?;
                        } else {
                            DufsErrorCode::HashDisabled.respond(&mut res);
                        }
                    } else {
                        self.handle_send_file(path, headers, head_only, &mut res)
                            .await?;
                    }
                } else if entry_miss
                    && has_query_flag(&query_params, "edit")
                    && has_query_flag(&query_params, "new")
                {
                    if req_path.ends_with('/') {
                        self.handle_not_found(&query_params, head_only, &mut res)
                            .await?;
                    } else {
                        self.handle_new_file(path, head_only, user, &access_paths, &mut res)
                            .await?;
                    }
                } else if render_spa {
                    self.handle_render_spa(path, &query_params, headers, head_only, user, &mut res)
                        .await?;
                } else if allow_upload && req_path.ends_with('/') {
                    self.handle_ls_dir(
                        path,
                        false,
                        &query_params,
                        head_only,
                        user,
                        access_paths,
                        &mut res,
                    )
                    .await?;
                } else {
                    self.handle_not_found(&query_params, head_only, &mut res)
                        .await?;
                }
            }
            Method::OPTIONS => {
                set_webdav_headers(&mut res);
            }
            Method::PUT => {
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
                } else if check_preconditions_for_meta(
                    headers,
                    meta.as_ref(),
                    meta.is_some(),
                    &mut res,
                ) {
                    let body = body
                        .take()
                        .ok_or_else(|| anyhow!("request body already consumed"))?;
                    self.handle_upload(path, None, size, body, &mut res).await?;
                }
            }
            Method::PATCH => {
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
                            if !check_preconditions_for_meta(
                                headers,
                                meta.as_ref(),
                                meta.is_some(),
                                &mut res,
                            ) {
                                return Ok(res);
                            }
                            let body = body
                                .take()
                                .ok_or_else(|| anyhow!("request body already consumed"))?;
                            self.handle_upload(path, Some(offset), size, body, &mut res)
                                .await?;
                        }
                        None => {
                            DufsErrorCode::MissingUploadOffset.respond(&mut res);
                        }
                    }
                }
            }
            Method::DELETE => {
                if !allow_delete {
                    DufsErrorCode::DeleteDisabled.respond(&mut res);
                } else if !entry_miss {
                    // This checks the request path's rule tree; a directory
                    // symlink is still subject to stricter rules configured
                    // below its own link path even though its target subtree
                    // is not traversed.
                    if is_dir && Self::has_restricted_descendant(&access_paths) {
                        DufsErrorCode::ReadonlyDescendant.respond(&mut res);
                    } else if check_preconditions_for_meta(
                        headers,
                        meta.as_ref(),
                        entry_exists,
                        &mut res,
                    ) {
                        self.handle_delete(path, is_dir, &mut res).await?
                    }
                } else {
                    status_not_found(&mut res);
                }
            }
            method => match method.as_str() {
                "PROPFIND" => {
                    if is_dir {
                        let access_paths =
                            if access_paths.perm().indexonly() && authorization.is_none() {
                                // see https://github.com/sigoden/dufs/issues/229
                                GuardedAccess::new(AccessPerm::ReadOnly)
                            } else {
                                access_paths
                            };
                        if !check_preconditions_for_meta(
                            headers,
                            meta.as_ref(),
                            meta.is_some(),
                            &mut res,
                        ) {
                            return Ok(res);
                        }
                        self.handle_propfind_dir(
                            path,
                            headers,
                            user.clone(),
                            access_paths,
                            &mut res,
                        )
                        .await?;
                    } else if is_file {
                        if access_paths.perm().indexonly() {
                            DufsErrorCode::Forbidden.respond(&mut res);
                            return Ok(res);
                        }
                        if !check_preconditions_for_meta(
                            headers,
                            meta.as_ref(),
                            meta.is_some(),
                            &mut res,
                        ) {
                            return Ok(res);
                        }
                        self.handle_propfind_file(path, &mut res).await?;
                    } else {
                        status_not_found(&mut res);
                    }
                }
                "PROPPATCH" => {
                    if !target_miss {
                        if check_preconditions_for_meta(
                            headers,
                            meta.as_ref(),
                            meta.is_some(),
                            &mut res,
                        ) {
                            self.handle_proppatch(req_path, &mut res).await?;
                        }
                    } else {
                        status_not_found(&mut res);
                    }
                }
                "MKCOL" => {
                    if !allow_upload {
                        DufsErrorCode::UploadDisabled.respond(&mut res);
                    } else if !entry_miss {
                        DufsErrorCode::AlreadyExists.respond(&mut res);
                    } else if check_preconditions_for_meta(
                        headers,
                        meta.as_ref(),
                        meta.is_some(),
                        &mut res,
                    ) {
                        self.handle_mkcol(path, &mut res).await?;
                    }
                }
                "COPY" => {
                    if !allow_upload {
                        DufsErrorCode::UploadDisabled.respond(&mut res);
                    } else if entry_miss {
                        status_not_found(&mut res);
                    } else if check_preconditions_for_meta(
                        headers,
                        meta.as_ref(),
                        meta.is_some(),
                        &mut res,
                    ) {
                        self.handle_copy(path, &req, user.as_deref(), &mut res)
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
                    } else if is_dir && Self::has_restricted_descendant(&access_paths) {
                        DufsErrorCode::ReadonlyDescendant.respond(&mut res);
                    } else if check_preconditions_for_meta(
                        headers,
                        meta.as_ref(),
                        entry_exists,
                        &mut res,
                    ) {
                        self.handle_move(path, &req, user.as_deref(), &mut res)
                            .await?
                    }
                }
                "LOCK" => {
                    // Fake lock
                    if is_file {
                        let has_auth = authorization.is_some();
                        self.handle_lock(req_path, has_auth, &mut res).await?;
                    } else {
                        status_not_found(&mut res);
                    }
                }
                "UNLOCK" => {
                    // Fake unlock
                    if target_miss {
                        status_not_found(&mut res);
                    }
                }
                _ => {
                    DufsErrorCode::MethodNotAllowed.respond(&mut res);
                }
            },
        }
        Ok(res)
    }

    async fn handle_upload(
        &self,
        path: &Path,
        upload_offset: Option<u64>,
        size: u64,
        body: Incoming,
        res: &mut Response,
    ) -> Result<()> {
        ensure_path_parent(path).await?;
        let (mut file, status) = match upload_offset {
            None => {
                let file = if self.args.allow_delete {
                    fs::File::create(path).await
                } else {
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(path)
                        .await
                };
                match file {
                    Ok(file) => (file, StatusCode::CREATED),
                    Err(err)
                        if !self.args.allow_delete
                            && err.kind() == io::ErrorKind::AlreadyExists =>
                    {
                        DufsErrorCode::DeleteDisabled.respond(res);
                        return Ok(());
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            Some(offset) if offset == size => (
                fs::OpenOptions::new().append(true).open(path).await?,
                StatusCode::NO_CONTENT,
            ),
            Some(offset) => {
                let mut file = fs::OpenOptions::new().write(true).open(path).await?;
                file.seek(SeekFrom::Start(offset)).await?;
                (file, StatusCode::NO_CONTENT)
            }
        };
        let stream = IncomingStream::new(body);

        let body_with_io_error = stream.map_err(io::Error::other);
        let body_reader = StreamReader::new(body_with_io_error);

        pin_mut!(body_reader);

        let ret = io::copy(&mut body_reader, &mut file).await;
        let size = fs::metadata(path)
            .await
            .map(|v| v.len())
            .unwrap_or_default();
        if ret.is_err() {
            if upload_offset.is_none() && size < self.args.set.resumable_upload_min_size {
                let _ = tokio::fs::remove_file(&path).await;
            }
            ret?;
        }

        *res.status_mut() = status;

        Ok(())
    }

    /// Whether a recursive write on the guarded path would also affect a path
    /// with a stricter rule.
    ///
    /// Recursive operations must be rejected then: `remove_dir_all` and
    /// `rename` act on the whole subtree, so they would remove or relocate a
    /// child that a direct request to that child is not allowed to touch.
    fn has_restricted_descendant(access_paths: &GuardedAccess) -> bool {
        access_paths.has_stricter_descendant(AccessPerm::ReadWrite)
    }

    async fn handle_delete(&self, path: &Path, is_dir: bool, res: &mut Response) -> Result<()> {
        match is_dir {
            true => fs::remove_dir_all(path).await?,
            false => fs::remove_file(path).await?,
        }

        status_no_content(res);
        Ok(())
    }

    async fn handle_ls_dir(
        &self,
        path: &Path,
        exist: bool,
        query_params: &HashMap<String, String>,
        head_only: bool,
        user: Option<String>,
        access_paths: GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths = vec![];
        if !head_only && exist {
            paths = match self
                .list_dir(path, path, &access_paths, user.as_deref())
                .await
            {
                Ok(paths) => paths,
                Err(_) => {
                    DufsErrorCode::InternalError.respond(res);
                    return Ok(());
                }
            }
        };
        self.send_index(
            path,
            paths,
            exist,
            query_params,
            head_only,
            user,
            access_paths,
            None,
            res,
        )
        .await
    }

    async fn handle_search_dir(
        &self,
        path: &Path,
        query_params: &HashMap<String, String>,
        head_only: bool,
        user: Option<String>,
        access_paths: GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths: Vec<PathItem> = vec![];
        let search = query_params
            .get("q")
            .ok_or_else(|| anyhow!("invalid q"))?
            .to_lowercase();
        if search.is_empty() {
            return self
                .handle_ls_dir(path, true, query_params, head_only, user, access_paths, res)
                .await;
        }

        let mut truncation = None;
        if !head_only {
            let max_results =
                (self.args.set.search_max_results > 0).then_some(self.args.set.search_max_results);
            let max_entries =
                (self.args.set.search_max_entries > 0).then_some(self.args.set.search_max_entries);
            let timeout =
                (!self.args.set.search_timeout.is_zero()).then_some(self.args.set.search_timeout);
            truncation = if let Some(timeout) = timeout {
                match tokio::time::timeout(
                    timeout,
                    self.collect_search_results(
                        path,
                        &search,
                        user.as_deref(),
                        &access_paths,
                        max_results,
                        max_entries,
                        &mut paths,
                    ),
                )
                .await
                {
                    Ok(reason) => reason,
                    Err(_) => Some(SearchTruncationReason::Timeout),
                }
            } else {
                self.collect_search_results(
                    path,
                    &search,
                    user.as_deref(),
                    &access_paths,
                    max_results,
                    max_entries,
                    &mut paths,
                )
                .await
            };
        }
        self.send_index(
            path,
            paths,
            true,
            query_params,
            head_only,
            user,
            access_paths,
            truncation,
            res,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_search_results(
        &self,
        path: &Path,
        search: &str,
        user: Option<&str>,
        access_paths: &GuardedAccess,
        max_results: Option<usize>,
        max_entries: Option<usize>,
        paths: &mut Vec<PathItem>,
    ) -> Option<SearchTruncationReason> {
        let hidden = Arc::new(self.args.hidden.to_vec());
        let search = search.to_owned();
        let prefix = self.relative_parts(path);
        let entries = stream_dir_entries(
            access_paths.clone(),
            self.running.clone(),
            path.to_path_buf(),
            hidden,
            self.args.external_symlinks,
            self.args.serve_path.clone(),
            self.args.auth.clone(),
            user.map(ToOwned::to_owned),
            max_entries,
            move |x| get_file_name(x.path()).to_lowercase().contains(&search),
        );
        pin_mut!(entries);
        while let Some(item) = futures_util::StreamExt::next(&mut entries).await {
            let search_entry = match item {
                DirEntryStreamItem::Entry(path) => path,
                DirEntryStreamItem::LimitReached => {
                    return Some(SearchTruncationReason::MaxEntries);
                }
            };
            let Ok(Some(mut item)) = self.to_pathitem(search_entry.as_path(), path).await else {
                continue;
            };
            let Some(access) = self
                .entry_access(access_paths, &search_entry, &item.name, &prefix, user)
                .await
            else {
                continue;
            };
            if access.perm.indexonly() && !item.is_dir() {
                continue;
            }
            self.set_item_access(&mut item, access);
            paths.push(item);
            if max_results.is_some_and(|max| paths.len() >= max) {
                // Stop as soon as the result limit is reached instead of
                // scanning the rest of the tree for another matching entry.
                // This means a search with exactly `max` matches is still
                // conservatively reported as possibly incomplete.
                return Some(SearchTruncationReason::MaxResults);
            }
        }
        None
    }

    async fn handle_zip_dir(
        &self,
        path: &Path,
        head_only: bool,
        user: Option<String>,
        access_paths: GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let (mut writer, reader) = tokio::io::duplex(BUF_SIZE);
        let filename = try_get_file_name(path)?;
        set_content_disposition(res, false, &format!("{filename}.zip"))?;
        res.headers_mut()
            .insert("content-type", HeaderValue::from_static("application/zip"));
        if head_only {
            return Ok(());
        }
        let path = path.to_owned();
        let hidden = self.args.hidden.clone();
        let running = self.running.clone();
        let compression = self.args.compress.to_compression();
        let follow_symlinks = self.args.external_symlinks;
        let serve_path = self.args.serve_path.clone();
        let auth = self.args.auth.clone();
        tokio::spawn(async move {
            if let Err(e) = zip_dir(
                &mut writer,
                &path,
                access_paths,
                &hidden,
                compression,
                follow_symlinks,
                serve_path,
                auth,
                user,
                running,
            )
            .await
            {
                error!(
                    "Failed to zip {}, {}",
                    sanitize_log_value(&path.display().to_string()),
                    sanitize_log_value(&e.to_string())
                );
            }
        });
        let reader_stream = ReaderStream::with_capacity(reader, BUF_SIZE);
        let stream_body = StreamBody::new(
            reader_stream
                .map_ok(Frame::data)
                .map_err(|err| anyhow!("{err}")),
        );
        let boxed_body = stream_body.boxed();
        *res.body_mut() = boxed_body;
        Ok(())
    }

    async fn handle_render_index(
        &self,
        path: &Path,
        query_params: &HashMap<String, String>,
        headers: &HeaderMap<HeaderValue>,
        head_only: bool,
        user: Option<String>,
        access_paths: GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let index_path = path.join(INDEX_NAME);
        let index_readable = if fs::metadata(&index_path)
            .await
            .ok()
            .map(|v| v.is_file())
            .unwrap_or_default()
        {
            let prefix = self.relative_parts(path);
            let access = access_paths
                .entry_access(INDEX_NAME, &prefix, Some(&self.args.serve_path))
                .await;
            let index_rel = self.relative_parts(&index_path).join("/");
            !access.perm.indexonly()
                && !self
                    .guard_root_contained(&index_path, RootGuardMode::Target)
                    .await
                && self
                    .args
                    .auth
                    .can_access(
                        user.as_deref(),
                        &index_rel,
                        &Method::GET,
                        &self.args.serve_path,
                    )
                    .await
        } else {
            false
        };
        if index_readable {
            self.handle_send_file(&index_path, headers, head_only, res)
                .await?;
        } else if self.args.render_try_index {
            self.handle_ls_dir(path, true, query_params, head_only, user, access_paths, res)
                .await?;
        } else {
            self.handle_not_found(query_params, head_only, res).await?;
        }
        Ok(())
    }

    async fn handle_file_json(
        &self,
        path: &Path,
        head_only: bool,
        access_paths: &GuardedAccess,
        user: Option<&str>,
        res: &mut Response,
    ) -> Result<()> {
        let mut pathitem = match self.to_pathitem(path, &self.args.serve_path).await? {
            Some(v) => v,
            None => {
                status_not_found(res);
                return Ok(());
            }
        };
        let readwrite = access_paths.perm().readwrite() && self.path_readwrite(path, user).await;
        let deletable = self.path_can_access(path, &Method::DELETE, user).await;
        self.set_item_access(
            &mut pathitem,
            EntryAccess {
                perm: if readwrite {
                    access_paths.perm()
                } else {
                    AccessPerm::ReadOnly
                },
                restricted: false,
                deletable,
            },
        );
        let output = serde_json::to_string_pretty(&pathitem)?;
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::APPLICATION_JSON));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        if head_only {
            return Ok(());
        }
        *res.body_mut() = body_full(output);
        Ok(())
    }

    async fn handle_render_spa(
        &self,
        path: &Path,
        query_params: &HashMap<String, String>,
        headers: &HeaderMap<HeaderValue>,
        head_only: bool,
        user: Option<String>,
        res: &mut Response,
    ) -> Result<()> {
        if path.extension().is_none() {
            let index_path = self.args.serve_path.join(INDEX_NAME);
            let index_is_file = fs::metadata(&index_path)
                .await
                .ok()
                .map(|meta| meta.is_file())
                .unwrap_or_default();
            if index_is_file
                && self
                    .args
                    .auth
                    .can_read(user.as_deref(), INDEX_NAME, &self.args.serve_path)
                    .await
                && !self
                    .guard_root_contained(&index_path, RootGuardMode::Target)
                    .await
            {
                self.handle_send_file(&index_path, headers, head_only, res)
                    .await?;
                return Ok(());
            }
        }
        self.handle_not_found(query_params, head_only, res).await?;
        Ok(())
    }

    async fn handle_not_found(
        &self,
        query_params: &HashMap<String, String>,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        if let Some(error_page) = &self.args.error_page {
            if !has_query_flag(query_params, "noscript") {
                self.handle_send_error_page(error_page, head_only, res)
                    .await?;
                *res.status_mut() = StatusCode::NOT_FOUND;
                return Ok(());
            }
        }
        status_not_found(res);
        Ok(())
    }

    async fn handle_send_error_page(
        &self,
        path: &Path,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        let html = fs::read_to_string(path).await?;
        let output = self.render_html(&html);
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        res.headers_mut()
            .typed_insert(CacheControl::new().with_no_cache());
        res.headers_mut().insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        if head_only {
            return Ok(());
        }
        *res.body_mut() = body_full(output);
        Ok(())
    }

    fn render_html(&self, html: &str) -> String {
        html.replace(
            "__ASSETS_PREFIX__",
            &format!("{}{}", self.args.uri_prefix, self.assets_prefix),
        )
        .replace("__PATH_PREFIX__", &self.args.uri_prefix)
    }

    async fn handle_internal(
        &self,
        req_path: &str,
        head_only: bool,
        headers: &HeaderMap<HeaderValue>,
        res: &mut Response,
    ) -> Result<bool> {
        if let Some(name) = req_path.strip_prefix(&self.assets_prefix) {
            match self.args.assets.as_ref() {
                Some(assets_path) => {
                    let path = match join_within(assets_path, name) {
                        Some(path) => path,
                        None => {
                            status_not_found(res);
                            return Ok(true);
                        }
                    };
                    if path.exists() {
                        self.handle_send_file(&path, headers, head_only, res)
                            .await?;
                    } else {
                        status_not_found(res);
                        return Ok(true);
                    }
                }
                None => match name {
                    "index.js" => {
                        res.headers_mut().insert(
                            "content-type",
                            HeaderValue::from_static("application/javascript; charset=UTF-8"),
                        );
                        res.headers_mut()
                            .typed_insert(ContentLength(INDEX_JS.len() as u64));
                        if !head_only {
                            *res.body_mut() = body_full(INDEX_JS);
                        }
                    }
                    "index.css" => {
                        res.headers_mut().insert(
                            "content-type",
                            HeaderValue::from_static("text/css; charset=UTF-8"),
                        );
                        res.headers_mut()
                            .typed_insert(ContentLength(INDEX_CSS.len() as u64));
                        if !head_only {
                            *res.body_mut() = body_full(INDEX_CSS);
                        }
                    }
                    "favicon.ico" => {
                        res.headers_mut()
                            .insert("content-type", HeaderValue::from_static("image/x-icon"));
                        res.headers_mut()
                            .typed_insert(ContentLength(FAVICON_ICO.len() as u64));
                        if !head_only {
                            *res.body_mut() = body_full(FAVICON_ICO);
                        }
                    }
                    _ => {
                        status_not_found(res);
                    }
                },
            }
            res.headers_mut().insert(
                "cache-control",
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
            res.headers_mut().insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            Ok(true)
        } else if req_path == HEALTH_CHECK_PATH {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::APPLICATION_JSON));
            let body = r#"{"status":"OK"}"#;
            res.headers_mut()
                .typed_insert(ContentLength(body.len() as u64));
            if !head_only {
                *res.body_mut() = body_full(body);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn handle_send_file(
        &self,
        path: &Path,
        headers: &HeaderMap<HeaderValue>,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        let (file, meta) = tokio::join!(fs::File::open(path), fs::metadata(path),);
        let (mut file, meta) = (file?, meta?);
        let size = meta.len();
        let cache_headers = extract_cache_headers(&meta);
        if !check_preconditions(headers, true, &cache_headers, true, res) {
            return Ok(());
        }
        insert_file_cache_headers(res.headers_mut(), &cache_headers);

        let use_range = if headers.typed_get::<Range>().is_some() {
            headers
                .typed_get::<IfRange>()
                .map(|if_range| {
                    !if_range.is_modified(
                        cache_headers.etag.as_ref(),
                        cache_headers.last_modified.as_ref(),
                    )
                })
                // No If-Range means the requested range can be served.
                .unwrap_or(true)
        } else {
            false
        };

        // RFC 9110 §14.2: a server MAY ignore Range when the selected
        // representation has no content. A zero-length representation has no
        // non-empty byte range to serve and a 206 response cannot express an
        // empty one, so ignore Range and fall through to a 200 response.
        let ranges = if use_range && size != 0 {
            headers.get(RANGE).map(|range| {
                range
                    .to_str()
                    .ok()
                    .and_then(|range| parse_range(range, size))
            })
        } else {
            None
        };

        res.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_str(&get_content_type(path).await?)?,
        );

        let filename = try_get_file_name(path)?;
        set_content_disposition(res, true, filename)?;

        if let Some(ranges) = ranges {
            if let Some(ranges) = ranges {
                if ranges.len() == 1 {
                    let (start, end) = ranges[0];
                    file.seek(SeekFrom::Start(start)).await?;
                    let range_size = end - start + 1;
                    *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                    let content_range = format!("bytes {start}-{end}/{size}");
                    res.headers_mut()
                        .insert(CONTENT_RANGE, content_range.parse()?);
                    res.headers_mut()
                        .insert(CONTENT_LENGTH, format!("{range_size}").parse()?);
                    if head_only {
                        return Ok(());
                    }

                    let stream_body = StreamBody::new(
                        LengthLimitedStream::new(file, range_size as usize)
                            .map_ok(Frame::data)
                            .map_err(|err| anyhow!("{err}")),
                    );
                    let boxed_body = stream_body.boxed();
                    *res.body_mut() = boxed_body;
                } else {
                    *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                    let boundary = Uuid::new_v4();
                    let content_type = get_content_type(path).await?;
                    let footer = format!("--{boundary}--\r\n");

                    // Compute the exact length up front, so a HEAD request (and
                    // the Content-Length header) never has to read the file.
                    let mut content_length = footer.len();
                    for (start, end) in &ranges {
                        let range_size = end - start + 1;
                        let part_header = format!(
                            "--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{size}\r\n\r\n",
                        );
                        content_length = content_length
                            .saturating_add(part_header.len())
                            .saturating_add(usize::try_from(range_size).unwrap_or(usize::MAX))
                            .saturating_add(2);
                    }

                    res.headers_mut().insert(
                        CONTENT_TYPE,
                        format!("multipart/byteranges; boundary={boundary}").parse()?,
                    );
                    res.headers_mut()
                        .insert(CONTENT_LENGTH, format!("{content_length}").parse()?);
                    if head_only {
                        return Ok(());
                    }

                    // Stream the parts instead of materializing the whole body
                    // in memory.
                    let stream = async_stream::try_stream! {
                        let mut buffer = vec![0; BUF_SIZE];
                        for (start, end) in ranges {
                            file.seek(SeekFrom::Start(start)).await?;
                            let part_header = format!(
                                "--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{size}\r\n\r\n",
                            );
                            yield Bytes::from(part_header);
                            let mut remaining = end - start + 1;
                            while remaining > 0 {
                                let want = remaining.min(BUF_SIZE as u64) as usize;
                                file.read_exact(&mut buffer[..want]).await?;
                                yield Bytes::copy_from_slice(&buffer[..want]);
                                remaining -= want as u64;
                            }
                            yield Bytes::from_static(b"\r\n");
                        }
                        yield Bytes::from(footer);
                    };
                    let stream_body = StreamBody::new(
                        stream
                            .map_ok(Frame::data)
                            .map_err(|err: io::Error| anyhow::Error::new(err)),
                    );
                    *res.body_mut() = stream_body.boxed();
                }
            } else {
                *res.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                res.headers_mut()
                    .insert(CONTENT_RANGE, format!("bytes */{size}").parse()?);
            }
        } else {
            res.headers_mut()
                .insert(CONTENT_LENGTH, format!("{size}").parse()?);
            if head_only {
                return Ok(());
            }

            let reader_stream = ReaderStream::with_capacity(file, BUF_SIZE);
            let stream_body = StreamBody::new(
                reader_stream
                    .map_ok(Frame::data)
                    .map_err(|err| anyhow!("{err}")),
            );
            let boxed_body = stream_body.boxed();
            *res.body_mut() = boxed_body;
        }
        Ok(())
    }

    async fn handle_edit_file(
        &self,
        path: &Path,
        kind: DataKind,
        head_only: bool,
        user: Option<String>,
        access_paths: &GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let meta = fs::metadata(path).await?;
        let href = format!(
            "/{}",
            normalize_path(path.strip_prefix(&self.args.serve_path)?)
        );
        let mut editable = false;
        if meta.is_file() && meta.len() <= self.args.set.edit_max_size {
            let file = fs::File::open(path).await?;
            let mut buffer: Vec<u8> = vec![];
            file.take(1024).read_to_end(&mut buffer).await?;
            editable = content_inspector::inspect(&buffer).is_text();
        }
        let readwrite =
            access_paths.perm().readwrite() && self.path_readwrite(path, user.as_deref()).await;
        let deletable = self
            .path_can_access(path, &Method::DELETE, user.as_deref())
            .await;
        let edit_data = EditData {
            href,
            kind,
            uri_prefix: self.args.uri_prefix.clone(),
            allow_upload: self.args.allow_upload && readwrite,
            allow_delete: self.args.allow_delete && deletable,
            auth: self.args.auth.has_users(),
            user,
            editable,
        };
        self.render_edit_page(&edit_data, head_only, res)
    }

    async fn handle_new_file(
        &self,
        path: &Path,
        head_only: bool,
        user: Option<String>,
        access_paths: &GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let readwrite =
            access_paths.perm().readwrite() && self.path_readwrite(path, user.as_deref()).await;
        if !self.args.allow_upload || !readwrite {
            DufsErrorCode::UploadDisabled.respond(res);
            return Ok(());
        }
        if has_unusable_ancestor(path).await {
            DufsErrorCode::Conflict.respond(res);
            return Ok(());
        }
        let href = format!(
            "/{}",
            normalize_path(path.strip_prefix(&self.args.serve_path)?)
        );
        let edit_data = EditData {
            href,
            kind: DataKind::New,
            uri_prefix: self.args.uri_prefix.clone(),
            allow_upload: true,
            allow_delete: self.args.allow_delete && readwrite,
            auth: self.args.auth.has_users(),
            user,
            editable: true,
        };
        self.render_edit_page(&edit_data, head_only, res)
    }

    fn render_edit_page(&self, data: &EditData, head_only: bool, res: &mut Response) -> Result<()> {
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
        let index_data = STANDARD.encode(serde_json::to_string(data)?);
        let output = self
            .render_html(&self.html)
            .replace("__INDEX_DATA__", &index_data);
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        res.headers_mut()
            .typed_insert(CacheControl::new().with_no_cache());
        if head_only {
            return Ok(());
        }
        *res.body_mut() = body_full(output);
        Ok(())
    }

    async fn handle_hash_file(
        &self,
        path: &Path,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        let output = sha256_file(path).await?;
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        if !head_only {
            *res.body_mut() = body_full(output);
        }
        Ok(())
    }

    async fn handle_tokengen(
        &self,
        relative_path: &str,
        user: Option<String>,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        let user = match user {
            Some(user) => user,
            None => {
                self.auth_reject(res, false)?;
                return Ok(());
            }
        };
        let output =
            self.args
                .auth
                .generate_token(relative_path, &user, self.args.set.token_expiration)?;
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        if !head_only {
            *res.body_mut() = body_full(output);
        }
        Ok(())
    }

    async fn handle_propfind_dir(
        &self,
        path: &Path,
        headers: &HeaderMap<HeaderValue>,
        user: Option<String>,
        access_paths: GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let depth: u32 = match headers.get("depth") {
            // RFC 4918 9.1: refusing infinite depth with DAV:propfind-finite-depth
            // lets clients fall back to walking the tree with Depth: 1.
            Some(v) if v.as_bytes().eq_ignore_ascii_case(b"infinity") => {
                *res.status_mut() = StatusCode::FORBIDDEN;
                res.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("application/xml; charset=utf-8"),
                );
                *res.body_mut() = body_full(
                    r#"<?xml version="1.0" encoding="utf-8" ?>
<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>"#,
                );
                return Ok(());
            }
            Some(v) => match v.to_str().ok().and_then(|v| v.parse().ok()) {
                Some(0) => 0,
                Some(1) => 1,
                _ => {
                    DufsErrorCode::InvalidDepth.respond(res);
                    return Ok(());
                }
            },
            None => 1,
        };
        let mut paths = match self.to_pathitem(path, &self.args.serve_path).await? {
            Some(v) => vec![v],
            None => vec![],
        };
        if depth == 1 {
            match self
                .list_dir(path, &self.args.serve_path, &access_paths, user.as_deref())
                .await
            {
                Ok(child) => paths.extend(child),
                Err(_) => {
                    DufsErrorCode::InternalError.respond(res);
                    return Ok(());
                }
            }
        }
        let output = paths
            .iter()
            .map(|v| v.to_dav_xml(self.args.uri_prefix.as_str()))
            .fold(String::new(), |mut acc, v| {
                acc.push_str(&v);
                acc
            });
        res_multistatus(res, &output);
        Ok(())
    }

    async fn handle_propfind_file(&self, path: &Path, res: &mut Response) -> Result<()> {
        if let Some(pathitem) = self.to_pathitem(path, &self.args.serve_path).await? {
            res_multistatus(res, &pathitem.to_dav_xml(self.args.uri_prefix.as_str()));
        } else {
            status_not_found(res);
        }
        Ok(())
    }

    async fn handle_mkcol(&self, path: &Path, res: &mut Response) -> Result<()> {
        if fs::symlink_metadata(path).await.is_ok() {
            DufsErrorCode::AlreadyExists.respond(res);
            return Ok(());
        }
        if has_unusable_ancestor(path).await {
            DufsErrorCode::Conflict.respond(res);
            return Ok(());
        }
        match fs::create_dir_all(path).await {
            Ok(()) => {
                *res.status_mut() = StatusCode::CREATED;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if fs::symlink_metadata(path).await.is_ok() {
                    DufsErrorCode::AlreadyExists.respond(res);
                } else {
                    DufsErrorCode::Conflict.respond(res);
                }
            }
            Err(err) => return Err(err.into()),
        }
        Ok(())
    }

    async fn handle_copy(
        &self,
        path: &Path,
        req: &HeadRequest,
        user: Option<&str>,
        res: &mut Response,
    ) -> Result<()> {
        let dest = match self.extract_dest(req, path, user, res).await {
            Some(dest) => dest,
            None => {
                return Ok(());
            }
        };

        let meta = fs::symlink_metadata(path).await?;
        if meta.is_dir() {
            DufsErrorCode::IsADirectory.respond(res);
            return Ok(());
        }

        let Some(overwrite) = parse_overwrite(req.headers()) else {
            DufsErrorCode::InvalidOverwrite.respond(res);
            return Ok(());
        };
        if overwrite && (same_entry(path, &dest.path).await || same_target(path, &dest.path).await)
        {
            DufsErrorCode::Forbidden
                .respond_with(res, "Forbidden: source and destination are the same");
            return Ok(());
        }
        let src_meta = match fs::metadata(path).await {
            Ok(meta) => meta,
            Err(_) => {
                status_not_found(res);
                return Ok(());
            }
        };
        if src_meta.is_dir() {
            DufsErrorCode::IsADirectory.respond(res);
            return Ok(());
        }
        if self
            .guard_root_contained(&dest.path, RootGuardMode::Target)
            .await
        {
            DufsErrorCode::InvalidDestination.respond(res);
            return Ok(());
        }
        if !overwrite && fs::symlink_metadata(&dest.path).await.is_ok() {
            DufsErrorCode::DestinationExists.respond(res);
            return Ok(());
        }
        // Writing through a directory (including a symlink to one) fails with
        // EISDIR inside fs::copy. Report it as an invalid destination instead
        // of a server error.
        if overwrite
            && fs::metadata(&dest.path)
                .await
                .map(|meta| meta.is_dir())
                .unwrap_or(false)
        {
            DufsErrorCode::InvalidDestination.respond(res);
            return Ok(());
        }
        ensure_path_parent(&dest.path).await?;

        let result = if self.args.allow_delete && overwrite {
            fs::copy(path, &dest.path).await.map(|_| ())
        } else {
            copy_new_file(path, &dest.path).await
        };
        match result {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if overwrite {
                    DufsErrorCode::DeleteDisabled.respond(res);
                } else {
                    DufsErrorCode::DestinationExists.respond(res);
                }
                return Ok(());
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::IsADirectory | io::ErrorKind::NotADirectory
                ) =>
            {
                if fs::metadata(path)
                    .await
                    .map(|meta| meta.is_dir())
                    .unwrap_or(false)
                {
                    DufsErrorCode::IsADirectory.respond(res);
                } else {
                    DufsErrorCode::InvalidDestination.respond(res);
                }
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        }

        status_no_content(res);
        Ok(())
    }

    async fn handle_move(
        &self,
        path: &Path,
        req: &HeadRequest,
        user: Option<&str>,
        res: &mut Response,
    ) -> Result<()> {
        let dest = match self.extract_dest(req, path, user, res).await {
            Some(dest) => dest,
            None => {
                return Ok(());
            }
        };

        // A relative symlink resolves against its own parent directory, so moving
        // it to a different parent changes what it points at without changing the
        // request path. The target check below would catch the new target, but
        // refusing the move as well closes the race between that check and the
        // following filesystem operation. Renaming a symlink within the same
        // parent preserves its target, but moving a directory that contains a
        // symlink can still expose the link under a new path while another
        // request is being authorized, so those moves are refused as well.
        if self.args.auth.has_rules()
            && contains_symlink(path).await
            && (path.parent() != dest.path.parent() || !is_symlink_path(path).await)
        {
            DufsErrorCode::Forbidden.respond_with(
                res,
                "Forbidden: cannot move symlinks when access rules are enabled",
            );
            return Ok(());
        }

        if self
            .guard_root_contained(&dest.path, RootGuardMode::FinalSymlinkEntry)
            .await
        {
            DufsErrorCode::InvalidDestination.respond(res);
            return Ok(());
        }

        let Some(overwrite) = parse_overwrite(req.headers()) else {
            DufsErrorCode::InvalidOverwrite.respond(res);
            return Ok(());
        };
        let dest_meta = if dest.case_rename {
            None
        } else {
            fs::symlink_metadata(&dest.path).await.ok()
        };
        if dest_meta.is_some() && !overwrite {
            // Report whether the destination should be treated as a
            // directory container, following a directory symlink even
            // though overwrite/type checks operate on the link entry.
            let dest_is_dir = fs::metadata(&dest.path)
                .await
                .map(|meta| meta.is_dir())
                .unwrap_or(false);
            let dest_entry_is_dir = dest_meta.as_ref().is_some_and(|meta| meta.is_dir());
            DufsErrorCode::DestinationExists.respond(res);
            res.headers_mut().insert(
                DESTINATION_IS_DIR_HEADER,
                HeaderValue::from_static(if dest_is_dir { "true" } else { "false" }),
            );
            res.headers_mut().insert(
                DESTINATION_ENTRY_IS_DIR_HEADER,
                HeaderValue::from_static(if dest_entry_is_dir { "true" } else { "false" }),
            );
            return Ok(());
        }
        if !dest.case_rename && same_entry(path, &dest.path).await {
            DufsErrorCode::Forbidden
                .respond_with(res, "Forbidden: source and destination are the same");
            return Ok(());
        }
        if !dest.case_rename && symlink_targets_entry(path, &dest.path).await {
            DufsErrorCode::Forbidden.respond_with(
                res,
                "Forbidden: destination is the target of the source symlink",
            );
            return Ok(());
        }
        let src_is_dir = fs::symlink_metadata(path)
            .await
            .map(|meta| meta.is_dir())
            .unwrap_or(false);
        // A case-only rename resolves to the same directory entry as the
        // source, so its contents belong to the source rather than to an
        // existing destination being overwritten.
        if let Some(dest_meta) = &dest_meta {
            if src_is_dir != dest_meta.is_dir() {
                DufsErrorCode::InvalidDestination.respond(res);
                return Ok(());
            }
        }
        // Renaming a directory into itself fails with EINVAL after creating
        // any missing destination parents. Reject it before touching the
        // filesystem so a bad destination leaves the source tree unchanged.
        // Boundary: bind mounts/firmlinks and concurrent local symlink changes
        // are not covered by path checks (see SECURITY.md). `create_dir_all`
        // also still precedes `rename` for other destinations, so an unrelated
        // failure (EXDEV, EACCES) can leave empty parents behind, without
        // partially moving the source or overwriting any file.
        if src_is_dir && !dest.case_rename && dest_parent_in_dir(&dest.path, path).await {
            DufsErrorCode::Conflict
                .respond_with(res, "Conflict: destination is inside the source directory");
            return Ok(());
        }

        ensure_path_parent(&dest.path).await?;

        // A relative symlink's text resolves against its new parent after a
        // move; if that makes it loop back to an existing regular-file
        // destination, overwrite destroys the file. Missing or symlink
        // destinations are intentionally allowed.
        if !dest.case_rename && symlink_move_would_loop(path, &dest.path).await {
            DufsErrorCode::Forbidden.respond_with(
                res,
                "Forbidden: destination would make the source symlink point to itself",
            );
            return Ok(());
        }

        match fs::rename(path, &dest.path).await {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => {
                DufsErrorCode::Conflict
                    .respond_with(res, "Conflict: destination directory is not empty");
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                DufsErrorCode::Conflict.respond(res);
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::InvalidInput => {
                DufsErrorCode::Conflict.respond_with(res, "Conflict: invalid destination");
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        }

        status_no_content(res);
        Ok(())
    }

    async fn handle_lock(&self, req_path: &str, auth: bool, res: &mut Response) -> Result<()> {
        let token = if auth {
            format!("opaquelocktoken:{}", Uuid::new_v4())
        } else {
            Timestamp::now().as_second().to_string()
        };

        res.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        res.headers_mut()
            .insert("lock-token", format!("<{token}>").parse()?);

        *res.body_mut() = body_full(format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>
<D:locktoken><D:href>{token}</D:href></D:locktoken>
<D:lockroot><D:href>{req_path}</D:href></D:lockroot>
</D:activelock></D:lockdiscovery></D:prop>"#
        ));
        Ok(())
    }

    async fn handle_proppatch(&self, req_path: &str, res: &mut Response) -> Result<()> {
        let output = format!(
            r#"<D:response>
<D:href>{req_path}</D:href>
<D:propstat>
<D:prop>
</D:prop>
<D:status>HTTP/1.1 403 Forbidden</D:status>
</D:propstat>
</D:response>"#
        );
        res_multistatus(res, &output);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_index(
        &self,
        path: &Path,
        mut paths: Vec<PathItem>,
        exist: bool,
        query_params: &HashMap<String, String>,
        head_only: bool,
        user: Option<String>,
        access_paths: GuardedAccess,
        truncation: Option<SearchTruncationReason>,
        res: &mut Response,
    ) -> Result<()> {
        if let Some(reason) = truncation {
            res.headers_mut().insert(
                "x-dufs-search-truncated",
                HeaderValue::from_static(reason.as_str()),
            );
        }
        let sort = query_params
            .get("sort")
            .and_then(|v| v.parse::<SortBy>().ok())
            .unwrap_or(self.args.set.sort);
        let order = query_params
            .get("order")
            .and_then(|v| v.parse::<SortOrder>().ok())
            .unwrap_or(self.args.set.order);
        match sort {
            SortBy::Name => paths.sort_by(|v1, v2| v1.sort_by_name(v2)),
            SortBy::Mtime => paths.sort_by(|v1, v2| v1.sort_by_mtime(v2)),
            SortBy::Size => paths.sort_by(|v1, v2| v1.sort_by_size(v2)),
        }
        if order == SortOrder::Desc {
            paths.reverse();
            // keep directories grouped on top, in reverse order within the group
            paths.sort_by_key(|v| !v.path_type.is_dir());
        }
        if has_query_flag(query_params, "simple") {
            let output = paths
                .into_iter()
                .map(|v| {
                    let displayname = escape_str_pcdata(&v.name);
                    if v.is_dir() {
                        format!("{}/\n", displayname)
                    } else {
                        format!("{}\n", displayname)
                    }
                })
                .collect::<Vec<String>>()
                .join("");
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
            if head_only {
                // HEAD skips listing/search, so the generated output does not
                // represent the GET body. Omit Content-Length instead of
                // advertising a mismatched one.
                return Ok(());
            }
            res.headers_mut()
                .typed_insert(ContentLength(output.len() as u64));
            *res.body_mut() = body_full(output);
            return Ok(());
        }
        let href = format!(
            "/{}",
            normalize_path(path.strip_prefix(&self.args.serve_path)?)
        );
        let readwrite =
            access_paths.perm().readwrite() && self.path_readwrite(path, user.as_deref()).await;
        let data = IndexData {
            kind: DataKind::Index,
            href,
            uri_prefix: self.args.uri_prefix.clone(),
            sort,
            order,
            upload_concurrency: self.args.set.upload_concurrency,
            allow_upload: self.args.allow_upload && readwrite,
            allow_delete: self.args.allow_delete && readwrite,
            allow_search: self.args.allow_search,
            allow_archive: self.args.allow_archive,
            dir_exists: exist,
            auth: self.args.auth.has_users(),
            user,
            paths,
            search_truncated: truncation.map(|_| true),
            search_truncated_reason: truncation,
        };
        let output = if has_query_flag(query_params, "json") {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::APPLICATION_JSON));
            serde_json::to_string_pretty(&data)?
        } else if has_query_flag(query_params, "noscript") {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
            generate_noscript_html(&data)?
        } else {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));

            let index_data = STANDARD.encode(serde_json::to_string(&data)?);
            self.render_html(&self.html)
                .replace("__INDEX_DATA__", &index_data)
        };
        res.headers_mut()
            .typed_insert(CacheControl::new().with_no_cache());
        res.headers_mut().insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        if head_only {
            // HEAD skips listing/search, so the generated output does not
            // represent the GET body. Omit Content-Length instead of
            // advertising a mismatched one.
            return Ok(());
        }
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        *res.body_mut() = body_full(output);
        Ok(())
    }

    fn auth_reject(&self, res: &mut Response, stale: bool) -> Result<()> {
        set_webdav_headers(res);

        www_authenticate(res, &self.args, stale)?;
        *res.status_mut() = StatusCode::UNAUTHORIZED;
        Ok(())
    }

    /// Whether `path` must be rejected because it leaves the served root.
    async fn guard_root_contained(&self, path: &Path, mode: RootGuardMode) -> bool {
        if self.args.external_symlinks {
            return false;
        }
        let root = self.args.serve_path.as_path();
        let Some(rel) = relative_path(root, path) else {
            return true;
        };
        let target = resolve_target_rel(&rel, root).await;
        if is_symlink_path(path).await {
            let check_parent = match mode {
                RootGuardMode::FinalSymlinkEntry => true,
                RootGuardMode::CopyEntry => fs::metadata(path).await.is_err(),
                // A dangling symlink is resolved through its link text, so its
                // current existence must not override an inside-root target.
                RootGuardMode::Target => false,
            };
            if check_parent {
                let parent_target = match rel.rsplit_once('/') {
                    Some((parent, _)) => resolve_target_rel(parent, root).await,
                    None => ResolvedTarget::Inside(String::new()),
                };
                return !matches!(parent_target, ResolvedTarget::Inside(_));
            }
        }
        !matches!(target, ResolvedTarget::Inside(_))
    }

    async fn is_root_contained(&self, path: &Path) -> bool {
        matches!(
            resolve_target(&self.args.serve_path, path).await,
            ResolvedTarget::Inside(_)
        )
    }

    async fn extract_dest(
        &self,
        req: &HeadRequest,
        src: &Path,
        user: Option<&str>,
        res: &mut Response,
    ) -> Option<DestPath> {
        let headers = req.headers();
        let dest_path = match self
            .extract_destination_header(headers)
            .and_then(|dest| self.resolve_path(&dest))
        {
            Some(dest) => dest,
            None => {
                DufsErrorCode::InvalidDestination.respond(res);
                return None;
            }
        };

        let guard = self
            .args
            .auth
            .guard_for(user, &dest_path, req.method(), &self.args.serve_path)
            .await;

        let Some(access_paths) = guard else {
            DufsErrorCode::Forbidden.respond(res);
            return None;
        };
        if req.method().as_str() == "MOVE" && Self::has_restricted_descendant(&access_paths) {
            DufsErrorCode::ReadonlyDescendant.respond(res);
            return None;
        }

        let dest = match self.resolve_fs_path(&dest_path).await {
            FsPathResolution::Found(path) => DestPath {
                path,
                case_rename: false,
            },
            FsPathResolution::Alias if req.method().as_str() == "MOVE" => {
                match self.resolve_case_rename(&dest_path, src).await {
                    Some(path) => DestPath {
                        path,
                        case_rename: true,
                    },
                    None => {
                        DufsErrorCode::Forbidden.respond(res);
                        return None;
                    }
                }
            }
            FsPathResolution::Alias => {
                DufsErrorCode::Forbidden.respond(res);
                return None;
            }
            FsPathResolution::Invalid => {
                DufsErrorCode::InvalidDestination.respond(res);
                return None;
            }
        };

        Some(dest)
    }

    /// Resolve a MOVE destination that names the same directory entry as `src`
    /// in the same directory, differing only by case or Unicode normalization.
    ///
    /// Every parent component must still match an exact directory entry so
    /// this does not reopen alias-based authorization bypasses. The requested
    /// spelling is returned so the rename updates the entry name.
    async fn resolve_case_rename(&self, relative: &str, src: &Path) -> Option<PathBuf> {
        let (parent_relative, name) = match relative.rsplit_once('/') {
            Some((parent, name)) => (parent, name),
            None => ("", relative),
        };
        if name.is_empty() || !is_valid_new_component(name) {
            return None;
        }
        let parent = match self.resolve_fs_path(parent_relative).await {
            FsPathResolution::Found(path) => path,
            _ => return None,
        };
        if src.parent() != Some(parent.as_path()) {
            return None;
        }
        let src_name = src.file_name()?.to_str()?;
        if src_name == name || !names_case_equivalent(src_name, name) {
            return None;
        }
        let candidate = parent.join(name);
        if fs::symlink_metadata(&candidate).await.is_err() {
            return None;
        }
        if !same_entry(src, &candidate).await {
            return None;
        }
        Some(candidate)
    }

    fn extract_destination_header(&self, headers: &HeaderMap<HeaderValue>) -> Option<String> {
        let dest = headers.get("Destination")?.to_str().ok()?;
        let uri: Uri = dest.parse().ok()?;
        Some(uri.path().to_string())
    }

    fn resolve_path(&self, path: &str) -> Option<String> {
        let path = path.trim_matches('/');
        let mut parts = vec![];
        if !path.is_empty() {
            for raw in path.split('/') {
                if raw.is_empty() {
                    continue;
                }
                let segment = decode_uri(raw)?;
                if segment.is_empty()
                    || segment == "."
                    || segment == ".."
                    || segment.contains(['/', '\0'])
                {
                    return None;
                }
                if cfg!(windows) && (segment.contains('\\') || !is_valid_new_component(&segment)) {
                    return None;
                }
                if contains_ntfs_stream_syntax(&segment) {
                    return None;
                }
                parts.push(segment.into_owned());
            }
        }
        let new_path = parts.join("/");
        let path_prefix = self.args.path_prefix.as_str();
        if path_prefix.is_empty() {
            return Some(new_path);
        }
        if new_path == path_prefix {
            return Some(String::new());
        }
        new_path
            .strip_prefix(&format!("{path_prefix}/"))
            .map(|v| v.trim_matches('/').to_string())
    }

    /// Resolve a relative request path against the filesystem by matching each
    /// existing component exactly against its parent directory's entries.
    ///
    /// Operating system path lookup folds case, strips trailing dots/spaces,
    /// expands 8.3 names, interprets `:` streams and normalizes Unicode. Those
    /// aliases must never decide which authorization rule applies. Matching
    /// the real directory entry name first means an alias spelling is rejected
    /// instead of silently resolved. Missing tail components are kept for
    /// creation (upload/MKCOL/MOVE/COPY), after validating that creating such a
    /// name cannot be rewritten into another entry by the platform.
    async fn resolve_fs_path(&self, relative: &str) -> FsPathResolution {
        let mut path = self.args.serve_path.clone();
        if relative.is_empty() {
            return FsPathResolution::Found(path);
        }
        for part in relative.split('/') {
            if part.is_empty() {
                continue;
            }
            let mut exact_name: Option<std::ffi::OsString> = None;
            if let Ok(mut entries) = fs::read_dir(&path).await {
                while let Ok(Some(entry)) = entries.next_entry().await {
                    let name = entry.file_name();
                    if name.as_os_str() == OsStr::new(part) {
                        exact_name = Some(name);
                        break;
                    }
                }
            }
            if let Some(name) = exact_name {
                path.push(name);
                continue;
            }
            if !is_valid_new_component(part) {
                return FsPathResolution::Invalid;
            }
            let candidate = path.join(part);
            if fs::symlink_metadata(&candidate).await.is_ok() {
                return FsPathResolution::Alias;
            }
            path.push(part);
        }
        FsPathResolution::Found(path)
    }

    /// Path components of `path` relative to the served root, used to resolve
    /// auth rules and filesystem aliases of configured names.
    fn relative_parts<'a>(&self, path: &'a Path) -> Vec<&'a str> {
        path.strip_prefix(&self.args.serve_path)
            .unwrap_or(Path::new(""))
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .collect()
    }

    fn set_item_access(&self, item: &mut PathItem, access: EntryAccess) {
        let readwrite = access.perm.readwrite();
        let restricted = item.is_dir() && access.restricted;
        item.allow_upload = self.args.allow_upload && readwrite;
        item.allow_delete = self.args.allow_delete && access.deletable && !restricted;
        item.readonly_descendant = restricted;
    }

    async fn list_dir(
        &self,
        entry_path: &Path,
        base_path: &Path,
        access_paths: &GuardedAccess,
        user: Option<&str>,
    ) -> Result<Vec<PathItem>> {
        let mut paths: Vec<PathItem> = vec![];
        let prefix = self.relative_parts(entry_path);
        if access_paths.perm().indexonly() {
            for name in access_paths.child_names() {
                let entry_path = entry_path.join(name);
                self.add_pathitem(
                    &mut paths,
                    base_path,
                    &entry_path,
                    access_paths,
                    &prefix,
                    user,
                )
                .await;
            }
        } else {
            let mut rd = fs::read_dir(entry_path).await?;
            while let Ok(Some(entry)) = rd.next_entry().await {
                let entry_path = entry.path();
                self.add_pathitem(
                    &mut paths,
                    base_path,
                    &entry_path,
                    access_paths,
                    &prefix,
                    user,
                )
                .await;
            }
        }
        Ok(paths)
    }

    async fn add_pathitem(
        &self,
        paths: &mut Vec<PathItem>,
        base_path: &Path,
        entry_path: &Path,
        access_paths: &GuardedAccess,
        prefix: &[&str],
        user: Option<&str>,
    ) {
        let base_name = get_file_name(entry_path);
        if let Ok(Some(mut item)) = self.to_pathitem(entry_path, base_path).await {
            if is_hidden(&self.args.hidden, base_name, item.is_dir()) {
                return;
            }
            let Some(access) = self
                .entry_access(access_paths, entry_path, base_name, prefix, user)
                .await
            else {
                return;
            };
            // An index-only regular file is only a traversal node for a
            // configured descendant rule; direct requests to it are denied,
            // so do not expose it or its metadata in listings either.
            if access.perm.indexonly() && !item.is_dir() {
                return;
            }
            self.set_item_access(&mut item, access);
            paths.push(item);
        }
    }

    /// Resolve the displayed access of an entry from the request path, then
    /// from its canonical target when the entry is reached through a link.
    ///
    /// Returns `None` when the target is not readable, so listings and search
    /// results hide the same entries.
    async fn entry_access(
        &self,
        access_paths: &GuardedAccess,
        entry_path: &Path,
        entry_name: &str,
        prefix: &[&str],
        user: Option<&str>,
    ) -> Option<EntryAccess> {
        let mut access = access_paths
            .entry_access(entry_name, prefix, Some(&self.args.serve_path))
            .await;
        if self.args.auth.has_rules() && self.path_resolves_elsewhere(entry_path).await {
            // The entry is reached through a link, either as the entry itself
            // or as a parent component. Check the canonical target so a
            // listing cannot expose entries the target rule denies.
            if !self.path_can_access(entry_path, &Method::GET, user).await {
                return None;
            }
            let is_symlink_entry = is_symlink_path(entry_path).await;
            // Display permission follows both the request path and the
            // canonical target, so write controls are not advertised for
            // entries that the target rule makes read-only.
            if access.perm.readwrite() && !self.path_readwrite(entry_path, user).await {
                access.perm = AccessPerm::ReadOnly;
                if !is_symlink_entry {
                    access.deletable = false;
                }
            }
            // Removing a final symlink only unlinks the entry itself, so its
            // deletion follows the link path rather than the target's write
            // permission; stricter rules below the link path still apply.
            if is_symlink_entry {
                access.deletable = access.deletable
                    && self
                        .path_can_access(entry_path, &Method::DELETE, user)
                        .await;
            }
            // Recursive delete follows the target subtree as well, so a
            // read-only rule below the target blocks it even when the request
            // path has no such rule. A symlink entry itself is not blocked by
            // its target subtree, though stricter rules under the link's own
            // request path still apply.
            if access.perm.readwrite()
                && !access.restricted
                && !is_symlink_entry
                && self
                    .args
                    .auth
                    .target_has_restricted_descendant(
                        user,
                        &self.relative_parts(entry_path).join("/"),
                        &self.args.serve_path,
                    )
                    .await
            {
                access.restricted = true;
            }
        }
        Some(access)
    }

    /// Whether `path` does not name its canonical target directly, for example
    /// because it is a symbolic link or a parent component is one.
    ///
    /// Dangling links do not canonicalize and are reported as aliases so the
    /// authorization check still runs for them.
    async fn path_resolves_elsewhere(&self, path: &Path) -> bool {
        match fs::canonicalize(path).await {
            Ok(canonical) => canonical != path,
            Err(_) => true,
        }
    }

    /// Whether `user` may perform `method` on `path`, accounting for the
    /// canonical target of any symbolic link on the way.
    async fn path_can_access(&self, path: &Path, method: &Method, user: Option<&str>) -> bool {
        let rel_path = self.relative_parts(path).join("/");
        self.args
            .auth
            .can_access(user, &rel_path, method, &self.args.serve_path)
            .await
    }

    /// Whether `path` grants write permission, including its canonical target.
    async fn path_readwrite(&self, path: &Path, user: Option<&str>) -> bool {
        self.path_can_access(path, &Method::PUT, user).await
    }

    async fn to_pathitem<P: AsRef<Path>>(&self, path: P, base_path: P) -> Result<Option<PathItem>> {
        let path = path.as_ref();
        // Fetch the target metadata only for links, in the same blocking task.
        let entry = path.to_path_buf();
        let (meta, is_symlink) = tokio::task::spawn_blocking(move || {
            let meta = entry.symlink_metadata()?;
            if meta.is_symlink() {
                entry.metadata().map(|target| (target, true))
            } else {
                Ok((meta, false))
            }
        })
        .await??;
        if !self.args.external_symlinks && is_symlink && !self.is_root_contained(path).await {
            return Ok(None);
        }
        let is_dir = meta.is_dir();
        let is_file = meta.is_file();
        if !is_dir && !is_file {
            return Ok(None);
        }
        let path_type = match (is_symlink, is_dir) {
            (true, true) => PathType::SymlinkDir,
            (false, true) => PathType::Dir,
            (true, false) => PathType::SymlinkFile,
            (false, false) => PathType::File,
        };
        let mtime = match meta.modified().ok().or_else(|| meta.created().ok()) {
            Some(v) => to_timestamp(&v),
            None => 0,
        };
        let size = match path_type {
            PathType::Dir | PathType::SymlinkDir => {
                let mut count = 0;
                let mut entries = tokio::fs::read_dir(&path).await?;
                while let Some(entry) = entries.next_entry().await? {
                    let entry_path = entry.path();
                    let base_name = get_file_name(&entry_path);
                    let file_type = entry.file_type().await.ok();
                    let is_dir = file_type.as_ref().is_some_and(|v| v.is_dir());
                    let is_skipped = file_type
                        .as_ref()
                        .is_some_and(|v| !v.is_dir() && !v.is_file() && !v.is_symlink());
                    if is_skipped || is_hidden(&self.args.hidden, base_name, is_dir) {
                        continue;
                    }
                    count += 1;
                    if count >= MAX_SUBPATHS_COUNT {
                        break;
                    }
                }
                count
            }
            PathType::File | PathType::SymlinkFile => meta.len(),
        };
        let etag = match path_type {
            PathType::File | PathType::SymlinkFile => etag_from_metadata(&meta),
            PathType::Dir | PathType::SymlinkDir => None,
        };
        let rel_path = path.strip_prefix(base_path)?;
        if rel_path.to_str().is_none() {
            return Ok(None);
        }
        let name = normalize_path(rel_path);
        Ok(Some(PathItem {
            path_type,
            name,
            mtime,
            size,
            etag,
            allow_upload: false,
            allow_delete: false,
            readonly_descendant: false,
        }))
    }
}

#[derive(Debug, Serialize, PartialEq)]
pub enum DataKind {
    Index,
    Edit,
    View,
    New,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SearchTruncationReason {
    MaxResults,
    MaxEntries,
    Timeout,
}

impl SearchTruncationReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MaxResults => "max_results",
            Self::MaxEntries => "max_entries",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct IndexData {
    pub href: String,
    pub kind: DataKind,
    pub uri_prefix: String,
    pub sort: SortBy,
    pub order: SortOrder,
    pub upload_concurrency: usize,
    pub allow_upload: bool,
    pub allow_delete: bool,
    pub allow_search: bool,
    pub allow_archive: bool,
    pub dir_exists: bool,
    pub auth: bool,
    pub user: Option<String>,
    pub paths: Vec<PathItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_truncated_reason: Option<SearchTruncationReason>,
}

#[derive(Debug, Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub struct PathItem {
    pub path_type: PathType,
    pub name: String,
    pub mtime: u64,
    pub size: u64,
    pub etag: Option<String>,
    pub allow_upload: bool,
    pub allow_delete: bool,
    pub readonly_descendant: bool,
}

impl PathItem {
    pub fn is_dir(&self) -> bool {
        self.path_type == PathType::Dir || self.path_type == PathType::SymlinkDir
    }

    pub fn to_dav_xml(&self, prefix: &str) -> String {
        let mtime = Timestamp::from_millisecond(self.mtime as i64)
            .ok()
            .and_then(|v| DateTimePrinter::new().timestamp_to_rfc9110_string(&v).ok())
            .unwrap_or_default();
        let mut href = encode_uri(&format!("{}{}", prefix, self.name));
        if self.is_dir() && !href.ends_with('/') {
            href.push('/');
        }
        let displayname = escape_str_pcdata(self.base_name());
        let etag = self
            .etag
            .as_deref()
            .map(|etag| format!("<D:getetag>{}</D:getetag>\n", escape_str_pcdata(etag)))
            .unwrap_or_default();
        match self.path_type {
            PathType::Dir | PathType::SymlinkDir => format!(
                r#"<D:response>
<D:href>{href}</D:href>
<D:propstat>
<D:prop>
<D:displayname>{displayname}</D:displayname>
<D:getlastmodified>{mtime}</D:getlastmodified>
<D:resourcetype><D:collection/></D:resourcetype>
</D:prop>
<D:status>HTTP/1.1 200 OK</D:status>
</D:propstat>
</D:response>"#
            ),
            PathType::File | PathType::SymlinkFile => format!(
                r#"<D:response>
<D:href>{href}</D:href>
<D:propstat>
<D:prop>
<D:displayname>{displayname}</D:displayname>
{etag}<D:getcontentlength>{}</D:getcontentlength>
<D:getlastmodified>{mtime}</D:getlastmodified>
<D:resourcetype></D:resourcetype>
</D:prop>
<D:status>HTTP/1.1 200 OK</D:status>
</D:propstat>
</D:response>"#,
                self.size
            ),
        }
    }

    pub fn base_name(&self) -> &str {
        self.name.split('/').next_back().unwrap_or_default()
    }

    pub fn sort_by_name(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => {
                alphanumeric_sort::compare_str(self.name.to_lowercase(), other.name.to_lowercase())
            }
            v => v,
        }
    }

    pub fn sort_by_mtime(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => self.mtime.cmp(&other.mtime),
            v => v,
        }
    }

    pub fn sort_by_size(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => self.size.cmp(&other.size),
            v => v,
        }
    }
}

#[derive(Debug, Serialize, Clone, Copy, Eq, PartialEq)]
pub enum PathType {
    Dir,
    SymlinkDir,
    File,
    SymlinkFile,
}

impl PathType {
    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Dir | Self::SymlinkDir)
    }
}

impl Ord for PathType {
    fn cmp(&self, other: &Self) -> Ordering {
        let to_value = |t: &Self| -> u8 {
            if matches!(t, Self::Dir | Self::SymlinkDir) {
                0
            } else {
                1
            }
        };
        to_value(self).cmp(&to_value(other))
    }
}
impl PartialOrd for PathType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Serialize)]
struct EditData {
    href: String,
    kind: DataKind,
    uri_prefix: String,
    allow_upload: bool,
    allow_delete: bool,
    auth: bool,
    user: Option<String>,
    editable: bool,
}

fn to_timestamp(time: &SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Build an ETag from file metadata without reading the file contents.
/// Nanosecond mtime and, on Unix, device/inode reduce collisions between files.
fn etag_from_metadata(meta: &Metadata) -> Option<String> {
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

fn normalize_path<P: AsRef<Path>>(path: P) -> String {
    let path = path.as_ref().to_str().unwrap_or_default();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

async fn ensure_path_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if fs::symlink_metadata(parent).await.is_err() {
            fs::create_dir_all(&parent).await?;
        }
    }
    Ok(())
}

/// Parse the WebDAV `Overwrite` header (RFC 4918 section 10.6). The `T`/`F`
/// literals are case-insensitive; any other value is rejected rather than
/// treated as an implicit overwrite.
fn parse_overwrite(headers: &HeaderMap) -> Option<bool> {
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
async fn contains_symlink(path: &Path) -> bool {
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

fn add_cors(res: &mut Response) {
    // A wildcard origin cannot be combined with credentialed requests, so the
    // credentials header is deliberately omitted. dufs authenticates with
    // Basic/Digest rather than cookies, and CORS stays as permissive as
    // possible for every other request.
    res.headers_mut()
        .typed_insert(AccessControlAllowOrigin::ANY);
    res.headers_mut().insert(
        "Access-Control-Allow-Methods",
        HeaderValue::from_static("*"),
    );
    res.headers_mut().insert(
        "Access-Control-Allow-Headers",
        HeaderValue::from_static("Authorization,*"),
    );
    res.headers_mut().insert(
        "Access-Control-Expose-Headers",
        HeaderValue::from_static("*"),
    );
}

fn res_multistatus(res: &mut Response, content: &str) {
    *res.status_mut() = StatusCode::MULTI_STATUS;
    res.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    *res.body_mut() = body_full(format!(
        r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:">
{content}
</D:multistatus>"#,
    ));
}

async fn copy_new_file(src: &Path, dest: &Path) -> std::io::Result<()> {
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

async fn zip_dir<W: AsyncWrite + Unpin>(
    writer: &mut W,
    dir: &Path,
    access_paths: GuardedAccess,
    hidden: &[String],
    compression: CompressionLevel,
    follow_symlinks: bool,
    serve_path: PathBuf,
    auth: AccessControl,
    user: Option<String>,
    running: Arc<AtomicBool>,
) -> Result<()> {
    let hidden = Arc::new(hidden.to_vec());
    let entries = stream_dir_entries(
        access_paths,
        running,
        dir.to_path_buf(),
        hidden,
        follow_symlinks,
        serve_path,
        auth,
        user,
        None,
        move |x| {
            // Include both files and directories. Symbolic links are already
            // resolved by `follow_links`, so `file_type` reports the target's
            // type.
            x.path().symlink_metadata().is_ok() && {
                let file_type = x.file_type();
                file_type.is_file() || file_type.is_dir()
            }
        },
    );
    pin_mut!(entries);
    let mut zip = ZipWriter::new(&mut *writer).with_compression_level(compression);
    while let Some(item) = futures_util::StreamExt::next(&mut entries).await {
        let DirEntryStreamItem::Entry(zip_path) = item else {
            break;
        };
        let filename = match zip_path
            .strip_prefix(dir)
            .ok()
            .and_then(|v| v.to_str())
            .map(|v| v.replace(MAIN_SEPARATOR, "/"))
        {
            Some(v) => v,
            None => continue,
        };
        // Follow symlinks so that a symlinked entry records the permissions
        // and modification time of its target.
        let meta = match tokio::fs::metadata(&zip_path).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        if meta.is_dir() {
            let options = EntryOptions::from_path_following(&zip_path).await?;
            zip.add_directory(&filename, &options).await?;
        } else {
            zip.add_file(&filename, &zip_path).await?;
        }
    }
    zip.finish().await?;
    Ok(())
}

#[derive(Default)]
struct CacheHeaders {
    etag: Option<ETag>,
    last_modified: Option<LastModified>,
}

fn extract_cache_headers(meta: &Metadata) -> CacheHeaders {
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
fn insert_file_cache_headers(headers: &mut HeaderMap<HeaderValue>, cache_headers: &CacheHeaders) {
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
enum Precondition {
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
fn evaluate_preconditions(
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
fn check_preconditions(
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
fn check_preconditions_for_meta(
    headers: &HeaderMap<HeaderValue>,
    meta: Option<&Metadata>,
    exists: bool,
    res: &mut Response,
) -> bool {
    let cache_headers = meta.map(extract_cache_headers).unwrap_or_default();
    check_preconditions(headers, exists, &cache_headers, false, res)
}

fn status_not_found(res: &mut Response) {
    *res.status_mut() = StatusCode::NOT_FOUND;
    *res.body_mut() = body_full("Not Found");
}

fn status_no_content(res: &mut Response) {
    *res.status_mut() = StatusCode::NO_CONTENT;
}

fn set_content_disposition(res: &mut Response, inline: bool, filename: &str) -> Result<()> {
    let kind = if inline { "inline" } else { "attachment" };
    let filename: String = filename
        .chars()
        .map(|ch| {
            if ch.is_ascii_control() && ch != '\t' {
                ' '
            } else {
                ch
            }
        })
        .collect();
    let quoted = filename.replace('\\', "\\\\").replace('"', "\\\"");
    let value = if filename.is_ascii() {
        HeaderValue::from_str(&format!("{kind}; filename=\"{quoted}\"",))?
    } else {
        HeaderValue::from_bytes(
            format!(
                "{kind}; filename=\"{quoted}\"; filename*=UTF-8''{}",
                encode_uri(&filename),
            )
            .as_bytes(),
        )?
    };
    res.headers_mut().insert(CONTENT_DISPOSITION, value);
    Ok(())
}

fn is_hidden(hidden: &[String], file_name: &str, is_dir: bool) -> bool {
    hidden.iter().any(|v| {
        if is_dir {
            if let Some(x) = v.strip_suffix('/') {
                return glob(x, file_name);
            }
        }
        glob(v, file_name)
    })
}

fn set_webdav_headers(res: &mut Response) {
    res.headers_mut().insert(
        "Allow",
        HeaderValue::from_static(
            "GET,HEAD,PUT,OPTIONS,DELETE,PATCH,PROPFIND,COPY,MOVE,CHECKAUTH,LOGOUT",
        ),
    );
    res.headers_mut()
        .insert("DAV", HeaderValue::from_static("1, 2, 3"));
}

async fn get_content_type(path: &Path) -> Result<String> {
    let mut buffer: Vec<u8> = vec![];
    fs::File::open(path)
        .await?
        .take(1024)
        .read_to_end(&mut buffer)
        .await?;
    let mime = mime_guess::from_path(path).first();
    let is_text = content_inspector::inspect(&buffer).is_text();
    let content_type = if is_text {
        let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Allow);
        detector.feed(&buffer, buffer.len() < 1024);
        let enc = detector.guess(None, chardetng::Utf8Detection::Allow);
        let charset = format!("; charset={}", enc.name());
        match mime {
            Some(m) => format!("{m}{charset}"),
            None => format!("text/plain{charset}"),
        }
    } else {
        match mime {
            Some(m) => m.to_string(),
            None => "application/octet-stream".into(),
        }
    };
    Ok(content_type)
}

fn parse_upload_offset(headers: &HeaderMap<HeaderValue>, size: u64) -> Result<Option<u64>> {
    let value = match headers.get("x-update-range") {
        Some(v) => v,
        None => return Ok(None),
    };
    let err = || anyhow!("Invalid X-Update-Range Header");
    let value = value.to_str().map_err(|_| err())?;
    if value == "append" {
        return Ok(Some(size));
    }
    if let Some(offset) = parse_explicit_append_offset(value, size) {
        return Ok(Some(offset));
    }
    parse_range(value, size).ok_or_else(err)?;
    // use the first range, which has to be satisfiable itself: `parse_range`
    // skips unsatisfiable ranges, and a later range is not the upload offset
    let first = value.split(',').next().unwrap_or(value);
    let ranges = parse_range(first, size).ok_or_else(err)?;
    let (start, _) = ranges.first().ok_or_else(err)?;
    Ok(Some(*start))
}

/// Parse `bytes=<size>-` or `bytes=<size>-<end>` as an append at EOF.
fn parse_explicit_append_offset(value: &str, size: u64) -> Option<u64> {
    let range = value.strip_prefix("bytes=")?;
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

async fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];

    loop {
        let bytes_read = file.read(&mut buffer).await?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let result = hasher.finalize();
    Ok(hex::encode(result))
}

fn has_query_flag(query_params: &HashMap<String, String>, name: &str) -> bool {
    query_params
        .get(name)
        .map(|v| v.is_empty())
        .unwrap_or_default()
}

#[derive(Debug)]
enum DirEntryStreamItem {
    Entry(PathBuf),
    LimitReached,
}

const DIR_ENTRY_YIELD_INTERVAL: usize = 64;

fn stream_dir_entries<F>(
    access_paths: GuardedAccess,
    running: Arc<AtomicBool>,
    path: PathBuf,
    hidden: Arc<Vec<String>>,
    follow_symlinks: bool,
    serve_path: PathBuf,
    auth: AccessControl,
    user: Option<String>,
    max_entries: Option<usize>,
    include_entry: F,
) -> impl futures_util::Stream<Item = DirEntryStreamItem>
where
    F: Fn(&DirEntry) -> bool,
{
    async_stream::stream! {
        let mut entries_visited = 0usize;
        'walk: for dir in access_paths.entry_paths(&path) {
            let mut it = WalkDir::new(&dir).follow_links(true).into_iter();
            it.next();
            loop {
                if max_entries.is_some_and(|max| entries_visited >= max) {
                    // Check whether there is another entry before reporting the
                    // limit, so a tree that ends exactly at the budget is
                    // considered complete.
                    if it.next().is_some() {
                        yield DirEntryStreamItem::LimitReached;
                        break 'walk;
                    }
                    break;
                }
                let Some(entry) = it.next() else {
                    break;
                };
                entries_visited += 1;
                if entries_visited.is_multiple_of(DIR_ENTRY_YIELD_INTERVAL) {
                    tokio::task::yield_now().await;
                }
                if !running.load(atomic::Ordering::SeqCst) {
                    break 'walk;
                }
                let entry = match entry {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let entry_path = entry.path();
                let base_name = get_file_name(entry_path);
                let is_dir = entry.file_type().is_dir();
                if entry.file_name().to_str().is_none() {
                    if is_dir {
                        it.skip_current_dir();
                    }
                    continue;
                }
                if is_hidden(&hidden, base_name, is_dir) {
                    if is_dir {
                        it.skip_current_dir();
                    }
                    continue;
                }

                if !follow_symlinks
                    && !fs::canonicalize(entry_path)
                        .await
                        .ok()
                        .map(|v| v.starts_with(&serve_path))
                        .unwrap_or_default()
                {
                    // We walked outside the server's root. This could only have
                    // happened if we followed a symlink, and hence we only allow it
                    // if external symlinks are enabled, otherwise we skip this entry.
                    if is_dir {
                        it.skip_current_dir();
                    }
                    continue;
                }

                // Check every entry, not only links: a junction or another
                // filesystem alias may not report as a symlink, and a link below a
                // symlinked directory changes the target of paths that are not
                // links themselves. Without this, an archive or search could read
                // through the alias and bypass path rules.
                if auth.has_rules() {
                    let Some(rel_path) = entry_path
                        .strip_prefix(&serve_path)
                        .ok()
                        .and_then(|v| v.to_str())
                        .map(normalize_path)
                    else {
                        if is_dir {
                            it.skip_current_dir();
                        }
                        continue;
                    };
                    if !auth
                        .can_access(user.as_deref(), &rel_path, &Method::GET, &serve_path)
                        .await
                    {
                        if is_dir {
                            it.skip_current_dir();
                        }
                        continue;
                    }
                }

                if !include_entry(&entry) {
                    continue;
                }
                yield DirEntryStreamItem::Entry(entry_path.to_path_buf());
            }
        }
    }
}
