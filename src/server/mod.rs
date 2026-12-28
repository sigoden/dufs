#![allow(clippy::too_many_arguments)]

use crate::auth::{www_authenticate, AccessControl, AccessPerm, EntryAccess, GuardedAccess};
use crate::cli::Args;
use crate::cli::{SortBy, SortOrder};
use crate::error::{DufsErrorCode, DESTINATION_ENTRY_IS_DIR_HEADER, DESTINATION_IS_DIR_HEADER};
use crate::fs::{
    dest_parent_in_dir, has_unusable_ancestor, is_symlink_path, relative_path, resolve_target,
    resolve_target_rel, same_entry, same_target, symlink_move_would_loop, symlink_targets_entry,
    ResolvedTarget,
};
use crate::html::{detect_noscript, generate_noscript_html};
use crate::http::{body_full, drain_or_close_body, IncomingStream, LengthLimitedStream};
use crate::http_logger::sanitize_log_value;
use crate::utils::{
    contains_ntfs_stream_syntax, decode_uri, encode_uri, get_file_name, glob,
    is_valid_new_component, join_within, names_case_equivalent, parse_range, parse_range_strict,
    to_last_modified, try_get_file_name,
};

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
}
