#![allow(clippy::too_many_arguments)]
use super::*;

impl Server {
    pub(crate) async fn handle_render_index(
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

    pub(crate) async fn handle_render_spa(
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

    pub(crate) async fn handle_not_found(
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

    pub(crate) async fn handle_send_error_page(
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

    pub(crate) fn render_html(&self, html: &str) -> String {
        html.replace(
            "__ASSETS_PREFIX__",
            &format!("{}{}", self.args.uri_prefix, self.assets_prefix),
        )
        .replace("__PATH_PREFIX__", &self.args.uri_prefix)
    }

    pub(crate) fn render_edit_page(
        &self,
        data: &EditData,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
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

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_index(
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
}
