use super::*;

impl Server {
    pub(crate) async fn handle_delete(
        &self,
        path: &Path,
        is_dir: bool,
        res: &mut Response,
    ) -> Result<()> {
        if is_dir {
            fs::remove_dir_all(path).await?;
        } else {
            fs::remove_file(path).await?;
        }

        status_no_content(res);
        Ok(())
    }

    pub(crate) async fn handle_propfind_dir(
        &self,
        path: &Path,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let depth: u32 = match ctx.headers.get("depth") {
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
                .list_dir(path, &self.args.serve_path, &ctx.access_paths, ctx.user())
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

    pub(crate) async fn handle_propfind_file(&self, path: &Path, res: &mut Response) -> Result<()> {
        if let Some(pathitem) = self.to_pathitem(path, &self.args.serve_path).await? {
            res_multistatus(res, &pathitem.to_dav_xml(self.args.uri_prefix.as_str()));
        } else {
            status_not_found(res);
        }
        Ok(())
    }

    pub(crate) async fn handle_mkcol(
        &self,
        path: &Path,
        allow: &HeaderValue,
        res: &mut Response,
    ) -> Result<()> {
        if fs::symlink_metadata(path).await.is_ok() {
            DufsErrorCode::AlreadyExists.respond(res);
            res.headers_mut()
                .insert(ALLOW, allow_without(allow, "MKCOL"));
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
                    res.headers_mut()
                        .insert(ALLOW, allow_without(allow, "MKCOL"));
                } else {
                    DufsErrorCode::Conflict.respond(res);
                }
            }
            Err(err) => return Err(err.into()),
        }
        Ok(())
    }

    pub(crate) async fn handle_copy(
        &self,
        path: &Path,
        req: &HeadRequest,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let Some(dest) = self.extract_dest(req, path, ctx.user(), res).await else {
            return Ok(());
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
        let Ok(src_meta) = fs::metadata(path).await else {
            status_not_found(res);
            return Ok(());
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
        let dest_existed = fs::symlink_metadata(&dest.path).await.is_ok();
        if !overwrite && dest_existed {
            DufsErrorCode::DestinationExists.respond(res);
            return Ok(());
        }
        // Writing through a directory (including a symlink to one) fails with
        // EISDIR inside fs::copy. Report it as an invalid destination instead
        // of a server error.
        if overwrite
            && fs::metadata(&dest.path)
                .await
                .is_ok_and(|meta| meta.is_dir())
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
                if fs::metadata(path).await.is_ok_and(|meta| meta.is_dir()) {
                    DufsErrorCode::IsADirectory.respond(res);
                } else {
                    DufsErrorCode::InvalidDestination.respond(res);
                }
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        }

        // RFC 4918 §9.8.5: 201 when a new destination is created, 204 when an
        // existing destination is overwritten.
        if dest_existed {
            status_no_content(res);
        } else {
            *res.status_mut() = StatusCode::CREATED;
        }
        Ok(())
    }

    pub(crate) async fn handle_move(
        &self,
        path: &Path,
        req: &HeadRequest,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let Some(dest) = self.extract_dest(req, path, ctx.user(), res).await else {
            return Ok(());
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
                .is_ok_and(|meta| meta.is_dir());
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
            .is_ok_and(|meta| meta.is_dir());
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

        // RFC 4918 §9.9.4: 201 when a new destination is created, 204 when an
        // existing destination is overwritten. A case-only rename of the same
        // entry is 204 on both case-sensitive and case-insensitive filesystems.
        let case_only_rename = path.parent() == dest.path.parent()
            && matches!(
                (
                    path.file_name().and_then(OsStr::to_str),
                    dest.path.file_name().and_then(OsStr::to_str),
                ),
                (Some(src), Some(dst)) if src != dst && names_case_equivalent(src, dst)
            );
        if dest.case_rename || dest_meta.is_some() || case_only_rename {
            status_no_content(res);
        } else {
            *res.status_mut() = StatusCode::CREATED;
        }
        Ok(())
    }

    pub(crate) async fn handle_lock(
        &self,
        req_path: &str,
        auth: bool,
        res: &mut Response,
    ) -> Result<()> {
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

    pub(crate) async fn handle_proppatch(&self, req_path: &str, res: &mut Response) -> Result<()> {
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
}
