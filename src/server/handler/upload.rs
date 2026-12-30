use super::*;
use crate::fs::{entry_identity, file_identity, resolve_dangling_symlink_target, EntryIdentity};

const MAX_UPLOAD_OPEN_ATTEMPTS: usize = 4;

impl Server {
    pub(crate) async fn handle_upload(
        &self,
        path: &Path,
        upload_offset: Option<u64>,
        headers: &HeaderMap<HeaderValue>,
        user: Option<&str>,
        body: &mut Option<Incoming>,
        res: &mut Response,
    ) -> Result<()> {
        let result = self
            .handle_upload_inner(path, upload_offset, headers, user, body, res)
            .await;
        if result.is_err() {
            // Preserve the previous connection handling: an upload that fails
            // inside the handler has already taken responsibility for the
            // request body, so the connection must not be reused.
            body.take();
        }
        result
    }

    async fn handle_upload_inner(
        &self,
        path: &Path,
        upload_offset: Option<u64>,
        headers: &HeaderMap<HeaderValue>,
        user: Option<&str>,
        body: &mut Option<Incoming>,
        res: &mut Response,
    ) -> Result<()> {
        ensure_path_parent(path).await?;
        let (mut file, status) = match upload_offset {
            None => {
                // RFC 9110 §9.3.4: 201 only when creating a new resource;
                // overwriting an existing representation is 204. Follow
                // symlinks like File::create does so creating the target of a
                // dangling symlink still counts as creating a resource, but
                // defer truncation until after preconditions are rechecked on
                // the opened handle.
                let (mut file, existed) = if self.args.allow_delete {
                    let mut opened = None;
                    for attempt in 0..MAX_UPLOAD_OPEN_ATTEMPTS {
                        match fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(path)
                            .await
                        {
                            Ok(file) => {
                                opened = Some((file, false));
                                break;
                            }
                            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                                match fs::OpenOptions::new().write(true).open(path).await {
                                    Ok(file) => {
                                        opened = Some((file, true));
                                        break;
                                    }
                                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                        let target = {
                                            let path = path.to_path_buf();
                                            tokio::task::spawn_blocking(move || {
                                                resolve_dangling_symlink_target(&path)
                                            })
                                            .await
                                            .ok()
                                            .flatten()
                                        };
                                        let Some(target) = target else {
                                            if attempt + 1 < MAX_UPLOAD_OPEN_ATTEMPTS {
                                                continue;
                                            }
                                            DufsErrorCode::Conflict.respond(res);
                                            return Ok(());
                                        };
                                        match fs::OpenOptions::new()
                                            .write(true)
                                            .create_new(true)
                                            .open(&target)
                                            .await
                                        {
                                            Ok(file) => {
                                                opened = Some((file, false));
                                                break;
                                            }
                                            Err(err)
                                                if err.kind() == io::ErrorKind::AlreadyExists =>
                                            {
                                                if attempt + 1 < MAX_UPLOAD_OPEN_ATTEMPTS {
                                                    continue;
                                                }
                                                DufsErrorCode::Conflict.respond(res);
                                                return Ok(());
                                            }
                                            Err(err) => return Err(err.into()),
                                        }
                                    }
                                    Err(err) => return Err(err.into()),
                                }
                            }
                            Err(err) => return Err(err.into()),
                        }
                    }
                    let Some(opened) = opened else {
                        DufsErrorCode::Conflict.respond(res);
                        return Ok(());
                    };
                    opened
                } else {
                    match fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(path)
                        .await
                    {
                        Ok(file) => (file, false),
                        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                            let meta = fs::metadata(path).await.ok();
                            let exists = meta.is_some();
                            if !self
                                .check_dav_preconditions(
                                    headers,
                                    PreconditionTarget {
                                        meta: meta.as_ref(),
                                        exists,
                                    },
                                    user,
                                    res,
                                )
                                .await
                            {
                                return Ok(());
                            }
                            DufsErrorCode::DeleteDisabled.respond(res);
                            return Ok(());
                        }
                        Err(err) => return Err(err.into()),
                    }
                };
                let meta = file.metadata().await?;
                let condition_meta = existed.then_some(&meta);
                if !self
                    .check_dav_preconditions(
                        headers,
                        PreconditionTarget {
                            meta: condition_meta,
                            exists: existed,
                        },
                        user,
                        res,
                    )
                    .await
                {
                    return Ok(());
                }
                if existed {
                    file.set_len(0).await?;
                    file.seek(SeekFrom::Start(0)).await?;
                }
                (
                    file,
                    if existed {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::CREATED
                    },
                )
            }
            Some(_) => {
                let mut opened = None;
                for attempt in 0..MAX_UPLOAD_OPEN_ATTEMPTS {
                    let mut file = match fs::OpenOptions::new().write(true).open(path).await {
                        Ok(file) => file,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            status_not_found(res);
                            return Ok(());
                        }
                        Err(err) => return Err(err.into()),
                    };
                    let meta = file.metadata().await?;
                    let current_size = meta.len();
                    let offset = match parse_upload_offset(headers, current_size) {
                        Ok(Some(offset)) => offset,
                        Ok(None) => {
                            DufsErrorCode::MissingUploadOffset.respond(res);
                            return Ok(());
                        }
                        Err(err) => {
                            DufsErrorCode::InvalidUploadOffset
                                .respond_with(&mut *res, &err.to_string());
                            return Ok(());
                        }
                    };
                    if offset < current_size && !self.args.allow_delete {
                        DufsErrorCode::DeleteDisabled.respond(res);
                        return Ok(());
                    }
                    if !self
                        .check_dav_preconditions(
                            headers,
                            PreconditionTarget {
                                meta: Some(&meta),
                                exists: true,
                            },
                            user,
                            res,
                        )
                        .await
                    {
                        return Ok(());
                    }
                    if offset == current_size {
                        let append_file = match fs::OpenOptions::new().append(true).open(path).await
                        {
                            Ok(file) => file,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                if attempt + 1 < MAX_UPLOAD_OPEN_ATTEMPTS {
                                    continue;
                                }
                                status_not_found(res);
                                return Ok(());
                            }
                            Err(err) => return Err(err.into()),
                        };
                        let original_id = file_identity(&file).await;
                        let append_id = file_identity(&append_file).await;
                        if let (Some(original_id), Some(append_id)) = (&original_id, &append_id) {
                            if original_id != append_id {
                                if attempt + 1 < MAX_UPLOAD_OPEN_ATTEMPTS {
                                    continue;
                                }
                                DufsErrorCode::Conflict.respond(res);
                                return Ok(());
                            }
                        }
                        opened = Some((append_file, StatusCode::NO_CONTENT));
                    } else {
                        file.seek(SeekFrom::Start(offset)).await?;
                        opened = Some((file, StatusCode::NO_CONTENT));
                    }
                    break;
                }
                let Some(opened) = opened else {
                    DufsErrorCode::Conflict.respond(res);
                    return Ok(());
                };
                opened
            }
        };
        let opened_identity = if upload_offset.is_none() {
            file_identity(&file).await
        } else {
            None
        };
        let body = body
            .take()
            .ok_or_else(|| anyhow!("request body already consumed"))?;
        let stream = IncomingStream::new(body);

        let body_with_io_error = stream.map_err(io::Error::other);
        let body_reader = StreamReader::new(body_with_io_error);

        pin_mut!(body_reader);

        let ret = io::copy(&mut body_reader, &mut file).await;
        let size = file.metadata().await.map_or(0, |v| v.len());
        if ret.is_err() {
            if upload_offset.is_none() && size < self.args.set.resumable_upload_min_size {
                cleanup_failed_upload(path, opened_identity).await;
            }
            ret?;
        }

        *res.status_mut() = status;

        Ok(())
    }

    pub(crate) async fn handle_edit_file(
        &self,
        path: &Path,
        kind: DataKind,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let meta = match fs::metadata(path).await {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                status_not_found(res);
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };
        let href = format!(
            "/{}",
            normalize_path(path.strip_prefix(&self.args.serve_path)?)
        );
        let mut editable = false;
        if meta.is_file() && meta.len() <= self.args.set.edit_max_size {
            let file = match fs::File::open(path).await {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    status_not_found(res);
                    return Ok(());
                }
                Err(err) => return Err(err.into()),
            };
            let mut buffer: Vec<u8> = vec![];
            file.take(1024).read_to_end(&mut buffer).await?;
            editable = content_inspector::inspect(&buffer).is_text();
        }
        let readwrite =
            ctx.access_paths.perm().readwrite() && self.path_readwrite(path, ctx.user()).await;
        let deletable = self
            .path_can_access(path, &Method::DELETE, ctx.user())
            .await;
        let edit_data = EditData {
            href,
            kind,
            uri_prefix: self.args.uri_prefix.clone(),
            allow_upload: self.args.allow_upload && readwrite,
            allow_delete: self.args.allow_delete && deletable,
            auth: self.args.auth.has_users(),
            user: ctx.user.clone(),
            editable,
        };
        self.render_edit_page(&edit_data, ctx.method, res)
    }

    pub(crate) async fn handle_new_file(
        &self,
        path: &Path,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let readwrite =
            ctx.access_paths.perm().readwrite() && self.path_readwrite(path, ctx.user()).await;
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
            user: ctx.user.clone(),
            editable: true,
        };
        self.render_edit_page(&edit_data, ctx.method, res)
    }
}

async fn cleanup_failed_upload(path: &Path, opened_identity: Option<EntryIdentity>) {
    let Some(opened_identity) = opened_identity else {
        return;
    };
    if entry_identity(path).await.as_ref() == Some(&opened_identity) {
        let _ = tokio::fs::remove_file(path).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::prelude::*;

    #[tokio::test]
    async fn cleanup_failed_upload_skips_replaced_file() {
        let dir = assert_fs::TempDir::new().unwrap();
        let file = dir.child("upload.bin");
        file.write_str("partial").unwrap();
        let opened = fs::OpenOptions::new()
            .write(true)
            .open(file.path())
            .await
            .unwrap();
        let identity = file_identity(&opened).await;

        std::fs::remove_file(file.path()).unwrap();
        std::fs::write(file.path(), "replacement").unwrap();
        cleanup_failed_upload(file.path(), identity).await;
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "replacement");
    }

    #[tokio::test]
    async fn cleanup_failed_upload_removes_the_opened_file() {
        let dir = assert_fs::TempDir::new().unwrap();
        let file = dir.child("upload.bin");
        file.write_str("partial").unwrap();
        let opened = fs::OpenOptions::new()
            .write(true)
            .open(file.path())
            .await
            .unwrap();
        let identity = file_identity(&opened).await;

        cleanup_failed_upload(file.path(), identity).await;
        assert!(std::fs::symlink_metadata(file.path()).is_err());
    }
}
