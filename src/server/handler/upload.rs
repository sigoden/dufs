use super::*;
use crate::fs::{entry_identity, file_identity, resolve_dangling_symlink_target, EntryIdentity};

const MAX_UPLOAD_OPEN_ATTEMPTS: usize = 4;

impl Server {
    pub(crate) async fn handle_upload(
        &self,
        path: &Path,
        upload_offset: Option<(u64, bool)>,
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
        upload_offset: Option<(u64, bool)>,
        headers: &HeaderMap<HeaderValue>,
        user: Option<&str>,
        body: &mut Option<Incoming>,
        res: &mut Response,
    ) -> Result<()> {
        ensure_path_parent(path).await?;
        // Conditional creates are atomic via create_new. Overwrite PUT and
        // PATCH recheck preconditions on the opened handle, but that recheck is
        // intentionally best-effort: without locking two concurrent writers
        // can both pass it. The server accepts that window rather than
        // serializing uploads or limiting concurrency.
        let (mut file, status, cleanup_path, opened_identity) = match upload_offset {
            None => {
                // RFC 9110 §9.3.4: 201 only when creating a new resource;
                // overwriting an existing representation is 204. Follow
                // symlinks like File::create does so creating the target of a
                // dangling symlink still counts as creating a resource, but
                // defer truncation until after preconditions are rechecked on
                // the opened handle.
                let (mut file, existed, cleanup_path) = if self.args.allow_delete {
                    let mut opened = None;
                    for attempt in 0..MAX_UPLOAD_OPEN_ATTEMPTS {
                        match fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(path)
                            .await
                        {
                            Ok(file) => {
                                opened = Some((file, false, path.to_path_buf()));
                                break;
                            }
                            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                                match fs::OpenOptions::new().write(true).open(path).await {
                                    Ok(file) => {
                                        opened = Some((file, true, path.to_path_buf()));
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
                                                opened = Some((file, false, target));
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
                        Ok(file) => (file, false, path.to_path_buf()),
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
                let opened_identity = file_identity(&file).await;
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
                    if !existed {
                        cleanup_created_empty_upload(
                            &cleanup_path,
                            &file,
                            &meta,
                            opened_identity.as_ref(),
                        )
                        .await;
                    }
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
                    Some(cleanup_path),
                    opened_identity,
                )
            }
            Some((offset, append)) => {
                let Some(file) = self
                    .open_patch_target(path, offset, append, headers, user, res)
                    .await?
                else {
                    return Ok(());
                };
                (file, StatusCode::NO_CONTENT, None, None)
            }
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
            if let Some(cleanup_path) = cleanup_path.as_deref() {
                if size < self.args.set.resumable_upload_min_size {
                    cleanup_failed_upload(cleanup_path, opened_identity).await;
                }
            }
            ret?;
        }

        *res.status_mut() = status;

        Ok(())
    }

    async fn open_patch_target(
        &self,
        path: &Path,
        offset: u64,
        append: bool,
        headers: &HeaderMap<HeaderValue>,
        user: Option<&str>,
        res: &mut Response,
    ) -> Result<Option<fs::File>> {
        let opened = if append {
            fs::OpenOptions::new().append(true).open(path).await
        } else {
            fs::OpenOptions::new().write(true).open(path).await
        };
        let mut file = match opened {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                status_not_found(res);
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        let meta = file.metadata().await?;
        if !append && offset > meta.len() {
            // The planned offset/append mode was captured during routing,
            // before this handle was opened. A concurrent truncate or
            // replacement can still happen between this check and the write,
            // and append mode writes at the current EOF rather than the
            // planned offset. Under the current lock-free design this race
            // cannot be fully solved; this check only rejects stale offsets
            // that are already visible here. For non-append writes, seeking
            // past EOF would also create a sparse hole.
            DufsErrorCode::Conflict.respond(res);
            return Ok(None);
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
            return Ok(None);
        }
        if !append {
            file.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(Some(file))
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
    // Resolve the real target so a failed overwrite through an existing
    // symlink compares and removes the opened target file instead of the
    // symlink entry.
    let target = match fs::canonicalize(path).await {
        Ok(target) => target,
        Err(_) => path.to_path_buf(),
    };
    if entry_identity(&target).await.as_ref() == Some(&opened_identity) {
        let _ = tokio::fs::remove_file(&target).await;
    }
}

async fn cleanup_created_empty_upload(
    path: &Path,
    file: &fs::File,
    initial_meta: &Metadata,
    opened_identity: Option<&EntryIdentity>,
) {
    let Some(opened_identity) = opened_identity else {
        return;
    };
    let Ok(current_meta) = file.metadata().await else {
        return;
    };
    if current_meta.len() != 0 || current_meta.modified().ok() != initial_meta.modified().ok() {
        return;
    }
    if entry_identity(path).await.as_ref() == Some(opened_identity) {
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
    async fn open_patch_target_uses_planned_offset_without_reparsing() {
        use std::io::Write;

        let dir = assert_fs::TempDir::new().unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let path = root.join("upload.bin");
        std::fs::write(&path, b"abcdXXXX").unwrap();
        let server = Server::init(
            Args {
                serve_path: root,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();

        // The request was planned when the file was 4 bytes (`bytes=4-`),
        // but it has since grown to 8 bytes. It must still append at EOF.
        let mut headers = HeaderMap::new();
        headers.insert("x-update-range", HeaderValue::from_static("bytes=4-"));
        let mut res = Response::default();
        let file = server
            .open_patch_target(&path, 4, true, &headers, None, &mut res)
            .await
            .unwrap()
            .unwrap();
        let mut file = file.into_std().await;
        file.write_all(b"ZZ").unwrap();
        drop(file);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "abcdXXXXZZ");

        // A suffix range planned at offset 2 must keep that offset even
        // after the file grew.
        headers.insert("x-update-range", HeaderValue::from_static("bytes=-2"));
        let mut res = Response::default();
        let file = server
            .open_patch_target(&path, 2, false, &headers, None, &mut res)
            .await
            .unwrap()
            .unwrap();
        let mut file = file.into_std().await;
        file.write_all(b"YY").unwrap();
        drop(file);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "abYYXXXXZZ");
    }

    #[tokio::test]
    async fn open_patch_target_rejects_offset_past_shrunk_file() {
        let dir = assert_fs::TempDir::new().unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let path = root.join("upload.bin");
        std::fs::write(&path, b"abc").unwrap();
        let server = Server::init(
            Args {
                serve_path: root,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();

        let mut res = Response::default();
        let file = server
            .open_patch_target(&path, 10, false, &HeaderMap::new(), None, &mut res)
            .await
            .unwrap();
        assert!(file.is_none());
        assert_eq!(res.status(), StatusCode::CONFLICT);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "abc");
    }

    #[tokio::test]
    async fn put_precondition_failure_cleans_created_empty_file() {
        let dir = assert_fs::TempDir::new().unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let path = root.join("upload.txt");
        std::fs::write(&path, b"old").unwrap();
        let server = Server::init(
            Args {
                serve_path: root,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        let old_meta = std::fs::metadata(&path).unwrap();
        let etag = etag_from_metadata(&old_meta).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("if-match", HeaderValue::from_str(&etag).unwrap());
        // Simulate another request deleting the file after the initial
        // precondition check in the router.
        std::fs::remove_file(&path).unwrap();

        let mut body = None;
        let mut res = Response::default();
        server
            .handle_upload(&path, None, &headers, None, &mut body, &mut res)
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PRECONDITION_FAILED);
        assert!(std::fs::symlink_metadata(&path).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cleanup_failed_upload_removes_target_opened_through_symlink() {
        let dir = assert_fs::TempDir::new().unwrap();
        let target = dir.child("target.bin");
        target.write_str("partial").unwrap();
        let link = dir.child("link");
        std::os::unix::fs::symlink("target.bin", link.path()).unwrap();
        let opened = fs::OpenOptions::new()
            .write(true)
            .open(link.path())
            .await
            .unwrap();
        let identity = file_identity(&opened).await;

        cleanup_failed_upload(link.path(), identity).await;
        assert!(std::fs::symlink_metadata(target.path()).is_err());
        assert!(std::fs::symlink_metadata(link.path()).unwrap().is_symlink());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cleanup_failed_upload_removes_created_dangling_target() {
        let dir = assert_fs::TempDir::new().unwrap();
        let target = dir.path().join("target.bin");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("target.bin", &link).unwrap();
        let opened = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .await
            .unwrap();
        let identity = file_identity(&opened).await;

        cleanup_failed_upload(&target, identity).await;
        assert!(std::fs::symlink_metadata(&target).is_err());
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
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
