#![allow(clippy::too_many_arguments)]
use super::*;

impl Server {
    pub(crate) async fn handle_upload(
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

    pub(crate) async fn handle_edit_file(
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

    pub(crate) async fn handle_new_file(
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
}
