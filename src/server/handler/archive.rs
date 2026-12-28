use super::*;

pub(crate) struct ZipDirConfig {
    pub(crate) access_paths: GuardedAccess,
    pub(crate) hidden: Vec<String>,
    pub(crate) compression: CompressionLevel,
    pub(crate) follow_symlinks: bool,
    pub(crate) serve_path: PathBuf,
    pub(crate) auth: AccessControl,
    pub(crate) user: Option<String>,
    pub(crate) running: Arc<AtomicBool>,
}

pub(crate) async fn zip_dir<W: AsyncWrite + Unpin>(
    writer: &mut W,
    dir: &Path,
    config: ZipDirConfig,
) -> Result<()> {
    let ZipDirConfig {
        access_paths,
        hidden,
        compression,
        follow_symlinks,
        serve_path,
        auth,
        user,
        running,
    } = config;
    let entries = stream_dir_entries(
        DirWalkConfig {
            access_paths,
            running,
            path: dir.to_path_buf(),
            hidden: Arc::new(hidden),
            follow_symlinks,
            serve_path,
            auth,
            user,
            max_entries: None,
        },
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

impl Server {
    pub(crate) async fn handle_zip_dir(
        &self,
        path: &Path,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let (mut writer, reader) = tokio::io::duplex(BUF_SIZE);
        let filename = try_get_file_name(path)?;
        set_content_disposition(res, false, &format!("{filename}.zip"))?;
        res.headers_mut()
            .insert("content-type", HeaderValue::from_static("application/zip"));
        if ctx.head_only {
            return Ok(());
        }
        let path = path.to_owned();
        let hidden = self.args.hidden.clone();
        let running = self.running.clone();
        let compression = self.args.compress.to_compression();
        let follow_symlinks = self.args.external_symlinks;
        let serve_path = self.args.serve_path.clone();
        let auth = self.args.auth.clone();
        let user = ctx.user.clone();
        let access_paths = ctx.access_paths.clone();
        tokio::spawn(async move {
            let config = ZipDirConfig {
                access_paths,
                hidden,
                compression,
                follow_symlinks,
                serve_path,
                auth,
                user,
                running,
            };
            if let Err(e) = zip_dir(&mut writer, &path, config).await {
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
}
