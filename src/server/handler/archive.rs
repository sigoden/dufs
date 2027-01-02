use super::*;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};

pub(crate) struct ZipDirConfig {
    pub(crate) access_paths: GuardedAccess,
    pub(crate) hidden: Arc<HiddenPatterns>,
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
            hidden,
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
            let file_type = x.file_type();
            file_type.is_file() || file_type.is_dir()
        },
    );
    pin_mut!(entries);
    let mut zip = ZipWriter::new(&mut *writer).with_compression_level(compression);
    while let Some(item) = futures_util::StreamExt::next(&mut entries).await {
        let DirEntryStreamItem::Entry(zip_path) = item else {
            break;
        };
        let Some(filename) = zip_path
            .strip_prefix(dir)
            .ok()
            .and_then(|v| v.to_str())
            .map(|v| v.replace(MAIN_SEPARATOR, "/"))
        else {
            continue;
        };
        // Follow symlinks so that a symlinked entry records the permissions
        // and modification time of its target.
        let Ok(meta) = tokio::fs::metadata(&zip_path).await else {
            continue;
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

struct ZipBodyReader {
    inner: tokio::io::DuplexStream,
    error: Arc<Mutex<Option<String>>>,
}

impl ZipBodyReader {
    fn producer_error(&self) -> Option<io::Error> {
        self.error
            .lock()
            .ok()
            .and_then(|error| error.clone())
            .map(io::Error::other)
    }
}

impl AsyncRead for ZipBodyReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() == before => {
                if let Some(err) = this.producer_error() {
                    Poll::Ready(Err(err))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            other => other,
        }
    }
}

fn is_client_disconnect(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|err| {
            matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
            )
        })
    })
}

impl Server {
    pub(crate) async fn handle_zip_dir(
        &self,
        path: &Path,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let (mut writer, reader) = tokio::io::duplex(BUF_SIZE);
        let error_slot = Arc::new(Mutex::new(None));
        let filename = try_get_file_name(path)?;
        set_content_disposition(res, Disposition::Attachment, &format!("{filename}.zip"))?;
        res.headers_mut()
            .insert("content-type", HeaderValue::from_static("application/zip"));
        if ctx.head_only() {
            return Ok(());
        }
        let path = path.to_owned();
        let hidden = self.hidden.clone();
        let running = self.running.clone();
        let compression = self.args.compress.to_compression();
        let follow_symlinks = self.args.external_symlinks;
        let serve_path = self.args.serve_path.clone();
        let auth = self.args.auth.clone();
        let user = ctx.user.clone();
        let access_paths = ctx.access_paths.clone();
        let task_error_slot = error_slot.clone();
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
                let message = e.to_string();
                if let Ok(mut error) = task_error_slot.lock() {
                    *error = Some(message.clone());
                }
                // Closing the write half wakes the response body reader; the
                // stored error turns this into an aborted body instead of a
                // normal EOF.
                drop(writer);
                if !is_client_disconnect(&e) {
                    error!(
                        "Failed to zip {}, {}",
                        sanitize_log_value(&path.display().to_string()),
                        sanitize_log_value(&message)
                    );
                }
            }
        });
        let reader_stream = ReaderStream::with_capacity(
            ZipBodyReader {
                inner: reader,
                error: error_slot,
            },
            BUF_SIZE,
        );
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
