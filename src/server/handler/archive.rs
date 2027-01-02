use super::*;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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

const UNEXPECTED_ARCHIVE_ERROR: &str = "archive generation terminated unexpectedly";

fn is_client_disconnect_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

struct ZipTaskWriter {
    inner: tokio::io::DuplexStream,
    error: Arc<Mutex<Option<String>>>,
    completed: bool,
    client_disconnected: bool,
}

impl ZipTaskWriter {
    fn new(inner: tokio::io::DuplexStream, error: Arc<Mutex<Option<String>>>) -> Self {
        Self {
            inner,
            error,
            completed: false,
            client_disconnected: false,
        }
    }

    fn complete(&mut self) {
        self.completed = true;
    }

    fn fail(&mut self, message: String) {
        if let Ok(mut error) = self.error.lock() {
            *error = Some(message);
        }
        self.completed = true;
    }

    fn client_disconnected(&self) -> bool {
        self.client_disconnected
    }

    fn record_write_result<T>(&mut self, result: &Poll<io::Result<T>>) {
        if let Poll::Ready(Err(err)) = result {
            if is_client_disconnect_error(err) {
                self.client_disconnected = true;
            }
        }
    }
}

impl Drop for ZipTaskWriter {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut error) = self.error.lock() {
                if error.is_none() {
                    *error = Some(UNEXPECTED_ARCHIVE_ERROR.to_string());
                }
            }
        }
    }
}

impl AsyncWrite for ZipTaskWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.record_write_result(&result);
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        this.record_write_result(&result);
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.record_write_result(&result);
        result
    }
}

impl Server {
    pub(crate) async fn handle_zip_dir(
        &self,
        path: &Path,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let (writer, reader) = tokio::io::duplex(BUF_SIZE);
        let error_slot = Arc::new(Mutex::new(None));
        let mut writer = ZipTaskWriter::new(writer, error_slot.clone());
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
            match zip_dir(&mut writer, &path, config).await {
                Ok(()) => writer.complete(),
                Err(e) => {
                    let message = e.to_string();
                    let client_disconnected = writer.client_disconnected();
                    writer.fail(message.clone());
                    // Closing the write half wakes the response body reader;
                    // the stored error turns this into an aborted body instead
                    // of a normal EOF.
                    drop(writer);
                    if !client_disconnected {
                        error!(
                            "Failed to zip {}, {}",
                            sanitize_log_value(&path.display().to_string()),
                            sanitize_log_value(&message)
                        );
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn read_body_error(
        reader: tokio::io::DuplexStream,
        error: Arc<Mutex<Option<String>>>,
    ) -> io::Error {
        let mut reader = ZipBodyReader {
            inner: reader,
            error,
        };
        let mut buf = [0u8; 16];
        reader
            .read(&mut buf)
            .await
            .expect_err("body must report the producer error")
    }

    #[tokio::test]
    async fn zip_task_panic_aborts_body() {
        let (writer, reader) = tokio::io::duplex(64);
        let error = Arc::new(Mutex::new(None));
        let mut writer = ZipTaskWriter::new(writer, error.clone());
        let task = tokio::spawn(async move {
            let _ = &mut writer;
            panic!("simulated panic");
        });
        assert!(task.await.expect_err("task should panic").is_panic());
        let err = read_body_error(reader, error).await;
        assert!(err.to_string().contains(UNEXPECTED_ARCHIVE_ERROR));
    }

    #[tokio::test]
    async fn zip_task_cancellation_aborts_body() {
        let (writer, reader) = tokio::io::duplex(64);
        let error = Arc::new(Mutex::new(None));
        let writer = ZipTaskWriter::new(writer, error.clone());
        let task = tokio::spawn(async move {
            let _writer = writer;
            std::future::pending::<()>().await;
        });
        task.abort();
        assert!(task
            .await
            .expect_err("task should be cancelled")
            .is_cancelled());
        let err = read_body_error(reader, error).await;
        assert!(err.to_string().contains(UNEXPECTED_ARCHIVE_ERROR));
    }

    #[tokio::test]
    async fn zip_task_normal_completion_keeps_clean_eof() {
        let (writer, reader) = tokio::io::duplex(64);
        let error = Arc::new(Mutex::new(None));
        let mut writer = ZipTaskWriter::new(writer, error.clone());
        writer.complete();
        drop(writer);
        let mut reader = ZipBodyReader {
            inner: reader,
            error,
        };
        let mut buf = [0u8; 16];
        assert_eq!(reader.read(&mut buf).await.unwrap(), 0);
    }
}
