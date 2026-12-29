use super::*;

/// Request headers understood by the server, including WebDAV and conditional
/// request headers. `Authorization` must be listed explicitly: the Fetch
/// wildcard does not cover it.
const CORS_ALLOW_HEADERS: &str = "Authorization,Content-Type,Content-Range,Range,If-Match,If-None-Match,If-Modified-Since,If-Unmodified-Since,If-Range,If,Depth,Destination,Overwrite,X-Update-Range";

/// Response headers useful to cross-origin API clients, including WebDAV
/// metadata, error details, and authentication challenges.
const CORS_EXPOSE_HEADERS: &str = "Accept-Ranges,Allow,Content-Disposition,Content-Range,DAV,ETag,Last-Modified,Location,WWW-Authenticate,X-Dufs-Destination-Entry-Is-Dir,X-Dufs-Destination-Is-Dir,X-Dufs-Error-Code,X-Dufs-Search-Truncated";

pub(crate) fn add_cors(res: &mut Response) {
    // A wildcard origin cannot be combined with credentialed requests, so the
    // credentials header is deliberately omitted. dufs authenticates with
    // Basic/Digest rather than cookies; cross-origin API clients should send
    // an Authorization header directly instead of relying on browser-managed
    // credentials with `credentials: "include"`. Explicit header lists avoid
    // the wildcard restrictions that apply to credentialed requests and to
    // the Authorization request header.
    res.headers_mut()
        .typed_insert(AccessControlAllowOrigin::ANY);
    res.headers_mut().insert(
        "Access-Control-Allow-Methods",
        HeaderValue::from_static(ALLOW_METHODS),
    );
    res.headers_mut().insert(
        "Access-Control-Allow-Headers",
        HeaderValue::from_static(CORS_ALLOW_HEADERS),
    );
    res.headers_mut().insert(
        "Access-Control-Expose-Headers",
        HeaderValue::from_static(CORS_EXPOSE_HEADERS),
    );
}

pub(crate) fn res_multistatus(res: &mut Response, content: &str) {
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

pub(crate) fn status_not_found(res: &mut Response) {
    *res.status_mut() = StatusCode::NOT_FOUND;
    res.headers_mut()
        .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
    *res.body_mut() = body_full("Not Found");
}

pub(crate) fn status_no_content(res: &mut Response) {
    *res.status_mut() = StatusCode::NO_CONTENT;
}

pub(crate) fn status_unsupported_media_type(res: &mut Response) {
    *res.status_mut() = StatusCode::UNSUPPORTED_MEDIA_TYPE;
    res.headers_mut()
        .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
    *res.body_mut() = body_full("Unsupported Media Type");
}

pub(crate) fn status_bad_request(res: &mut Response, message: impl Into<String>) {
    *res.status_mut() = StatusCode::BAD_REQUEST;
    res.headers_mut()
        .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
    *res.body_mut() = body_full(message.into());
}

pub(crate) fn status_payload_too_large(res: &mut Response) {
    *res.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
    res.headers_mut()
        .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
    *res.body_mut() = body_full("Request body is too large");
}

pub(crate) fn status_forbidden_message(res: &mut Response, message: impl Into<String>) {
    *res.status_mut() = StatusCode::FORBIDDEN;
    res.headers_mut()
        .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
    *res.body_mut() = body_full(message.into());
}

#[derive(Clone, Copy)]
pub(crate) enum Disposition {
    Inline,
    Attachment,
}

pub(crate) fn set_content_disposition(
    res: &mut Response,
    disposition: Disposition,
    filename: &str,
) -> Result<()> {
    let kind = match disposition {
        Disposition::Inline => "inline",
        Disposition::Attachment => "attachment",
    };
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

/// Full list of methods dufs implements, used when the target's permissions
/// are not known (e.g., 401 responses).
pub(crate) const ALLOW_METHODS: &str =
    "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,PATCH,MKCOL,COPY,PROPPATCH,DELETE,MOVE";

/// Whether a resource is a directory or file, exists as a directory entry,
/// and resolves to an existing target. A dangling symlink exists as an entry
/// but misses as a target.
#[derive(Clone, Copy)]
pub(crate) struct AllowTarget {
    pub(crate) is_dir: bool,
    pub(crate) is_file: bool,
    /// A link entry whose target is a directory. COPY acts on the link entry
    /// and refuses to copy through it, so Allow must not advertise COPY.
    pub(crate) is_symlink_dir: bool,
    pub(crate) entry_miss: bool,
    pub(crate) target_miss: bool,
}

/// Compute the `Allow` header value for a specific resource.
///
/// Reflects server-wide upload/delete flags, the request's access permission,
/// and the target's type and existence.
pub(crate) fn allow_methods(
    perm: AccessPerm,
    allow_upload: bool,
    allow_delete: bool,
    target: AllowTarget,
) -> HeaderValue {
    let AllowTarget {
        is_dir,
        is_file,
        is_symlink_dir,
        entry_miss,
        target_miss,
    } = target;
    let mut methods: Vec<&str> = Vec::new();
    if !is_file || !perm.indexonly() {
        methods.extend(["GET", "HEAD", "PROPFIND"]);
    }
    methods.extend(["OPTIONS", "CHECKAUTH", "LOGOUT"]);
    if perm.readwrite() {
        if allow_upload {
            if !is_dir {
                methods.push("PUT");
            }
            if is_file {
                methods.push("PATCH");
            }
            if entry_miss {
                methods.push("MKCOL");
            }
            if is_file || (is_dir && !is_symlink_dir) {
                methods.push("COPY");
            }
            if !target_miss {
                methods.push("PROPPATCH");
            }
        }
        if allow_delete && !entry_miss {
            methods.push("DELETE");
            if allow_upload {
                methods.push("MOVE");
            }
        }
    }
    HeaderValue::from_str(&methods.join(",")).unwrap()
}

/// Remove one method from a computed `Allow` value (e.g., MKCOL on a 405 for
/// an already existing resource).
pub(crate) fn allow_without(allow: &HeaderValue, excluded: &str) -> HeaderValue {
    let value = allow.to_str().unwrap_or(ALLOW_METHODS);
    let filtered = value
        .split(',')
        .filter(|method| *method != excluded)
        .collect::<Vec<_>>()
        .join(",");
    HeaderValue::from_str(&filtered).unwrap()
}

pub(crate) fn set_webdav_headers(res: &mut Response, allow: Option<HeaderValue>) {
    res.headers_mut().insert(
        "Allow",
        allow.unwrap_or_else(|| HeaderValue::from_static(ALLOW_METHODS)),
    );
    res.headers_mut()
        .insert("DAV", HeaderValue::from_static("1, 3"));
}

const SNIFF_LEN: usize = 1024;

async fn read_sniff_buffer<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<([u8; SNIFF_LEN], usize)> {
    let mut buffer = [0u8; SNIFF_LEN];
    let mut read = 0;
    while read < SNIFF_LEN {
        match reader.read(&mut buffer[read..]).await {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok((buffer, read))
}

/// Sniff the content type of a file and rewind it for streaming.
///
/// Reads at most 1024 bytes from the current position of `file`, then seeks
/// the same handle back to offset 0 on success. Callers must provide a file
/// positioned at offset 0 and may rely on the returned handle starting at
/// offset 0. If reading or seeking fails, an error is returned and the file
/// position is unspecified.
pub(crate) async fn get_content_type(file: &mut fs::File, path: &Path) -> Result<String> {
    let (buffer, read) = read_sniff_buffer(file).await?;
    file.seek(SeekFrom::Start(0)).await?;
    let buffer = &buffer[..read];
    let mime = mime_guess::from_path(path).first();
    let is_text = content_inspector::inspect(buffer).is_text();
    let content_type = if is_text {
        let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Allow);
        detector.feed(buffer, read < SNIFF_LEN);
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

impl Server {
    pub(crate) fn auth_reject(&self, res: &mut Response, stale: bool) -> Result<()> {
        set_webdav_headers(res, None);

        www_authenticate(res, &self.args, stale)?;
        *res.status_mut() = StatusCode::UNAUTHORIZED;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::prelude::*;
    use tokio::io::AsyncReadExt;

    async fn content_type_of(path: &Path) -> String {
        let mut file = fs::File::open(path).await.unwrap();
        get_content_type(&mut file, path).await.unwrap()
    }

    #[test]
    fn allow_methods_reflects_permissions_and_target_state() {
        let file = AllowTarget {
            is_dir: false,
            is_file: true,
            is_symlink_dir: false,
            entry_miss: false,
            target_miss: false,
        };
        let dir = AllowTarget {
            is_dir: true,
            is_file: false,
            is_symlink_dir: false,
            entry_miss: false,
            target_miss: false,
        };
        let symlink_dir = AllowTarget {
            is_dir: true,
            is_file: false,
            is_symlink_dir: true,
            entry_miss: false,
            target_miss: false,
        };
        let missing = AllowTarget {
            is_dir: false,
            is_file: false,
            is_symlink_dir: false,
            entry_miss: true,
            target_miss: true,
        };

        let read = allow_methods(AccessPerm::ReadOnly, true, true, file);
        assert_eq!(read, "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT");

        let delete_only = allow_methods(AccessPerm::ReadWrite, false, true, file);
        assert_eq!(
            delete_only,
            "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,DELETE"
        );

        let upload_only = allow_methods(AccessPerm::ReadWrite, true, false, file);
        assert_eq!(
            upload_only,
            "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,PATCH,COPY,PROPPATCH"
        );

        let full_file = allow_methods(AccessPerm::ReadWrite, true, true, file);
        assert_eq!(
            full_file,
            "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,PATCH,COPY,PROPPATCH,DELETE,MOVE"
        );

        let full_dir = allow_methods(AccessPerm::ReadWrite, true, true, dir);
        assert_eq!(
            full_dir,
            "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,COPY,PROPPATCH,DELETE,MOVE"
        );

        let full_symlink_dir = allow_methods(AccessPerm::ReadWrite, true, true, symlink_dir);
        assert_eq!(
            full_symlink_dir,
            "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PROPPATCH,DELETE,MOVE"
        );

        let full_missing = allow_methods(AccessPerm::ReadWrite, true, true, missing);
        assert_eq!(
            full_missing,
            "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,MKCOL"
        );

        let index_only_file = allow_methods(AccessPerm::IndexOnly, true, true, file);
        assert_eq!(index_only_file, "OPTIONS,CHECKAUTH,LOGOUT");

        let index_only_dir = allow_methods(AccessPerm::IndexOnly, true, true, dir);
        assert_eq!(index_only_dir, "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT");

        let allowed = allow_without(&HeaderValue::from_static(ALLOW_METHODS), "MKCOL");
        assert_eq!(
            allowed,
            "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,PATCH,COPY,PROPPATCH,DELETE,MOVE"
        );
    }

    #[tokio::test]
    async fn get_content_type_sniff_boundaries_and_seek_back() {
        let dir = assert_fs::TempDir::new().unwrap();
        for (name, len) in [
            ("empty.txt", 0),
            ("b1023.txt", 1023),
            ("b1024.txt", 1024),
            ("b1025.txt", 1025),
        ] {
            let path = dir.child(name);
            path.write_binary(&vec![b'a'; len]).unwrap();
            assert_eq!(
                content_type_of(path.path()).await,
                "text/plain; charset=UTF-8",
                "{name}"
            );
            let mut file = fs::File::open(path.path()).await.unwrap();
            let _ = get_content_type(&mut file, path.path()).await.unwrap();
            let mut contents = Vec::new();
            file.read_to_end(&mut contents).await.unwrap();
            assert_eq!(contents.len(), len, "{name} should be rewound to offset 0");
        }
    }

    struct InterruptOnce {
        interrupted: bool,
        data: &'static [u8],
        pos: usize,
    }

    impl tokio::io::AsyncRead for InterruptOnce {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if !self.interrupted {
                self.interrupted = true;
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "interrupted",
                )));
            }
            let remaining = &self.data[self.pos..];
            let len = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..len]);
            self.pos += len;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn read_sniff_buffer_retries_interrupted() {
        let mut reader = InterruptOnce {
            interrupted: false,
            data: b"hello",
            pos: 0,
        };
        let (buffer, read) = read_sniff_buffer(&mut reader).await.unwrap();
        assert_eq!(&buffer[..read], b"hello");
    }

    #[tokio::test]
    async fn get_content_type_detects_binary_and_gbk_after_seek_reset() {
        let dir = assert_fs::TempDir::new().unwrap();
        let binary = dir.child("bin");
        binary
            .write_binary(b"\x7f\x45\x4c\x46\x02\x01\x00\x00")
            .unwrap();
        assert_eq!(
            content_type_of(binary.path()).await,
            "application/octet-stream"
        );
        let gbk = dir.child("gbk.txt");
        gbk.write_binary(b"\xca\xc0\xbd\xe7").unwrap();
        assert_eq!(content_type_of(gbk.path()).await, "text/plain; charset=GBK");
    }
}
