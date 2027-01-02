use super::*;

pub(crate) async fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; BUF_SIZE];

    loop {
        let bytes_read = file.read(&mut buffer).await?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let result = hasher.finalize();
    Ok(hex::encode(result))
}

impl Server {
    pub(crate) async fn handle_file_json(
        &self,
        path: &Path,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let mut pathitem = match self.to_pathitem(path, &self.args.serve_path).await {
            Ok(Some(item)) => item,
            Ok(None) => {
                status_not_found(res);
                return Ok(());
            }
            Err(err) if is_not_found_error(&err) => {
                status_not_found(res);
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let readwrite =
            ctx.access_paths.perm().readwrite() && self.path_readwrite(path, ctx.user()).await;
        let deletable = self
            .path_can_access(path, &Method::DELETE, ctx.user())
            .await;
        self.set_item_access(
            &mut pathitem,
            EntryAccess {
                perm: if readwrite {
                    ctx.access_paths.perm()
                } else {
                    AccessPerm::ReadOnly
                },
                restricted: false,
                deletable,
            },
        );
        let output = serde_json::to_string_pretty(&pathitem)?;
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::APPLICATION_JSON));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        if ctx.head_only() {
            return Ok(());
        }
        *res.body_mut() = body_full(output);
        Ok(())
    }

    pub(crate) async fn handle_send_file(
        &self,
        path: &Path,
        headers: &HeaderMap<HeaderValue>,
        method: &Method,
        res: &mut Response,
    ) -> Result<()> {
        let head_only = is_head_only(method);
        let mut file = match fs::File::open(path).await {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                status_not_found(res);
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };
        let meta = file.metadata().await?;
        let size = meta.len();
        let cache_headers = extract_cache_headers(&meta);
        if !check_preconditions(headers, true, &cache_headers, NotModifiedPolicy::Allow, res) {
            return Ok(());
        }
        insert_file_cache_headers(res.headers_mut(), &cache_headers);

        // RFC 9110 §14.2: range handling is only defined for GET. Ignore Range
        // for HEAD and any other method, returning the ordinary 200 headers.
        let range_value = if *method == Method::GET {
            headers.get(RANGE).and_then(|range| range.to_str().ok())
        } else {
            None
        };
        let use_range = range_value.is_some() && if_range_matches(headers, &cache_headers);

        // RFC 9110 §14.2: a server MAY ignore Range when the selected
        // representation has no content. A zero-length representation has no
        // non-empty byte range to serve and a 206 response cannot express an
        // empty one, so ignore Range and fall through to a 200 response.
        let ranges = if use_range && size != 0 {
            range_value.map(|range| parse_range(range, size))
        } else {
            None
        };

        let content_type = get_content_type(&mut file, path).await?;
        res.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_str(&content_type)?);

        let filename = try_get_file_name(path)?;
        set_content_disposition(res, Disposition::Inline, filename)?;

        match ranges {
            Some(RangeParse::Ranges(ranges)) if ranges.len() == 1 => {
                let (start, end) = ranges[0];
                file.seek(SeekFrom::Start(start)).await?;
                let range_size = end - start + 1;
                *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                let content_range = format!("bytes {start}-{end}/{size}");
                res.headers_mut()
                    .insert(CONTENT_RANGE, content_range.parse()?);
                res.headers_mut()
                    .insert(CONTENT_LENGTH, format!("{range_size}").parse()?);
                if head_only {
                    return Ok(());
                }

                let stream_body = StreamBody::new(
                    LengthLimitedStream::new(file, range_size as usize)
                        .map_ok(Frame::data)
                        .map_err(|err| anyhow!("{err}")),
                );
                *res.body_mut() = stream_body.boxed();
            }
            Some(RangeParse::Ranges(ranges)) => {
                *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                let boundary = Uuid::new_v4();
                let footer = format!("--{boundary}--\r\n");

                // Compute the exact length up front so Content-Length is known
                // before streaming the body.
                let mut content_length = footer.len();
                for (start, end) in &ranges {
                    let range_size = end - start + 1;
                    let part_header = format!(
                        "--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{size}\r\n\r\n",
                    );
                    content_length = content_length
                        .saturating_add(part_header.len())
                        .saturating_add(usize::try_from(range_size).unwrap_or(usize::MAX))
                        .saturating_add(2);
                }

                res.headers_mut().insert(
                    CONTENT_TYPE,
                    format!("multipart/byteranges; boundary={boundary}").parse()?,
                );
                res.headers_mut()
                    .insert(CONTENT_LENGTH, format!("{content_length}").parse()?);
                if head_only {
                    return Ok(());
                }

                // Stream the parts instead of materializing the whole body
                // in memory.
                let stream = async_stream::try_stream! {
                    let mut buffer = bytes::BytesMut::with_capacity(BUF_SIZE);
                    for (start, end) in ranges {
                        file.seek(SeekFrom::Start(start)).await?;
                        let part_header = format!(
                            "--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{size}\r\n\r\n",
                        );
                        yield Bytes::from(part_header);
                        let mut remaining = end - start + 1;
                        while remaining > 0 {
                            let want = remaining.min(BUF_SIZE as u64) as usize;
                            buffer.resize(want, 0);
                            file.read_exact(&mut buffer[..want]).await?;
                            yield buffer.split().freeze();
                            remaining -= want as u64;
                        }
                        yield Bytes::from_static(b"\r\n");
                    }
                    yield Bytes::from(footer);
                };
                let stream_body = StreamBody::new(
                    stream
                        .map_ok(Frame::data)
                        .map_err(|err: io::Error| anyhow::Error::new(err)),
                );
                *res.body_mut() = stream_body.boxed();
            }
            Some(RangeParse::Unsatisfiable) => {
                *res.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                res.headers_mut()
                    .insert(CONTENT_RANGE, format!("bytes */{size}").parse()?);
            }
            None | Some(RangeParse::Ignore) => {
                res.headers_mut()
                    .insert(CONTENT_LENGTH, format!("{size}").parse()?);
                if head_only {
                    return Ok(());
                }

                let reader_stream = ReaderStream::with_capacity(file, BUF_SIZE);
                let stream_body = StreamBody::new(
                    reader_stream
                        .map_ok(Frame::data)
                        .map_err(|err| anyhow!("{err}")),
                );
                *res.body_mut() = stream_body.boxed();
            }
        }
        Ok(())
    }

    pub(crate) async fn handle_hash_file(
        &self,
        path: &Path,
        method: &Method,
        res: &mut Response,
    ) -> Result<()> {
        let head_only = is_head_only(method);
        let output = match sha256_file(path).await {
            Ok(output) => output,
            Err(err) if is_not_found_error(&err) => {
                status_not_found(res);
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        if !head_only {
            *res.body_mut() = body_full(output);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::prelude::*;

    #[tokio::test]
    async fn handle_file_json_maps_missing_entry_to_not_found() {
        let dir = assert_fs::TempDir::new().unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let server = Server::init(
            Args {
                serve_path: root.clone(),
                ..Default::default()
            },
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        let method = Method::GET;
        let query = QueryParams::default();
        let headers = HeaderMap::new();
        let ctx = RequestContext {
            method: &method,
            query: &query,
            headers: &headers,
            user: None,
            access_paths: GuardedAccess::new(AccessPerm::ReadOnly),
            via_token: false,
        };
        let mut res = Response::default();
        server
            .handle_file_json(&root.join("missing"), &ctx, &mut res)
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn sha256_file_reads_across_buffer_boundaries() {
        let dir = assert_fs::TempDir::new().unwrap();
        let file = dir.child("large.bin");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        file.write_binary(&data).unwrap();
        let output = sha256_file(file.path()).await.unwrap();
        // sha256 of bytes (i % 251) for i in 0..200000
        assert_eq!(
            output,
            "e24bc62381f1224fbbb74688663f8f9743b9680b193edd666835e97b06e730eb"
        );
    }
}
