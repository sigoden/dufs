#![allow(clippy::too_many_arguments)]
use super::*;

pub(crate) fn to_timestamp(time: &SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn normalize_path<P: AsRef<Path>>(path: P) -> String {
    let path = path.as_ref().to_str().unwrap_or_default();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

pub(crate) async fn ensure_path_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if fs::symlink_metadata(parent).await.is_err() {
            fs::create_dir_all(&parent).await?;
        }
    }
    Ok(())
}

/// Parse the WebDAV `Overwrite` header (RFC 4918 section 10.6). The `T`/`F`
/// literals are case-insensitive; any other value is rejected rather than
/// treated as an implicit overwrite.
pub(crate) fn parse_overwrite(headers: &HeaderMap) -> Option<bool> {
    let value = match headers.get("overwrite") {
        Some(value) => value.as_bytes(),
        None => return Some(true),
    };
    if value.eq_ignore_ascii_case(b"T") {
        Some(true)
    } else if value.eq_ignore_ascii_case(b"F") {
        Some(false)
    } else {
        None
    }
}

/// Whether `path` is a symlink, or a directory containing one at any depth.
///
/// `MOVE` relocates a link without changing its text, so a relative target can
/// begin resolving somewhere else after the move. This check lets the caller
/// refuse such moves when path authorization is enabled.
pub(crate) async fn contains_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path).await {
        Ok(meta) if meta.is_symlink() => true,
        Ok(meta) if meta.is_dir() => {
            let path = path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                WalkDir::new(path)
                    .follow_links(false)
                    .into_iter()
                    .any(|entry| match entry {
                        Ok(entry) => entry.file_type().is_symlink(),
                        // An unreadable subtree could hide a link; fail closed.
                        Err(_) => true,
                    })
            })
            .await
            // Fail closed if the blocking task cannot run.
            .unwrap_or(true)
        }
        _ => false,
    }
}

pub(crate) async fn copy_new_file(src: &Path, dest: &Path) -> std::io::Result<()> {
    let mut src_file = fs::File::open(src).await?;
    let permissions = src_file.metadata().await?.permissions();
    let mut dest_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .await?;
    if let Err(err) = io::copy(&mut src_file, &mut dest_file).await {
        drop(dest_file);
        let _ = fs::remove_file(dest).await;
        return Err(err);
    }
    drop(dest_file);
    if let Err(err) = fs::set_permissions(dest, permissions).await {
        let _ = fs::remove_file(dest).await;
        return Err(err);
    }
    Ok(())
}

pub(crate) fn is_hidden(hidden: &[String], file_name: &str, is_dir: bool) -> bool {
    hidden.iter().any(|v| {
        if is_dir {
            if let Some(x) = v.strip_suffix('/') {
                return glob(x, file_name);
            }
        }
        glob(v, file_name)
    })
}

pub(crate) fn parse_upload_offset(
    headers: &HeaderMap<HeaderValue>,
    size: u64,
) -> Result<Option<u64>> {
    let value = match headers.get("x-update-range") {
        Some(v) => v,
        None => return Ok(None),
    };
    let err = || anyhow!("Invalid X-Update-Range Header");
    let value = value.to_str().map_err(|_| err())?;
    if value == "append" {
        return Ok(Some(size));
    }
    if let Some(offset) = parse_explicit_append_offset(value, size) {
        return Ok(Some(offset));
    }
    // Unlike GET, reject the whole header if any range is unsatisfiable so an
    // out-of-bounds first range cannot fall through to a later valid range.
    let ranges = parse_range_strict(value, size).ok_or_else(err)?;
    let (start, _) = ranges.first().ok_or_else(err)?;
    Ok(Some(*start))
}

/// Parse `bytes=<size>-` or `bytes=<size>-<end>` as an append at EOF.
pub(crate) fn parse_explicit_append_offset(value: &str, size: u64) -> Option<u64> {
    let range = value.strip_prefix("bytes=")?;
    if range.contains(',') {
        return None;
    }
    let (start, end) = range.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    if start != size {
        return None;
    }
    if !end.is_empty() {
        let end: u64 = end.parse().ok()?;
        if end < start {
            return None;
        }
    }
    Some(size)
}

pub(crate) fn has_query_flag(query_params: &HashMap<String, String>, name: &str) -> bool {
    query_params
        .get(name)
        .map(|v| v.is_empty())
        .unwrap_or_default()
}
