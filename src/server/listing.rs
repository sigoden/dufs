use super::*;

#[derive(Debug)]
pub(crate) enum DirEntryStreamItem {
    Entry(PathBuf),
    LimitReached,
}

pub(crate) struct DirWalkConfig {
    pub(crate) access_paths: GuardedAccess,
    pub(crate) running: Arc<AtomicBool>,
    pub(crate) path: PathBuf,
    pub(crate) hidden: Arc<HiddenPatterns>,
    pub(crate) follow_symlinks: bool,
    pub(crate) serve_path: PathBuf,
    pub(crate) auth: AccessControl,
    pub(crate) user: Option<String>,
    pub(crate) max_entries: Option<usize>,
}

pub(crate) const DIR_ENTRY_YIELD_INTERVAL: usize = 64;

pub(crate) fn stream_dir_entries<F>(
    config: DirWalkConfig,
    include_entry: F,
) -> impl futures_util::Stream<Item = DirEntryStreamItem>
where
    F: Fn(&DirEntry) -> bool,
{
    let DirWalkConfig {
        access_paths,
        running,
        path,
        hidden,
        follow_symlinks,
        serve_path,
        auth,
        user,
        max_entries,
    } = config;
    async_stream::stream! {
        let mut entries_visited = 0usize;
        'walk: for dir in access_paths.entry_paths(&path) {
            let mut it = WalkDir::new(&dir).follow_links(true).into_iter();
            it.next();
            loop {
                if max_entries.is_some_and(|max| entries_visited >= max) {
                    // Check whether there is another entry before reporting the
                    // limit, so a tree that ends exactly at the budget is
                    // considered complete.
                    if it.next().is_some() {
                        yield DirEntryStreamItem::LimitReached;
                        break 'walk;
                    }
                    break;
                }
                let Some(entry) = it.next() else {
                    break;
                };
                entries_visited += 1;
                if entries_visited.is_multiple_of(DIR_ENTRY_YIELD_INTERVAL) {
                    tokio::task::yield_now().await;
                }
                if !running.load(atomic::Ordering::SeqCst) {
                    break 'walk;
                }
                let Ok(entry) = entry else {
                    continue;
                };
                let entry_path = entry.path();
                let base_name = get_file_name(entry_path);
                let is_dir = entry.file_type().is_dir();
                if entry.file_name().to_str().is_none() {
                    if is_dir {
                        it.skip_current_dir();
                    }
                    continue;
                }
                if hidden.matches(base_name, is_dir) {
                    if is_dir {
                        it.skip_current_dir();
                    }
                    continue;
                }

                if !follow_symlinks
                    && !fs::canonicalize(entry_path)
                        .await
                        .is_ok_and(|v| v.starts_with(&serve_path))
                {
                    // We walked outside the server's root. This could only have
                    // happened if we followed a symlink, and hence we only allow it
                    // if external symlinks are enabled, otherwise we skip this entry.
                    if is_dir {
                        it.skip_current_dir();
                    }
                    continue;
                }

                // Check every entry, not only links: a junction or another
                // filesystem alias may not report as a symlink, and a link below a
                // symlinked directory changes the target of paths that are not
                // links themselves. Without this, an archive or search could read
                // through the alias and bypass path rules.
                if auth.has_rules() {
                    let Some(rel_path) = entry_path
                        .strip_prefix(&serve_path)
                        .ok()
                        .and_then(|v| v.to_str())
                        .map(|path| normalize_path(Path::new(path)))
                    else {
                        if is_dir {
                            it.skip_current_dir();
                        }
                        continue;
                    };
                    if !auth
                        .can_access(user.as_deref(), &rel_path, &Method::GET, &serve_path)
                        .await
                    {
                        if is_dir {
                            it.skip_current_dir();
                        }
                        continue;
                    }
                }

                if !include_entry(&entry) {
                    continue;
                }
                yield DirEntryStreamItem::Entry(entry_path.to_path_buf());
            }
        }
    }
}

struct PreparedPathItem {
    entry_path: PathBuf,
    item: PathItem,
    is_symlink: bool,
    pending_dir_size: bool,
}

fn read_path_meta(path: &Path) -> std::io::Result<(Metadata, bool)> {
    let meta = path.symlink_metadata()?;
    if meta.is_symlink() {
        path.metadata().map(|target| (target, true))
    } else {
        Ok((meta, false))
    }
}

fn count_dir_entries(path: &Path, hidden: &HiddenPatterns) -> std::io::Result<u64> {
    let mut count = 0;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let base_name = entry.file_name();
        let base_name = base_name.to_str().unwrap_or_default();
        let file_type = entry.file_type().ok();
        let is_dir = file_type.as_ref().is_some_and(|v| v.is_dir());
        let is_skipped = file_type
            .as_ref()
            .is_some_and(|v| !v.is_dir() && !v.is_file() && !v.is_symlink());
        if is_skipped || hidden.matches(base_name, is_dir) {
            continue;
        }
        count += 1;
        if count >= MAX_SUBPATHS_COUNT {
            break;
        }
    }
    Ok(count)
}

fn finalize_pathitem(
    path: &Path,
    base_path: &Path,
    meta: &Metadata,
    is_symlink: bool,
    size: u64,
) -> Result<Option<PathItem>> {
    let is_dir = meta.is_dir();
    let is_file = meta.is_file();
    if !is_dir && !is_file {
        return Ok(None);
    }
    let path_type = match (is_symlink, is_dir) {
        (true, true) => PathType::SymlinkDir,
        (false, true) => PathType::Dir,
        (true, false) => PathType::SymlinkFile,
        (false, false) => PathType::File,
    };
    let mtime = match meta.modified().ok().or_else(|| meta.created().ok()) {
        Some(v) => system_time_to_millis(&v),
        None => 0,
    };
    let etag = match path_type {
        PathType::File | PathType::SymlinkFile => etag_from_metadata(meta),
        PathType::Dir | PathType::SymlinkDir => None,
    };
    let rel_path = path.strip_prefix(base_path)?;
    if rel_path.to_str().is_none() {
        return Ok(None);
    }
    let name = normalize_path(rel_path);
    Ok(Some(PathItem {
        path_type,
        name,
        mtime,
        size,
        etag,
        allow_upload: false,
        allow_delete: false,
        readonly_descendant: false,
    }))
}

fn prepare_pathitem_sync(
    entry_path: PathBuf,
    base_path: &Path,
    hidden: &HiddenPatterns,
) -> Result<Option<PreparedPathItem>> {
    let path = entry_path.as_path();
    let (meta, is_symlink) = read_path_meta(path)?;
    let is_dir = meta.is_dir();
    let is_file = meta.is_file();
    if !is_dir && !is_file {
        return Ok(None);
    }
    if hidden.matches(get_file_name(path), is_dir) {
        return Ok(None);
    }
    let pending_dir_size = is_dir && is_symlink;
    let size = if is_dir {
        if pending_dir_size {
            0
        } else {
            count_dir_entries(path, hidden)?
        }
    } else {
        meta.len()
    };
    let Some(item) = finalize_pathitem(path, base_path, &meta, is_symlink, size)? else {
        return Ok(None);
    };
    Ok(Some(PreparedPathItem {
        entry_path,
        item,
        is_symlink,
        pending_dir_size,
    }))
}

fn prepare_paths_sync<I>(
    entry_paths: I,
    base_path: &Path,
    hidden: &HiddenPatterns,
) -> Vec<PreparedPathItem>
where
    I: IntoIterator<Item = PathBuf>,
{
    entry_paths
        .into_iter()
        .filter_map(|entry_path| {
            prepare_pathitem_sync(entry_path, base_path, hidden)
                .ok()
                .flatten()
        })
        .collect()
}

fn list_dir_sync(
    dir: &Path,
    base_path: &Path,
    hidden: &HiddenPatterns,
) -> std::io::Result<Vec<PreparedPathItem>> {
    let mut prepared = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry_path = entry?.path();
        if let Ok(Some(item)) = prepare_pathitem_sync(entry_path, base_path, hidden) {
            prepared.push(item);
        }
    }
    Ok(prepared)
}

impl Server {
    pub(crate) async fn handle_list_dir(
        &self,
        path: &Path,
        exist: bool,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths = vec![];
        if !ctx.head_only() && exist {
            paths = match self
                .list_dir(path, path, &ctx.access_paths, ctx.user())
                .await
            {
                Ok(paths) => paths,
                Err(err) if is_not_found_error(&err) => {
                    status_not_found(res);
                    return Ok(());
                }
                Err(_) => {
                    DufsErrorCode::InternalError.respond(res);
                    return Ok(());
                }
            }
        };
        self.send_index(path, paths, exist, ctx, None, res).await
    }

    pub(crate) async fn handle_search_dir(
        &self,
        path: &Path,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths: Vec<PathItem> = vec![];
        let search = ctx
            .query
            .get("q")
            .ok_or_else(|| anyhow!("invalid q"))?
            .to_lowercase();
        if search.is_empty() {
            return self.handle_list_dir(path, true, ctx, res).await;
        }

        let mut truncation = None;
        if !ctx.head_only() {
            let max_results =
                (self.args.set.search_max_results > 0).then_some(self.args.set.search_max_results);
            let max_entries =
                (self.args.set.search_max_entries > 0).then_some(self.args.set.search_max_entries);
            let timeout =
                (!self.args.set.search_timeout.is_zero()).then_some(self.args.set.search_timeout);
            truncation = if let Some(timeout) = timeout {
                match tokio::time::timeout(
                    timeout,
                    self.collect_search_results(
                        path,
                        &search,
                        ctx,
                        max_results,
                        max_entries,
                        &mut paths,
                    ),
                )
                .await
                {
                    Ok(reason) => reason,
                    Err(_) => Some(SearchTruncationReason::Timeout),
                }
            } else {
                self.collect_search_results(
                    path,
                    &search,
                    ctx,
                    max_results,
                    max_entries,
                    &mut paths,
                )
                .await
            };
        }
        self.send_index(path, paths, true, ctx, truncation, res)
            .await
    }

    pub(crate) async fn collect_search_results(
        &self,
        path: &Path,
        search: &str,
        ctx: &RequestContext<'_>,
        max_results: Option<usize>,
        max_entries: Option<usize>,
        paths: &mut Vec<PathItem>,
    ) -> Option<SearchTruncationReason> {
        let hidden = self.hidden.clone();
        let search = search.to_owned();
        let folded_search = fold_uname(&search);
        let prefix = self.relative_parts(path);
        let entries = stream_dir_entries(
            DirWalkConfig {
                access_paths: ctx.access_paths.clone(),
                running: self.running.clone(),
                path: path.to_path_buf(),
                hidden,
                follow_symlinks: self.args.external_symlinks,
                serve_path: self.args.serve_path.clone(),
                auth: self.args.auth.clone(),
                user: ctx.user.clone(),
                max_entries,
            },
            move |x| {
                let name = get_file_name(x.path());
                name.to_lowercase().contains(&search)
                    // Other spellings of the same text, such as decomposed names from macOS.
                    || (!(name.is_ascii() && search.is_ascii())
                        && fold_uname(name).contains(&folded_search))
            },
        );
        pin_mut!(entries);
        while let Some(item) = futures_util::StreamExt::next(&mut entries).await {
            let search_entry = match item {
                DirEntryStreamItem::Entry(path) => path,
                DirEntryStreamItem::LimitReached => {
                    return Some(SearchTruncationReason::MaxEntries);
                }
            };
            let Ok(Some(mut item)) = self.to_pathitem(search_entry.as_path(), path).await else {
                continue;
            };
            let Some(access) = self
                .entry_access(
                    &ctx.access_paths,
                    &search_entry,
                    &item.name,
                    &prefix,
                    ctx.user(),
                )
                .await
            else {
                continue;
            };
            if access.perm.indexonly() && !item.is_dir() {
                continue;
            }
            self.set_item_access(&mut item, access);
            paths.push(item);
            if max_results.is_some_and(|max| paths.len() >= max) {
                // Stop as soon as the result limit is reached instead of
                // scanning the rest of the tree for another matching entry.
                // This means a search with exactly `max` matches is still
                // conservatively reported as possibly incomplete.
                return Some(SearchTruncationReason::MaxResults);
            }
        }
        None
    }

    pub(crate) fn set_item_access(&self, item: &mut PathItem, access: EntryAccess) {
        let readwrite = access.perm.readwrite();
        let restricted = item.is_dir() && access.restricted;
        item.allow_upload = self.args.allow_upload && readwrite;
        item.allow_delete = self.args.allow_delete && access.deletable && !restricted;
        item.readonly_descendant = restricted;
    }

    pub(crate) async fn list_dir(
        &self,
        entry_path: &Path,
        base_path: &Path,
        access_paths: &GuardedAccess,
        user: Option<&str>,
    ) -> Result<Vec<PathItem>> {
        let prefix = self.relative_parts(entry_path);
        let prepared = if access_paths.perm().indexonly() {
            let entry_paths: Vec<PathBuf> = access_paths
                .child_names()
                .into_iter()
                .map(|name| entry_path.join(name))
                .collect();
            let base_path = base_path.to_path_buf();
            let hidden = self.hidden.clone();
            tokio::task::spawn_blocking(move || {
                prepare_paths_sync(entry_paths, &base_path, &hidden)
            })
            .await?
        } else {
            let dir = entry_path.to_path_buf();
            let base_path = base_path.to_path_buf();
            let hidden = self.hidden.clone();
            tokio::task::spawn_blocking(move || list_dir_sync(&dir, &base_path, &hidden)).await??
        };
        let mut paths: Vec<PathItem> = Vec::with_capacity(prepared.len());
        for mut prepared in prepared {
            let entry_path = prepared.entry_path;
            let base_name = get_file_name(&entry_path);
            if prepared.is_symlink
                && !self.args.external_symlinks
                && !self.is_root_contained(&entry_path).await
            {
                continue;
            }
            if prepared.pending_dir_size {
                let dir_path = entry_path.clone();
                let hidden = self.hidden.clone();
                match tokio::task::spawn_blocking(move || count_dir_entries(&dir_path, &hidden))
                    .await
                {
                    Ok(Ok(size)) => prepared.item.size = size,
                    _ => continue,
                }
            }
            let Some(access) = self
                .entry_access(access_paths, &entry_path, base_name, &prefix, user)
                .await
            else {
                continue;
            };
            // An index-only regular file is only a traversal node for a
            // configured descendant rule; direct requests to it are denied,
            // so do not expose it or its metadata in listings either.
            if access.perm.indexonly() && !prepared.item.is_dir() {
                continue;
            }
            self.set_item_access(&mut prepared.item, access);
            paths.push(prepared.item);
        }
        Ok(paths)
    }

    pub(crate) async fn to_pathitem<P: AsRef<Path>>(
        &self,
        path: P,
        base_path: P,
    ) -> Result<Option<PathItem>> {
        let path = path.as_ref();
        // Fetch the target metadata only for links, in the same blocking task.
        let entry = path.to_path_buf();
        let (meta, is_symlink) =
            tokio::task::spawn_blocking(move || read_path_meta(&entry)).await??;
        if !self.args.external_symlinks && is_symlink && !self.is_root_contained(path).await {
            return Ok(None);
        }
        let is_dir = meta.is_dir();
        let is_file = meta.is_file();
        if !is_dir && !is_file {
            return Ok(None);
        }
        let size = if is_dir {
            let dir_path = path.to_path_buf();
            let hidden = self.hidden.clone();
            tokio::task::spawn_blocking(move || count_dir_entries(&dir_path, &hidden)).await??
        } else {
            meta.len()
        };
        finalize_pathitem(path, base_path.as_ref(), &meta, is_symlink, size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use futures_util::StreamExt;

    #[cfg(unix)]
    fn test_server(root: &Path, external_symlinks: bool) -> Server {
        Server::init(
            Args {
                serve_path: root.to_path_buf(),
                external_symlinks,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap()
    }

    #[test]
    fn count_dir_entries_honors_hidden_special_and_limit() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("a").touch().unwrap();
        dir.child("b").touch().unwrap();
        dir.child("hidden.tmp").touch().unwrap();
        dir.child("hidden").touch().unwrap();
        dir.child("hidden-dir/child").touch().unwrap();
        let hidden = HiddenPatterns::new(&["*.tmp".into(), "hidden-dir/".into()]);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("a", dir.path().join("link")).unwrap();
            assert_eq!(count_dir_entries(dir.path(), &hidden).unwrap(), 4);
        }
        #[cfg(not(unix))]
        assert_eq!(count_dir_entries(dir.path(), &hidden).unwrap(), 3);

        let big = assert_fs::TempDir::new().unwrap();
        for index in 0..MAX_SUBPATHS_COUNT + 5 {
            std::fs::write(big.path().join(format!("f{index:04}")), b"").unwrap();
        }
        assert_eq!(
            count_dir_entries(big.path(), &HiddenPatterns::default()).unwrap(),
            MAX_SUBPATHS_COUNT
        );
    }

    #[test]
    fn prepare_pathitem_skips_hidden_directories_before_counting() {
        let dir = assert_fs::TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("private")).unwrap();
        std::fs::write(dir.path().join("private/child"), b"x").unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let hidden = HiddenPatterns::new(&["private/".into()]);
        assert!(prepare_pathitem_sync(root.join("private"), &root, &hidden)
            .unwrap()
            .is_none());
        let hidden = HiddenPatterns::new(&["other/".into()]);
        assert!(prepare_pathitem_sync(root.join("private"), &root, &hidden)
            .unwrap()
            .is_some());
    }

    #[test]
    fn prepare_pathitem_skips_missing_entries() {
        let dir = assert_fs::TempDir::new().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        assert!(
            prepare_pathitem_sync(root.join("missing"), &root, &HiddenPatterns::default()).is_err()
        );
        std::fs::write(dir.path().join("present.txt"), b"x").unwrap();
        let hidden = HiddenPatterns::default();
        let prepared = prepare_paths_sync(
            vec![root.join("missing"), root.join("present.txt")],
            &root,
            &hidden,
        );
        assert_eq!(prepared.len(), 1);
        assert_eq!(prepared[0].item.name, "present.txt");
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn prepare_pathitem_skips_non_utf8_entries() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let dir = assert_fs::TempDir::new().unwrap();
        let name = OsString::from_vec(vec![b'f', 0xff]);
        std::fs::write(dir.path().join(&name), b"").unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let path = root.join(&name);
        assert!(
            prepare_pathitem_sync(path, &root, &HiddenPatterns::default())
                .unwrap()
                .is_none()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn list_dir_symlink_dirs_count_after_containment_check() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;
        let dir = assert_fs::TempDir::new().unwrap();
        let root = dir.child("root");
        root.child("real/a.txt").write_str("x").unwrap();
        root.child("real/b.txt").write_str("x").unwrap();
        let outside = assert_fs::TempDir::new().unwrap();
        outside.child("secret.txt").write_str("x").unwrap();
        symlink("real", root.path().join("alias")).unwrap();
        symlink(outside.path(), root.path().join("escape")).unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();

        let server = test_server(&root_path, false);
        let access = GuardedAccess::new(AccessPerm::ReadWrite);
        let items = server
            .list_dir(&root_path, &root_path, &access, None)
            .await
            .unwrap();
        let alias = items.iter().find(|item| item.name == "alias").unwrap();
        assert_eq!(alias.path_type, PathType::SymlinkDir);
        assert_eq!(alias.size, 2);
        assert!(!items.iter().any(|item| item.name == "escape"));

        let server = test_server(&root_path, true);
        let items = server
            .list_dir(&root_path, &root_path, &access, None)
            .await
            .unwrap();
        let escape = items.iter().find(|item| item.name == "escape").unwrap();
        assert_eq!(escape.path_type, PathType::SymlinkDir);
        assert_eq!(escape.size, 1);
    }

    #[cfg(unix)]
    async fn collect_walk(root: &Path, follow_symlinks: bool) -> Vec<String> {
        let config = DirWalkConfig {
            access_paths: GuardedAccess::new(AccessPerm::ReadWrite),
            running: Arc::new(AtomicBool::new(true)),
            path: root.to_path_buf(),
            hidden: Arc::new(HiddenPatterns::default()),
            follow_symlinks,
            serve_path: root.to_path_buf(),
            auth: AccessControl::default(),
            user: None,
            max_entries: None,
        };
        let mut stream = std::pin::pin!(stream_dir_entries(config, |_| true));
        let mut entries = Vec::new();
        while let Some(item) = stream.next().await {
            if let DirEntryStreamItem::Entry(path) = item {
                let rel = path.strip_prefix(root).unwrap();
                entries.push(
                    rel.to_string_lossy()
                        .replace(std::path::MAIN_SEPARATOR, "/"),
                );
            }
        }
        entries.sort();
        entries
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stream_dir_entries_only_canonicalizes_symlinked_subtrees() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;
        let dir = assert_fs::TempDir::new().unwrap();
        let root_dir = dir.child("root");
        root_dir.child("real/inside.txt").write_str("x").unwrap();
        root_dir
            .child("nested/deep/file.txt")
            .write_str("x")
            .unwrap();
        let outside = assert_fs::TempDir::new().unwrap();
        outside.child("secret.txt").write_str("x").unwrap();
        symlink("real", root_dir.path().join("alias")).unwrap();
        symlink("real/inside.txt", root_dir.path().join("aliasfile")).unwrap();
        symlink(outside.path(), root_dir.path().join("escape")).unwrap();
        symlink(
            outside.path().join("secret.txt"),
            root_dir.path().join("escapefile"),
        )
        .unwrap();
        symlink(outside.path(), root_dir.path().join("real/escape2")).unwrap();
        let root = std::fs::canonicalize(root_dir.path()).unwrap();

        let mut expected = vec![
            "alias".to_string(),
            "alias/inside.txt".to_string(),
            "aliasfile".to_string(),
            "nested".to_string(),
            "nested/deep".to_string(),
            "nested/deep/file.txt".to_string(),
            "real".to_string(),
            "real/inside.txt".to_string(),
        ];
        expected.sort();
        assert_eq!(collect_walk(&root, false).await, expected);

        let mut expected = vec![
            "alias".to_string(),
            "alias/escape2".to_string(),
            "alias/escape2/secret.txt".to_string(),
            "alias/inside.txt".to_string(),
            "aliasfile".to_string(),
            "escape".to_string(),
            "escape/secret.txt".to_string(),
            "escapefile".to_string(),
            "nested".to_string(),
            "nested/deep".to_string(),
            "nested/deep/file.txt".to_string(),
            "real".to_string(),
            "real/escape2".to_string(),
            "real/escape2/secret.txt".to_string(),
            "real/inside.txt".to_string(),
        ];
        expected.sort();
        assert_eq!(collect_walk(&root, true).await, expected);
    }
}
