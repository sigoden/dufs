#![allow(clippy::too_many_arguments)]
use super::*;

#[derive(Debug)]
pub(crate) enum DirEntryStreamItem {
    Entry(PathBuf),
    LimitReached,
}

pub(crate) const DIR_ENTRY_YIELD_INTERVAL: usize = 64;

pub(crate) fn stream_dir_entries<F>(
    access_paths: GuardedAccess,
    running: Arc<AtomicBool>,
    path: PathBuf,
    hidden: Arc<Vec<String>>,
    follow_symlinks: bool,
    serve_path: PathBuf,
    auth: AccessControl,
    user: Option<String>,
    max_entries: Option<usize>,
    include_entry: F,
) -> impl futures_util::Stream<Item = DirEntryStreamItem>
where
    F: Fn(&DirEntry) -> bool,
{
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
                let entry = match entry {
                    Ok(v) => v,
                    Err(_) => continue,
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
                if is_hidden(&hidden, base_name, is_dir) {
                    if is_dir {
                        it.skip_current_dir();
                    }
                    continue;
                }

                if !follow_symlinks
                    && !fs::canonicalize(entry_path)
                        .await
                        .ok()
                        .map(|v| v.starts_with(&serve_path))
                        .unwrap_or_default()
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
                        .map(normalize_path)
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

impl Server {
    pub(crate) async fn handle_ls_dir(
        &self,
        path: &Path,
        exist: bool,
        query_params: &HashMap<String, String>,
        head_only: bool,
        user: Option<String>,
        access_paths: GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths = vec![];
        if !head_only && exist {
            paths = match self
                .list_dir(path, path, &access_paths, user.as_deref())
                .await
            {
                Ok(paths) => paths,
                Err(_) => {
                    DufsErrorCode::InternalError.respond(res);
                    return Ok(());
                }
            }
        };
        self.send_index(
            path,
            paths,
            exist,
            query_params,
            head_only,
            user,
            access_paths,
            None,
            res,
        )
        .await
    }

    pub(crate) async fn handle_search_dir(
        &self,
        path: &Path,
        query_params: &HashMap<String, String>,
        head_only: bool,
        user: Option<String>,
        access_paths: GuardedAccess,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths: Vec<PathItem> = vec![];
        let search = query_params
            .get("q")
            .ok_or_else(|| anyhow!("invalid q"))?
            .to_lowercase();
        if search.is_empty() {
            return self
                .handle_ls_dir(path, true, query_params, head_only, user, access_paths, res)
                .await;
        }

        let mut truncation = None;
        if !head_only {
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
                        user.as_deref(),
                        &access_paths,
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
                    user.as_deref(),
                    &access_paths,
                    max_results,
                    max_entries,
                    &mut paths,
                )
                .await
            };
        }
        self.send_index(
            path,
            paths,
            true,
            query_params,
            head_only,
            user,
            access_paths,
            truncation,
            res,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn collect_search_results(
        &self,
        path: &Path,
        search: &str,
        user: Option<&str>,
        access_paths: &GuardedAccess,
        max_results: Option<usize>,
        max_entries: Option<usize>,
        paths: &mut Vec<PathItem>,
    ) -> Option<SearchTruncationReason> {
        let hidden = Arc::new(self.args.hidden.to_vec());
        let search = search.to_owned();
        let prefix = self.relative_parts(path);
        let entries = stream_dir_entries(
            access_paths.clone(),
            self.running.clone(),
            path.to_path_buf(),
            hidden,
            self.args.external_symlinks,
            self.args.serve_path.clone(),
            self.args.auth.clone(),
            user.map(ToOwned::to_owned),
            max_entries,
            move |x| get_file_name(x.path()).to_lowercase().contains(&search),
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
                .entry_access(access_paths, &search_entry, &item.name, &prefix, user)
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
        let mut paths: Vec<PathItem> = vec![];
        let prefix = self.relative_parts(entry_path);
        if access_paths.perm().indexonly() {
            for name in access_paths.child_names() {
                let entry_path = entry_path.join(name);
                self.add_pathitem(
                    &mut paths,
                    base_path,
                    &entry_path,
                    access_paths,
                    &prefix,
                    user,
                )
                .await;
            }
        } else {
            let mut rd = fs::read_dir(entry_path).await?;
            while let Ok(Some(entry)) = rd.next_entry().await {
                let entry_path = entry.path();
                self.add_pathitem(
                    &mut paths,
                    base_path,
                    &entry_path,
                    access_paths,
                    &prefix,
                    user,
                )
                .await;
            }
        }
        Ok(paths)
    }

    pub(crate) async fn add_pathitem(
        &self,
        paths: &mut Vec<PathItem>,
        base_path: &Path,
        entry_path: &Path,
        access_paths: &GuardedAccess,
        prefix: &[&str],
        user: Option<&str>,
    ) {
        let base_name = get_file_name(entry_path);
        if let Ok(Some(mut item)) = self.to_pathitem(entry_path, base_path).await {
            if is_hidden(&self.args.hidden, base_name, item.is_dir()) {
                return;
            }
            let Some(access) = self
                .entry_access(access_paths, entry_path, base_name, prefix, user)
                .await
            else {
                return;
            };
            // An index-only regular file is only a traversal node for a
            // configured descendant rule; direct requests to it are denied,
            // so do not expose it or its metadata in listings either.
            if access.perm.indexonly() && !item.is_dir() {
                return;
            }
            self.set_item_access(&mut item, access);
            paths.push(item);
        }
    }

    pub(crate) async fn to_pathitem<P: AsRef<Path>>(
        &self,
        path: P,
        base_path: P,
    ) -> Result<Option<PathItem>> {
        let path = path.as_ref();
        // Fetch the target metadata only for links, in the same blocking task.
        let entry = path.to_path_buf();
        let (meta, is_symlink) = tokio::task::spawn_blocking(move || {
            let meta = entry.symlink_metadata()?;
            if meta.is_symlink() {
                entry.metadata().map(|target| (target, true))
            } else {
                Ok((meta, false))
            }
        })
        .await??;
        if !self.args.external_symlinks && is_symlink && !self.is_root_contained(path).await {
            return Ok(None);
        }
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
            Some(v) => to_timestamp(&v),
            None => 0,
        };
        let size = match path_type {
            PathType::Dir | PathType::SymlinkDir => {
                let mut count = 0;
                let mut entries = tokio::fs::read_dir(&path).await?;
                while let Some(entry) = entries.next_entry().await? {
                    let entry_path = entry.path();
                    let base_name = get_file_name(&entry_path);
                    let file_type = entry.file_type().await.ok();
                    let is_dir = file_type.as_ref().is_some_and(|v| v.is_dir());
                    let is_skipped = file_type
                        .as_ref()
                        .is_some_and(|v| !v.is_dir() && !v.is_file() && !v.is_symlink());
                    if is_skipped || is_hidden(&self.args.hidden, base_name, is_dir) {
                        continue;
                    }
                    count += 1;
                    if count >= MAX_SUBPATHS_COUNT {
                        break;
                    }
                }
                count
            }
            PathType::File | PathType::SymlinkFile => meta.len(),
        };
        let etag = match path_type {
            PathType::File | PathType::SymlinkFile => etag_from_metadata(&meta),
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
}
