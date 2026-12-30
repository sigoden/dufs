use super::*;

pub(crate) enum FsPathResolution {
    Found(PathBuf),
    Alias,
    Invalid,
}

pub(crate) struct DestPath {
    pub(crate) path: PathBuf,
    pub(crate) case_rename: bool,
}

/// How a path is checked against the served root when following symlinks.
#[derive(Clone, Copy)]
pub(crate) enum RootGuardMode {
    /// The path's final target must resolve inside the served root.
    Target,
    /// COPY sources: an unresolvable final symlink is still a directory entry
    /// inside its containing directory.
    CopyEntry,
    /// MOVE/DELETE/MKCOL: a final symlink is operated on as an entry
    /// regardless of where it points, so only the containing directory must be
    /// contained.
    FinalSymlinkEntry,
}

fn find_exact_name_checked<I>(entries: I, target: &OsStr) -> Result<Option<std::ffi::OsString>, ()>
where
    I: Iterator<Item = std::io::Result<std::ffi::OsString>>,
{
    for entry in entries {
        let Ok(name) = entry else {
            return Err(());
        };
        if name.as_os_str() == target {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

#[cfg(test)]
fn find_exact_name<I>(entries: I, target: &OsStr) -> Option<std::ffi::OsString>
where
    I: Iterator<Item = std::io::Result<std::ffi::OsString>>,
{
    find_exact_name_checked(entries, target).ok().flatten()
}

#[derive(Debug, PartialEq, Eq)]
enum ExactEntryScan {
    Found(std::ffi::OsString),
    Missing,
    Error,
}

fn scan_exact_entry(dir: &Path, target: &str) -> ExactEntryScan {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return ExactEntryScan::Error,
    };
    match find_exact_name_checked(
        entries
            .into_iter()
            .map(|entry| entry.map(|entry| entry.file_name())),
        OsStr::new(target),
    ) {
        Ok(Some(name)) => ExactEntryScan::Found(name),
        Ok(None) => ExactEntryScan::Missing,
        Err(()) => ExactEntryScan::Error,
    }
}

#[cfg(test)]
fn find_exact_entry(dir: &Path, target: &str) -> Option<std::ffi::OsString> {
    match scan_exact_entry(dir, target) {
        ExactEntryScan::Found(name) => Some(name),
        ExactEntryScan::Missing | ExactEntryScan::Error => None,
    }
}

async fn scan_exact_entry_async(dir: &Path, target: &str) -> ExactEntryScan {
    let lookup_path = dir.to_path_buf();
    let lookup_name = target.to_string();
    tokio::task::spawn_blocking(move || scan_exact_entry(&lookup_path, &lookup_name))
        .await
        .unwrap_or(ExactEntryScan::Error)
}

impl Server {
    /// Whether a recursive write on the guarded path would also affect a path
    /// with a stricter rule.
    ///
    /// Recursive operations must be rejected then: `remove_dir_all` and
    /// `rename` act on the whole subtree, so they would remove or relocate a
    /// child that a direct request to that child is not allowed to touch.
    pub(crate) fn has_restricted_descendant(access_paths: &GuardedAccess) -> bool {
        access_paths.has_stricter_descendant(AccessPerm::ReadWrite)
    }

    /// Whether `path` must be rejected because it leaves the served root.
    pub(crate) async fn guard_root_contained(&self, path: &Path, mode: RootGuardMode) -> bool {
        if self.args.external_symlinks {
            return false;
        }
        let root = self.args.serve_path.as_path();
        let Some(rel) = relative_path(root, path) else {
            return true;
        };
        let target = resolve_target_rel(&rel, root).await;
        if is_symlink_path(path).await {
            let check_parent = match mode {
                RootGuardMode::FinalSymlinkEntry => true,
                RootGuardMode::CopyEntry => fs::metadata(path).await.is_err(),
                // A dangling symlink is resolved through its link text, so its
                // current existence must not override an inside-root target.
                RootGuardMode::Target => false,
            };
            if check_parent {
                let parent_target = match rel.rsplit_once('/') {
                    Some((parent, _)) => resolve_target_rel(parent, root).await,
                    None => ResolvedTarget::Inside(String::new()),
                };
                return !matches!(parent_target, ResolvedTarget::Inside(_));
            }
        }
        !matches!(target, ResolvedTarget::Inside(_))
    }

    pub(crate) async fn is_root_contained(&self, path: &Path) -> bool {
        matches!(
            resolve_target(&self.args.serve_path, path).await,
            ResolvedTarget::Inside(_)
        )
    }

    pub(crate) async fn extract_dest(
        &self,
        req: &HeadRequest,
        src: &Path,
        user: Option<&str>,
        res: &mut Response,
    ) -> Option<DestPath> {
        let headers = req.headers();
        let Some(dest_path) = self
            .extract_destination_header(headers)
            .and_then(|dest| self.resolve_path(&dest))
        else {
            DufsErrorCode::InvalidDestination.respond(res);
            return None;
        };

        let guard = if matches!(req.method().as_str(), "COPY" | "MOVE") {
            // COPY/MOVE overwrite removes an existing destination entry,
            // including a final symlink entry, without touching the link target.
            self.args
                .auth
                .guard_for_entry_replacement(user, &dest_path, req.method(), &self.args.serve_path)
                .await
        } else {
            self.args
                .auth
                .guard_for(user, &dest_path, req.method(), &self.args.serve_path)
                .await
        };

        let Some(access_paths) = guard else {
            DufsErrorCode::Forbidden.respond(res);
            return None;
        };
        if matches!(req.method().as_str(), "MOVE" | "COPY")
            && Self::has_restricted_descendant(&access_paths)
        {
            DufsErrorCode::ReadonlyDescendant.respond(res);
            return None;
        }

        let dest = match self.resolve_fs_path(&dest_path).await {
            FsPathResolution::Found(path) => DestPath {
                path,
                case_rename: false,
            },
            FsPathResolution::Alias if req.method().as_str() == "MOVE" => {
                match self.resolve_case_rename(&dest_path, src).await {
                    Some(path) => DestPath {
                        path,
                        case_rename: true,
                    },
                    None => {
                        DufsErrorCode::Forbidden.respond(res);
                        return None;
                    }
                }
            }
            FsPathResolution::Alias => {
                DufsErrorCode::Forbidden.respond(res);
                return None;
            }
            FsPathResolution::Invalid => {
                DufsErrorCode::InvalidDestination.respond(res);
                return None;
            }
        };

        Some(dest)
    }

    /// Resolve a MOVE destination that names the same directory entry as `src`
    /// in the same directory, differing only by case or Unicode normalization.
    ///
    /// Every parent component must still match an exact directory entry so
    /// this does not reopen alias-based authorization bypasses. The requested
    /// spelling is returned so the rename updates the entry name.
    pub(crate) async fn resolve_case_rename(&self, relative: &str, src: &Path) -> Option<PathBuf> {
        let (parent_relative, name) = relative.rsplit_once('/').unwrap_or(("", relative));
        if name.is_empty() || !is_valid_new_component(name) {
            return None;
        }
        let parent = match self.resolve_fs_path(parent_relative).await {
            FsPathResolution::Found(path) => path,
            _ => return None,
        };
        if src.parent() != Some(parent.as_path()) {
            return None;
        }
        let src_name = src.file_name()?.to_str()?;
        if src_name == name || !names_case_equivalent(src_name, name) {
            return None;
        }
        let candidate = parent.join(name);
        if fs::symlink_metadata(&candidate).await.is_err() {
            return None;
        }
        if !same_entry(src, &candidate).await {
            return None;
        }
        Some(candidate)
    }

    pub(crate) fn extract_destination_header(
        &self,
        headers: &HeaderMap<HeaderValue>,
    ) -> Option<String> {
        let dest = headers.get("Destination")?.to_str().ok()?;
        let uri: Uri = dest.parse().ok()?;
        Some(uri.path().to_string())
    }

    pub(crate) fn resolve_path(&self, path: &str) -> Option<String> {
        let path = path.trim_matches('/');
        let mut parts = vec![];
        if !path.is_empty() {
            for raw in path.split('/') {
                if raw.is_empty() {
                    continue;
                }
                let segment = decode_uri(raw)?;
                if segment.is_empty()
                    || segment == "."
                    || segment == ".."
                    || segment.contains(['/', '\0'])
                {
                    return None;
                }
                if cfg!(windows) && (segment.contains('\\') || !is_valid_new_component(&segment)) {
                    return None;
                }
                if contains_ntfs_stream_syntax(&segment) {
                    return None;
                }
                parts.push(segment.into_owned());
            }
        }
        let new_path = parts.join("/");
        let path_prefix = self.args.path_prefix.as_str();
        if path_prefix.is_empty() {
            return Some(new_path);
        }
        if new_path == path_prefix {
            return Some(String::new());
        }
        new_path
            .strip_prefix(path_prefix)
            .and_then(|v| v.strip_prefix('/'))
            .map(|v| v.trim_matches('/').to_string())
    }

    /// Resolve a relative request path against the filesystem by matching each
    /// existing component exactly against its parent directory's entries.
    ///
    /// Operating system path lookup folds case, strips trailing dots/spaces,
    /// expands 8.3 names, interprets `:` streams and normalizes Unicode. Those
    /// aliases must never decide which authorization rule applies. Matching
    /// the real directory entry name first means an alias spelling is rejected
    /// instead of silently resolved; a path that appears after the first scan
    /// is rechecked so concurrent creation is not mistaken for an alias.
    /// Missing tail components are kept for creation (upload/MKCOL/MOVE/COPY),
    /// after validating that creating such a name cannot be rewritten into
    /// another entry by the platform.
    pub(crate) async fn resolve_fs_path(&self, relative: &str) -> FsPathResolution {
        let mut path = self.args.serve_path.clone();
        if relative.is_empty() {
            return FsPathResolution::Found(path);
        }
        for part in relative.split('/') {
            if part.is_empty() {
                continue;
            }
            // Retry bounded times so transient scan errors or an entry
            // appearing/disappearing between the scan and stat is not
            // mistaken for a filesystem alias.
            const MAX_RECHECKS: usize = 4;
            let mut rechecks = 0;
            loop {
                match scan_exact_entry_async(&path, part).await {
                    ExactEntryScan::Found(name) => {
                        path.push(name);
                        break;
                    }
                    ExactEntryScan::Missing | ExactEntryScan::Error => {}
                }
                if !is_valid_new_component(part) {
                    return FsPathResolution::Invalid;
                }
                let candidate = path.join(part);
                if fs::symlink_metadata(&candidate).await.is_ok() {
                    if rechecks < MAX_RECHECKS {
                        rechecks += 1;
                        continue;
                    }
                    return FsPathResolution::Alias;
                }
                path.push(part);
                break;
            }
        }
        FsPathResolution::Found(path)
    }

    /// Path components of `path` relative to the served root, used to resolve
    /// auth rules and filesystem aliases of configured names.
    pub(crate) fn relative_parts<'a>(&self, path: &'a Path) -> Vec<&'a str> {
        path.strip_prefix(&self.args.serve_path)
            .unwrap_or(Path::new(""))
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .collect()
    }

    /// Resolve the displayed access of an entry from the request path, then
    /// from its canonical target when the entry is reached through a link.
    ///
    /// Returns `None` when the target is not readable, so listings and search
    /// results hide the same entries.
    pub(crate) async fn entry_access(
        &self,
        access_paths: &GuardedAccess,
        entry_path: &Path,
        entry_name: &str,
        prefix: &[&str],
        user: Option<&str>,
    ) -> Option<EntryAccess> {
        let mut access = access_paths
            .entry_access(entry_name, prefix, Some(&self.args.serve_path))
            .await;
        if self.args.auth.has_rules() && self.path_resolves_elsewhere(entry_path).await {
            // The entry is reached through a link, either as the entry itself
            // or as a parent component. Check the canonical target so a
            // listing cannot expose entries the target rule denies.
            if !self.path_can_access(entry_path, &Method::GET, user).await {
                return None;
            }
            let is_symlink_entry = is_symlink_path(entry_path).await;
            // Display permission follows both the request path and the
            // canonical target, so write controls are not advertised for
            // entries that the target rule makes read-only.
            if access.perm.readwrite() && !self.path_readwrite(entry_path, user).await {
                access.perm = AccessPerm::ReadOnly;
                if !is_symlink_entry {
                    access.deletable = false;
                }
            }
            // Removing a final symlink only unlinks the entry itself, so its
            // deletion follows the link path rather than the target's write
            // permission; stricter rules below the link path still apply.
            if is_symlink_entry {
                access.deletable = access.deletable
                    && self
                        .path_can_access(entry_path, &Method::DELETE, user)
                        .await;
            }
            // Recursive delete follows the target subtree as well, so a
            // read-only rule below the target blocks it even when the request
            // path has no such rule. A symlink entry itself is not blocked by
            // its target subtree, though stricter rules under the link's own
            // request path still apply.
            if access.perm.readwrite()
                && !access.restricted
                && !is_symlink_entry
                && self
                    .args
                    .auth
                    .target_has_restricted_descendant(
                        user,
                        &self.relative_parts(entry_path).join("/"),
                        &self.args.serve_path,
                    )
                    .await
            {
                access.restricted = true;
            }
        }
        Some(access)
    }

    /// Whether `path` does not name its canonical target directly, for example
    /// because it is a symbolic link or a parent component is one.
    ///
    /// Dangling links do not canonicalize and are reported as aliases so the
    /// authorization check still runs for them.
    pub(crate) async fn path_resolves_elsewhere(&self, path: &Path) -> bool {
        match fs::canonicalize(path).await {
            Ok(canonical) => canonical != path,
            Err(_) => true,
        }
    }

    /// Whether `user` may perform `method` on `path`, accounting for the
    /// canonical target of any symbolic link on the way.
    pub(crate) async fn path_can_access(
        &self,
        path: &Path,
        method: &Method,
        user: Option<&str>,
    ) -> bool {
        let rel_path = self.relative_parts(path).join("/");
        self.args
            .auth
            .can_access(user, &rel_path, method, &self.args.serve_path)
            .await
    }

    /// Whether `path` grants write permission, including its canonical target.
    pub(crate) async fn path_readwrite(&self, path: &Path, user: Option<&str>) -> bool {
        self.path_can_access(path, &Method::PUT, user).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(root: &Path, path_prefix: &str) -> Server {
        Server::init(
            Args {
                serve_path: root.to_path_buf(),
                path_prefix: path_prefix.to_string(),
                ..Default::default()
            },
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap()
    }

    #[test]
    fn resolve_path_decodes_and_rejects_unsafe_components() {
        let server = server(Path::new("/"), "");
        assert_eq!(server.resolve_path(""), Some(String::new()));
        assert_eq!(server.resolve_path("/"), Some(String::new()));
        assert_eq!(server.resolve_path("//a///b/"), Some("a/b".into()));
        assert_eq!(
            server.resolve_path("/a/hello%20world.txt"),
            Some("a/hello world.txt".into())
        );
        assert_eq!(
            server.resolve_path("%E4%B8%AD%E6%96%87"),
            Some("中文".into())
        );
        assert_eq!(server.resolve_path("a/%2e%2e/b"), None);
        assert_eq!(server.resolve_path("a/../b"), None);
        assert_eq!(server.resolve_path("a/./b"), None);
        assert_eq!(server.resolve_path("a/%2f/b"), None);
        #[cfg(unix)]
        assert_eq!(server.resolve_path("a/%5c/b"), Some("a/\\/b".into()));
        #[cfg(windows)]
        assert_eq!(server.resolve_path("a/%5c/b"), None);
        assert_eq!(server.resolve_path("a/%00/b"), None);
        // Malformed percent escapes are kept literally rather than rejected.
        assert_eq!(server.resolve_path("a/%zz/b"), Some("a/%zz/b".into()));
        assert_eq!(server.resolve_path("a/%/b"), Some("a/%/b".into()));

        if cfg!(windows) {
            assert_eq!(server.resolve_path("a\\b"), None);
            assert_eq!(server.resolve_path("a:b"), None);
            assert_eq!(server.resolve_path("CON"), None);
        } else {
            assert_eq!(server.resolve_path("a:b"), Some("a:b".into()));
        }
    }

    #[test]
    fn resolve_path_strips_configured_prefix() {
        let server = server(Path::new("/"), "files");
        assert_eq!(server.resolve_path("/files"), Some(String::new()));
        assert_eq!(server.resolve_path("/files/"), Some(String::new()));
        assert_eq!(server.resolve_path("/files/a/b"), Some("a/b".into()));
        assert_eq!(server.resolve_path("/files/a%20b"), Some("a b".into()));
        assert_eq!(server.resolve_path("/"), None);
        assert_eq!(server.resolve_path("/other"), None);
        assert_eq!(server.resolve_path("/files2/a"), None);
        assert_eq!(server.resolve_path("/files/../secret"), None);
    }

    #[test]
    fn extract_destination_header_returns_uri_path_only() {
        let server = server(Path::new("/"), "");
        assert_eq!(server.extract_destination_header(&HeaderMap::new()), None);

        let mut headers = HeaderMap::new();
        headers.insert(
            "destination",
            HeaderValue::from_static("http://example.com/files/a%20b?x=1"),
        );
        assert_eq!(
            server.extract_destination_header(&headers),
            Some("/files/a%20b".into())
        );

        headers.insert("destination", HeaderValue::from_static("/relative/path"));
        assert_eq!(
            server.extract_destination_header(&headers),
            Some("/relative/path".into())
        );

        headers.insert("destination", HeaderValue::from_static("not a uri"));
        assert_eq!(server.extract_destination_header(&headers), None);
    }

    #[tokio::test]
    async fn resolve_fs_path_matches_existing_entries_and_validates_missing_tail() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("real.txt").write_str("x").unwrap();
        dir.child("sub/inner.txt").write_str("x").unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let server = server(&root, "");

        assert!(matches!(
            server.resolve_fs_path("").await,
            FsPathResolution::Found(path) if path == root
        ));
        assert!(matches!(
            server.resolve_fs_path("sub/inner.txt").await,
            FsPathResolution::Found(path) if path == root.join("sub/inner.txt")
        ));
        assert!(matches!(
            server.resolve_fs_path("missing/deep/file.txt").await,
            FsPathResolution::Found(path) if path == root.join("missing/deep/file.txt")
        ));
        assert!(matches!(
            server.resolve_fs_path("bad\0name").await,
            FsPathResolution::Invalid
        ));
        assert!(matches!(
            server.resolve_fs_path("..").await,
            FsPathResolution::Invalid
        ));

        let probe = root.join("DufsCaseProbe.tmp");
        std::fs::write(&probe, b"").unwrap();
        let folds_case = root.join("DUFSCASEPROBE.TMP").exists();
        std::fs::remove_file(&probe).unwrap();
        if folds_case {
            assert!(matches!(
                server.resolve_fs_path("REAL.TXT").await,
                FsPathResolution::Alias
            ));
        }
    }

    #[tokio::test]
    async fn guard_root_contained_checks_root_escape_and_external_symlink_setting() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        let root_dir = dir.child("root");
        root_dir.child("sub/file.txt").write_str("x").unwrap();
        let root = tokio::fs::canonicalize(root_dir.path()).await.unwrap();
        let server = server(&root, "");

        assert!(
            !server
                .guard_root_contained(&root, RootGuardMode::Target)
                .await
        );
        assert!(
            !server
                .guard_root_contained(&root.join("sub/file.txt"), RootGuardMode::Target)
                .await
        );
        assert!(
            !server
                .guard_root_contained(&root.join("missing/deep/file.txt"), RootGuardMode::Target)
                .await
        );
        assert!(
            server
                .guard_root_contained(&dir.path().join("outside.txt"), RootGuardMode::Target)
                .await
        );

        let args = Args {
            serve_path: root.clone(),
            external_symlinks: true,
            ..Default::default()
        };
        let external = Server::init(args, Arc::new(AtomicBool::new(true))).unwrap();
        assert!(
            !external
                .guard_root_contained(&dir.path().join("outside.txt"), RootGuardMode::Target)
                .await
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guard_root_contained_applies_mode_rules_to_final_symlink() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        let root_dir = dir.child("root");
        root_dir.child("sub").create_dir_all().unwrap();
        dir.child("outside.txt").write_str("x").unwrap();
        let root = tokio::fs::canonicalize(root_dir.path()).await.unwrap();
        symlink("sub", root.join("inside-dir")).unwrap();
        symlink("inside-dir/missing.txt", root.join("inside-dangling")).unwrap();
        symlink("../outside.txt", root.join("outside-link")).unwrap();
        let server = server(&root, "");

        assert!(
            !server
                .guard_root_contained(&root.join("inside-dir"), RootGuardMode::Target)
                .await
        );
        assert!(
            server
                .guard_root_contained(&root.join("outside-link"), RootGuardMode::Target)
                .await
        );
        // Operating on the final link entry only requires its parent inside root.
        assert!(
            !server
                .guard_root_contained(&root.join("outside-link"), RootGuardMode::FinalSymlinkEntry)
                .await
        );
        assert!(
            !server
                .guard_root_contained(&root.join("inside-dangling"), RootGuardMode::Target)
                .await
        );
        assert!(
            !server
                .guard_root_contained(
                    &root.join("inside-dangling"),
                    RootGuardMode::FinalSymlinkEntry
                )
                .await
        );
        // COPY may read a dangling entry without resolving its target.
        assert!(
            !server
                .guard_root_contained(&root.join("inside-dangling"), RootGuardMode::CopyEntry)
                .await
        );
        assert!(
            server
                .guard_root_contained(&root.join("outside-link"), RootGuardMode::CopyEntry)
                .await
        );
    }

    #[test]
    fn relative_parts_returns_normal_components_below_root() {
        let root = if cfg!(windows) {
            Path::new("C:\\root")
        } else {
            Path::new("/root")
        };
        let server = server(root, "");
        let path = root.join("a").join("b.txt");
        assert_eq!(server.relative_parts(&path), vec!["a", "b.txt"]);
        assert!(server.relative_parts(Path::new("outside")).is_empty());
    }
}

#[cfg(test)]
mod exact_name_tests {
    use super::*;

    #[test]
    fn find_exact_name_stops_at_first_scan_error() {
        let entries = [
            Ok(std::ffi::OsString::from("first")),
            Err(std::io::Error::other("read error")),
            Ok(std::ffi::OsString::from("target")),
        ];
        assert_eq!(
            find_exact_name(entries.into_iter(), OsStr::new("target")),
            None
        );
        let entries = [
            Ok(std::ffi::OsString::from("target")),
            Err(std::io::Error::other("read error")),
        ];
        assert_eq!(
            find_exact_name(entries.into_iter(), OsStr::new("target")),
            Some(std::ffi::OsString::from("target"))
        );
    }

    #[test]
    fn find_exact_entry_matches_large_directory_and_missing_name() {
        let dir = assert_fs::TempDir::new().unwrap();
        for index in 0..1500 {
            std::fs::write(dir.path().join(format!("entry-{index}")), b"").unwrap();
        }
        std::fs::write(dir.path().join("target.txt"), b"").unwrap();
        assert_eq!(
            find_exact_entry(dir.path(), "target.txt"),
            Some(std::ffi::OsString::from("target.txt"))
        );
        assert_eq!(find_exact_entry(dir.path(), "missing.txt"), None);
        assert_eq!(find_exact_entry(&dir.path().join("not-a-dir"), "x"), None);
    }

    #[test]
    fn scan_exact_entry_distinguishes_found_missing_and_error() {
        let dir = assert_fs::TempDir::new().unwrap();
        std::fs::write(dir.path().join("target.txt"), b"").unwrap();
        assert_eq!(
            scan_exact_entry(dir.path(), "target.txt"),
            ExactEntryScan::Found("target.txt".into())
        );
        assert_eq!(
            scan_exact_entry(dir.path(), "missing.txt"),
            ExactEntryScan::Missing
        );
        assert_eq!(
            scan_exact_entry(&dir.path().join("not-a-directory"), "target.txt"),
            ExactEntryScan::Error
        );
    }

    #[cfg(unix)]
    #[test]
    fn find_exact_name_handles_non_utf8_names() {
        use std::os::unix::ffi::OsStringExt;
        let invalid = std::ffi::OsString::from_vec(vec![b'f', 0xff, b'x']);
        let entries = [
            Ok(std::ffi::OsString::from("other")),
            Ok(invalid.clone()),
            Err(std::io::Error::other("read error")),
        ];
        assert_eq!(
            find_exact_name(entries.into_iter(), &invalid),
            Some(invalid)
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn find_exact_entry_handles_non_utf8_names() {
        use std::os::unix::ffi::OsStringExt;
        let dir = assert_fs::TempDir::new().unwrap();
        let invalid = std::ffi::OsString::from_vec(vec![b'f', 0xff, b'x']);
        std::fs::write(dir.path().join(&invalid), b"").unwrap();
        assert_eq!(find_exact_entry(dir.path(), "missing"), None);
        let entries = std::fs::read_dir(dir.path()).unwrap();
        let found = find_exact_name(
            entries
                .into_iter()
                .map(|entry| entry.map(|entry| entry.file_name())),
            &invalid,
        );
        assert_eq!(found, Some(invalid));
    }
}

#[cfg(test)]
mod resolve_fs_path_tests {
    use super::*;

    fn server(root: &Path) -> Server {
        Server::init(
            Args {
                serve_path: root.to_path_buf(),
                ..Default::default()
            },
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn resolve_fs_path_keeps_file_component_as_missing_tail() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("marker.txt").write_str("x").unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let server = server(&root);
        assert!(matches!(
            server.resolve_fs_path("marker.txt/child").await,
            FsPathResolution::Found(path) if path == root.join("marker.txt").join("child")
        ));
    }

    #[tokio::test]
    async fn resolve_fs_path_skips_empty_segments_and_matches_late_entry() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        for index in 0..1200 {
            dir.child(format!("d{index:04}")).touch().unwrap();
        }
        dir.child("dir/target.txt").write_str("x").unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let server = server(&root);
        assert!(matches!(
            server.resolve_fs_path("dir//target.txt").await,
            FsPathResolution::Found(path) if path == root.join("dir").join("target.txt")
        ));
    }
}
