#![allow(clippy::too_many_arguments)]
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
        let dest_path = match self
            .extract_destination_header(headers)
            .and_then(|dest| self.resolve_path(&dest))
        {
            Some(dest) => dest,
            None => {
                DufsErrorCode::InvalidDestination.respond(res);
                return None;
            }
        };

        let guard = self
            .args
            .auth
            .guard_for(user, &dest_path, req.method(), &self.args.serve_path)
            .await;

        let Some(access_paths) = guard else {
            DufsErrorCode::Forbidden.respond(res);
            return None;
        };
        if req.method().as_str() == "MOVE" && Self::has_restricted_descendant(&access_paths) {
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
        let (parent_relative, name) = match relative.rsplit_once('/') {
            Some((parent, name)) => (parent, name),
            None => ("", relative),
        };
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
            .strip_prefix(&format!("{path_prefix}/"))
            .map(|v| v.trim_matches('/').to_string())
    }

    /// Resolve a relative request path against the filesystem by matching each
    /// existing component exactly against its parent directory's entries.
    ///
    /// Operating system path lookup folds case, strips trailing dots/spaces,
    /// expands 8.3 names, interprets `:` streams and normalizes Unicode. Those
    /// aliases must never decide which authorization rule applies. Matching
    /// the real directory entry name first means an alias spelling is rejected
    /// instead of silently resolved. Missing tail components are kept for
    /// creation (upload/MKCOL/MOVE/COPY), after validating that creating such a
    /// name cannot be rewritten into another entry by the platform.
    pub(crate) async fn resolve_fs_path(&self, relative: &str) -> FsPathResolution {
        let mut path = self.args.serve_path.clone();
        if relative.is_empty() {
            return FsPathResolution::Found(path);
        }
        for part in relative.split('/') {
            if part.is_empty() {
                continue;
            }
            let mut exact_name: Option<std::ffi::OsString> = None;
            if let Ok(mut entries) = fs::read_dir(&path).await {
                while let Ok(Some(entry)) = entries.next_entry().await {
                    let name = entry.file_name();
                    if name.as_os_str() == OsStr::new(part) {
                        exact_name = Some(name);
                        break;
                    }
                }
            }
            if let Some(name) = exact_name {
                path.push(name);
                continue;
            }
            if !is_valid_new_component(part) {
                return FsPathResolution::Invalid;
            }
            let candidate = path.join(part);
            if fs::symlink_metadata(&candidate).await.is_ok() {
                return FsPathResolution::Alias;
            }
            path.push(part);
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
