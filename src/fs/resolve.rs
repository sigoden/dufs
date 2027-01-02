use super::*;

/// Where a request path resolves to after following symbolic links.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResolvedTarget {
    /// The target is inside the served root, as a `/`-separated relative path.
    Inside(String),
    /// The target is outside the served root, where no path rule applies.
    Outside,
    /// The target cannot be resolved, for example because of a link loop, a
    /// dangling intermediate component, or invalid components.
    Unresolved,
}

/// Resolve `path` (relative to `root`) to its canonical target.
///
/// Missing paths are resolved through their nearest existing ancestor so that
/// uploads and directory creation are checked against the directory they will
/// actually land in. A dangling final symlink is resolved through its link
/// text, since creating a file through it writes to the link target.
pub(crate) async fn resolve_target_rel(path: &str, root: &Path) -> ResolvedTarget {
    let path = path.trim_matches('/');
    if path.is_empty() {
        return ResolvedTarget::Inside(String::new());
    }
    if Path::new(path)
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return ResolvedTarget::Unresolved;
    }
    let abs = root.join(path);
    if let Ok(target) = tokio::fs::canonicalize(&abs).await {
        return match target.strip_prefix(root) {
            Ok(rel) => match path_to_rel(rel) {
                Some(rel) => ResolvedTarget::Inside(rel),
                None => ResolvedTarget::Unresolved,
            },
            Err(_) => ResolvedTarget::Outside,
        };
    }

    // `canonicalize` fails for a dangling final symlink. Resolve its text
    // against the canonical parent directory so that `..` and any further
    // links in the text are resolved by the filesystem, not lexically.
    if let Ok(meta) = tokio::fs::symlink_metadata(&abs).await {
        if meta.is_symlink() {
            let Ok(link) = tokio::fs::read_link(&abs).await else {
                return ResolvedTarget::Unresolved;
            };
            let Some(parent) = abs.parent() else {
                return ResolvedTarget::Unresolved;
            };
            let Ok(parent) = tokio::fs::canonicalize(parent).await else {
                return ResolvedTarget::Unresolved;
            };
            return resolve_missing_rel(&parent.join(link), root).await;
        }
    }

    resolve_missing_rel(&abs, root).await
}

/// Resolve an absolute path below `root` to the same shape as
/// [`resolve_target_rel`].
pub(crate) async fn resolve_target(root: &Path, path: &Path) -> ResolvedTarget {
    match relative_path(root, path) {
        Some(rel) => resolve_target_rel(&rel, root).await,
        None => ResolvedTarget::Outside,
    }
}

/// Convert an absolute path below `root` into a `/`-separated relative path.
///
/// `.` components are ignored. Returns `None` when the path is not lexically
/// below `root` or contains components other than normal names and `.`.
pub(crate) fn relative_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    path_to_rel(rel)
}

/// Whether the final component of `path` is itself a symbolic link.
///
/// Unlike [`resolve_target_rel`], this deliberately does not follow the final
/// component: a delete or move of a link acts on the link entry, while a path
/// whose intermediate components contain a link still names the real target.
pub(crate) async fn is_symlink_path(path: &Path) -> bool {
    tokio::fs::symlink_metadata(path)
        .await
        .is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Whether the final component of `path` (relative to `root`) is a symbolic link.
pub(crate) async fn is_symlink_entry(path: &str, root: &Path) -> bool {
    is_symlink_path(&root.join(path.trim_matches('/'))).await
}

/// Resolve an absolute path whose tail may not exist yet.
///
/// The nearest existing ancestor is canonicalized so that every symlink in the
/// existing prefix is honored, then the missing components are appended. The
/// input is deliberately not normalized lexically: `..` components must be
/// resolved by the filesystem, after any preceding symlinks have been followed.
pub(crate) async fn resolve_missing_rel(abs: &Path, root: &Path) -> ResolvedTarget {
    let mut ancestor = abs;
    let mut missing: Vec<&std::ffi::OsStr> = vec![];
    while tokio::fs::symlink_metadata(ancestor).await.is_err() {
        let Some(name) = ancestor.file_name() else {
            return ResolvedTarget::Unresolved;
        };
        missing.push(name);
        let Some(parent) = ancestor.parent() else {
            return ResolvedTarget::Unresolved;
        };
        ancestor = parent;
    }
    let Ok(canonical) = tokio::fs::canonicalize(ancestor).await else {
        return ResolvedTarget::Unresolved;
    };
    let mut target = match canonical.strip_prefix(root) {
        Ok(target) => target.to_path_buf(),
        Err(_) => return ResolvedTarget::Outside,
    };
    for name in missing.into_iter().rev() {
        target.push(name);
    }
    match path_to_rel(&target) {
        Some(rel) => ResolvedTarget::Inside(rel),
        None => ResolvedTarget::Unresolved,
    }
}

/// Convert a relative path into a `/`-separated string, ignoring `.`
/// components and returning `None` for any other non-normal component.
pub(crate) fn path_to_rel(path: &Path) -> Option<String> {
    let mut parts = vec![];
    for component in path.components() {
        match component {
            Component::Normal(name) => parts.push(name.to_str()?.to_string()),
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => return None,
        }
    }
    Some(parts.join("/"))
}

const MAX_TARGET_SYMLINK_EXPANSIONS: usize = 40;

/// Resolve a path that is known not to exist to an absolute path where an
/// exclusive create should happen.
///
/// Follows a dangling symlink chain when `path` itself is a symbolic link, and
/// canonicalizes the nearest existing ancestor before appending missing
/// components. Returns `None` if a non-final component cannot be resolved or
/// the symlink chain does not terminate.
pub(crate) fn resolve_dangling_symlink_target(path: &Path) -> Option<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..MAX_TARGET_SYMLINK_EXPANSIONS {
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = std::fs::read_link(&current).ok()?;
                current = if target.is_absolute() {
                    target
                } else {
                    current.parent()?.join(target)
                };
            }
            Ok(_) => return None,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return resolve_missing_absolute_path(&current);
            }
            Err(_) => return None,
        }
    }
    None
}

fn resolve_missing_absolute_path(path: &Path) -> Option<PathBuf> {
    let mut ancestor = path.to_path_buf();
    let mut missing = Vec::new();
    loop {
        match std::fs::symlink_metadata(&ancestor) {
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let name = ancestor.file_name()?.to_os_string();
                missing.push(name);
                ancestor = ancestor.parent()?.to_path_buf();
            }
            Err(_) => return None,
        }
    }
    let mut resolved = std::fs::canonicalize(&ancestor).ok()?;
    for name in missing.into_iter().rev() {
        resolved.push(name);
    }
    Some(resolved)
}

/// Whether the nearest existing ancestor of `path` cannot act as a directory:
/// it is a non-directory entry or an existing link whose target cannot be
/// followed (dangling symlink or symlink loop). Missing ancestors are skipped
/// because callers may create them.
pub(crate) async fn has_unusable_ancestor(path: &Path) -> bool {
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match tokio::fs::metadata(ancestor).await {
            Ok(meta) if meta.is_dir() => return false,
            Ok(_) => return true,
            Err(_) => {
                if tokio::fs::symlink_metadata(ancestor).await.is_ok() {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn test_resolve_target_rel() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("public/locked/secret.txt")
            .write_str("x")
            .unwrap();
        dir.child("private/secret.txt").write_str("x").unwrap();
        dir.child("deep/inner").create_dir_all().unwrap();
        let outside = assert_fs::TempDir::new().unwrap();
        outside.child("secret.txt").write_str("x").unwrap();
        symlink("locked", dir.path().join("public/linkdir")).unwrap();
        symlink("locked/secret.txt", dir.path().join("public/linkfile")).unwrap();
        symlink("locked/notyet.txt", dir.path().join("public/dangling")).unwrap();
        symlink("../private/secret.txt", dir.path().join("public/inside")).unwrap();
        symlink(outside.path(), dir.path().join("public/escape")).unwrap();
        // A dangling link whose target text traverses another link must resolve
        // through that link instead of falling back to the link text.
        symlink("../private", dir.path().join("public/aliasdir")).unwrap();
        symlink(
            "aliasdir/notyet.txt",
            dir.path().join("public/deep-dangling"),
        )
        .unwrap();
        symlink(
            "escape/notyet.txt",
            dir.path().join("public/escape-dangling"),
        )
        .unwrap();
        // `..` after a link is resolved against the link's target, not against
        // the link text.
        symlink("../deep/inner", dir.path().join("public/to-deep")).unwrap();
        symlink(
            "to-deep/../missing.txt",
            dir.path().join("public/dotdot-dangling"),
        )
        .unwrap();
        // A link loop cannot be resolved and must not be authorized.
        symlink("loop-b", dir.path().join("public/loop-a")).unwrap();
        symlink("loop-a", dir.path().join("public/loop-b")).unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();

        let cases = [
            (
                "public/linkdir",
                ResolvedTarget::Inside("public/locked".into()),
            ),
            (
                "public/linkfile",
                ResolvedTarget::Inside("public/locked/secret.txt".into()),
            ),
            (
                "public/dangling",
                ResolvedTarget::Inside("public/locked/notyet.txt".into()),
            ),
            (
                "public/deep-dangling",
                ResolvedTarget::Inside("private/notyet.txt".into()),
            ),
            (
                "public/dotdot-dangling",
                ResolvedTarget::Inside("deep/missing.txt".into()),
            ),
            ("public/escape-dangling", ResolvedTarget::Outside),
            (
                "public/inside",
                ResolvedTarget::Inside("private/secret.txt".into()),
            ),
            (
                "public/new.txt",
                ResolvedTarget::Inside("public/new.txt".into()),
            ),
            (
                "public/missing/deep.txt",
                ResolvedTarget::Inside("public/missing/deep.txt".into()),
            ),
            ("public/escape", ResolvedTarget::Outside),
            ("public/loop-a", ResolvedTarget::Unresolved),
        ];
        for (path, expected) in cases {
            assert_eq!(resolve_target_rel(path, &root).await, expected, "{path}");
        }
    }

    #[test]
    fn relative_paths_reject_parent_and_absolute_components() {
        assert_eq!(path_to_rel(Path::new("")), Some(String::new()));
        assert_eq!(path_to_rel(Path::new("a/b.txt")), Some("a/b.txt".into()));
        assert_eq!(path_to_rel(Path::new("a/./b")), Some("a/b".into()));
        assert_eq!(path_to_rel(Path::new("../a")), None);
        #[cfg(unix)]
        assert_eq!(path_to_rel(Path::new("/a")), None);

        let root = Path::new("root");
        assert_eq!(
            relative_path(root, &root.join("a/b.txt")),
            Some("a/b.txt".into())
        );
        assert_eq!(relative_path(root, root), Some(String::new()));
        assert_eq!(relative_path(root, Path::new("other/a")), None);
        assert_eq!(relative_path(root, &root.join("../other")), None);
    }

    #[tokio::test]
    async fn resolve_missing_rel_starts_from_nearest_existing_ancestor() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("existing/dir").create_dir_all().unwrap();
        let outside = assert_fs::TempDir::new().unwrap();
        outside.child("existing").create_dir_all().unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();

        let inside = root.join("existing/dir/missing/deep/file.txt");
        assert_eq!(
            resolve_missing_rel(&inside, &root).await,
            ResolvedTarget::Inside("existing/dir/missing/deep/file.txt".into())
        );

        let escaped = outside.path().join("missing/file.txt");
        assert_eq!(
            resolve_missing_rel(&escaped, &root).await,
            ResolvedTarget::Outside
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_dangling_symlink_target_follows_relative_and_nested_links() {
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        symlink("missing/target.txt", root.join("missing-link")).unwrap();
        symlink("sub/target.txt", root.join("target-link")).unwrap();
        symlink("sub", root.join("alias")).unwrap();
        symlink("alias/target.txt", root.join("nested-link")).unwrap();

        assert_eq!(
            resolve_dangling_symlink_target(&root.join("missing-link")).unwrap(),
            root.join("missing/target.txt")
        );
        assert_eq!(
            resolve_dangling_symlink_target(&root.join("target-link")).unwrap(),
            root.join("sub/target.txt")
        );
        assert_eq!(
            resolve_dangling_symlink_target(&root.join("nested-link")).unwrap(),
            root.join("sub/target.txt")
        );
        assert_eq!(
            resolve_dangling_symlink_target(&root.join("plain-missing.txt")).unwrap(),
            root.join("plain-missing.txt")
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_dangling_symlink_target_rejects_loops() {
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        symlink("b", dir.path().join("a")).unwrap();
        symlink("a", dir.path().join("b")).unwrap();
        assert!(resolve_dangling_symlink_target(&dir.path().join("a")).is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_missing_rel_follows_links_in_existing_ancestors() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("real").create_dir_all().unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        symlink("real", root.join("alias")).unwrap();

        assert_eq!(
            resolve_missing_rel(&root.join("alias/new/file.txt"), &root).await,
            ResolvedTarget::Inside("real/new/file.txt".into())
        );
    }

    #[tokio::test]
    async fn has_unusable_ancestor_detects_non_directory_parents() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("file.txt").write_str("x").unwrap();
        dir.child("dir/sub").create_dir_all().unwrap();
        let root = dir.path();

        assert!(has_unusable_ancestor(&root.join("file.txt/child")).await);
        assert!(!has_unusable_ancestor(&root.join("dir/sub/child")).await);
        assert!(!has_unusable_ancestor(&root.join("missing/deep/child")).await);
        assert!(!has_unusable_ancestor(&root.join("dir/sub")).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn has_unusable_ancestor_checks_symlink_targets() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("real").create_dir_all().unwrap();
        let root = dir.path();
        symlink("real", root.join("dir-link")).unwrap();
        symlink("missing", root.join("dangling")).unwrap();

        assert!(!has_unusable_ancestor(&root.join("dir-link/child")).await);
        assert!(has_unusable_ancestor(&root.join("dangling/child")).await);
    }
}
