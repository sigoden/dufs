use super::*;

/// Identity of a directory entry itself. Unlike `canonicalize`, this does not
/// follow a symbolic link in the final component, so a rule configured for a
/// link cannot be matched to the link's target (or vice versa).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EntryIdentity {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(windows)]
    Windows { volume: u32, index: u64 },
    #[cfg(not(any(unix, windows)))]
    Unsupported,
}

#[cfg(unix)]
fn identity_from_metadata(meta: &std::fs::Metadata) -> EntryIdentity {
    use std::os::unix::fs::MetadataExt;
    EntryIdentity::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(unix)]
pub(crate) fn identity_sync(path: &Path, follow_final_symlink: bool) -> Option<EntryIdentity> {
    let meta = if follow_final_symlink {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    }
    .ok()?;
    Some(identity_from_metadata(&meta))
}

#[cfg(windows)]
fn identity_from_file_windows(file: &std::fs::File) -> Option<EntryIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` owns a valid open handle, and `info` is a valid out-pointer
    // for the duration of the call.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return None;
    }
    Some(EntryIdentity::Windows {
        volume: info.dwVolumeSerialNumber,
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    })
}

#[cfg(windows)]
pub(crate) fn identity_sync(path: &Path, follow_final_symlink: bool) -> Option<EntryIdentity> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    // Open the entry itself rather than a symlink target unless the caller is
    // asking for target identity. `access_mode(0)` is enough to query metadata,
    // while the flags let directories and link entries be opened without
    // following them.
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
    if !follow_final_symlink {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    let file = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    identity_from_file_windows(&file)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn identity_sync(_path: &Path, _follow_final_symlink: bool) -> Option<EntryIdentity> {
    None
}

/// Identity of an already opened file handle. On Unix this is the same
/// device/inode pair as [`identity_sync`] with follow enabled; on Windows it
/// queries the open handle directly.
#[cfg(unix)]
pub(crate) fn identity_from_file_sync(file: &std::fs::File) -> Option<EntryIdentity> {
    let meta = file.metadata().ok()?;
    Some(identity_from_metadata(&meta))
}

#[cfg(windows)]
pub(crate) fn identity_from_file_sync(file: &std::fs::File) -> Option<EntryIdentity> {
    identity_from_file_windows(file)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn identity_from_file_sync(_file: &std::fs::File) -> Option<EntryIdentity> {
    None
}

pub(crate) async fn file_identity(file: &tokio::fs::File) -> Option<EntryIdentity> {
    let file = file.try_clone().await.ok()?.into_std().await;
    tokio::task::spawn_blocking(move || identity_from_file_sync(&file))
        .await
        .ok()
        .flatten()
}

pub(crate) async fn identity_async(
    path: &Path,
    follow_final_symlink: bool,
) -> Option<EntryIdentity> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || identity_sync(&path, follow_final_symlink))
        .await
        .ok()
        .flatten()
}

/// Identity of the directory entry named by `path` without following a final
/// symbolic link.
pub(crate) async fn entry_identity(path: &Path) -> Option<EntryIdentity> {
    identity_async(path, false).await
}

/// Identity of the object `path` resolves to after following a final symbolic
/// link.
pub(crate) async fn target_identity(path: &Path) -> Option<EntryIdentity> {
    identity_async(path, true).await
}

/// Entry identities for several paths, queried in one blocking task.
pub(crate) async fn entry_identities(paths: Vec<PathBuf>) -> Vec<Option<EntryIdentity>> {
    let len = paths.len();
    tokio::task::spawn_blocking(move || {
        paths
            .iter()
            .map(|path| identity_sync(path, false))
            .collect()
    })
    .await
    .unwrap_or_else(|_| (0..len).map(|_| None).collect())
}

/// Whether both paths name the same directory entry without following a final
/// symbolic link.
pub(crate) async fn same_entry(a: &Path, b: &Path) -> bool {
    let a = a.to_path_buf();
    let b = b.to_path_buf();
    tokio::task::spawn_blocking(move || {
        match (identity_sync(&a, false), identity_sync(&b, false)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    })
    .await
    .unwrap_or(false)
}

/// Whether both paths resolve to the same object after following a final
/// symbolic link.
pub(crate) async fn same_target(a: &Path, b: &Path) -> bool {
    let a = a.to_path_buf();
    let b = b.to_path_buf();
    tokio::task::spawn_blocking(
        move || match (identity_sync(&a, true), identity_sync(&b, true)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        },
    )
    .await
    .unwrap_or(false)
}

/// Whether `dest` names the object itself that the symbolic link `link`
/// resolves to. A symbolic link in `dest` is compared by its own entry
/// identity, not by its target, so replacing one link with another remains
/// allowed.
pub(crate) async fn symlink_targets_entry(link: &Path, dest: &Path) -> bool {
    if !is_symlink_path(link).await {
        return false;
    }
    match (target_identity(link).await, entry_identity(dest).await) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Whether the parent directory of `dest` lies inside the directory `src_dir`
/// after resolving symlinks, including through intermediate symlink aliases.
///
/// Missing tail components of `dest`'s parent do not exist yet, so they cannot
/// be symlinks; resolving the nearest existing ancestor through `canonicalize`
/// gives the real directory under which they would be created. `dest` must not
/// contain `..` components (already rejected by `resolve_path`), so missing
/// names cannot climb back out of that ancestor.
///
/// Like other pre-rename checks this is subject to TOCTOU races, and
/// `canonicalize` does not merge bind mounts or firmlinks; see SECURITY.md
/// ("Local filesystem aliases, mounts, and races"). Returns `false` when the
/// paths cannot be canonicalized (e.g. dangling links or link loops), leaving
/// the filesystem operation itself to report the error.
pub(crate) async fn dest_parent_in_dir(dest: &Path, src_dir: &Path) -> bool {
    if dest.starts_with(src_dir) {
        return true;
    }
    let Ok(src_real) = tokio::fs::canonicalize(src_dir).await else {
        return false;
    };
    let mut ancestor = dest.parent();
    while let Some(dir) = ancestor {
        if dir.as_os_str().is_empty() {
            return false;
        }
        if tokio::fs::symlink_metadata(dir).await.is_ok() {
            return match tokio::fs::canonicalize(dir).await {
                Ok(canonical) => canonical.starts_with(&src_real),
                Err(_) => false,
            };
        }
        ancestor = dir.parent();
    }
    false
}

/// Whether moving symlink `link` onto an existing regular file `dest` would
/// make the link resolve to `dest` itself, overwriting that file with a loop.
///
/// Only existing regular-file destinations are guarded; missing or symlink
/// destinations do not lose regular file contents and are left allowed. Paths
/// are compared by OS entry identity (`entry_identity`), so name case folding
/// and normalization follow filesystem rules rather than string equality.
///
/// Intentionally conservative: hard-link aliases to `dest`, pre-existing loops
/// (including loops seen only via the source's old path), or traversal errors
/// other than `NotFound` may reject moves that would not actually loop (`true`).
/// Like other pre-rename checks, this is also subject to TOCTOU races.
pub(crate) async fn symlink_move_would_loop(link: &Path, dest: &Path) -> bool {
    if !is_symlink_path(link).await {
        return false;
    }
    let Some(name) = dest.file_name() else {
        return false;
    };
    let Some(parent) = dest.parent() else {
        return false;
    };
    // Canonicalize the destination parent so `..` in the link text resolves
    // from the real directory after the move. A missing parent means the
    // destination entry cannot exist yet, so there is no regular file to lose.
    let parent = match tokio::fs::canonicalize(parent).await {
        Ok(parent) => parent,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    let dest_entry = parent.join(name);
    match tokio::fs::symlink_metadata(&dest_entry).await {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return false,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    }
    let Some(dest_id) = entry_identity(&dest_entry).await else {
        return true;
    };
    let Ok(text) = tokio::fs::read_link(link).await else {
        return true;
    };

    let mut current = if text.is_absolute() {
        PathBuf::new()
    } else {
        parent
    };
    let mut pending = VecDeque::new();
    push_resolve_steps(&mut pending, &text);
    let mut expansions = 0usize;
    // Match the usual kernel limit for symlink expansions.
    const MAX_SYMLINK_EXPANSIONS: usize = 40;

    while let Some(step) = pending.pop_front() {
        match step {
            ResolveStep::Prefix(prefix) => {
                current = PathBuf::from(prefix);
            }
            ResolveStep::Root => {
                let mut root = PathBuf::new();
                #[cfg(windows)]
                if let Some(Component::Prefix(prefix)) = current.components().next() {
                    root.push(prefix.as_os_str());
                }
                root.push(std::path::MAIN_SEPARATOR_STR);
                current = root;
            }
            ResolveStep::Parent => {
                let was_empty = current.as_os_str().is_empty();
                if !current.pop() && was_empty {
                    current = PathBuf::from(std::path::MAIN_SEPARATOR_STR);
                }
            }
            ResolveStep::Normal(name) => {
                let next = current.join(&name);
                // Reaching the destination entry (even as an intermediate
                // component such as `dest/child`) means following the moved
                // link after the rename. Let the OS resolve `next` so case
                // folding and normalization follow filesystem rules.
                if entry_identity(&next).await.as_ref() == Some(&dest_id) {
                    return true;
                }
                match tokio::fs::symlink_metadata(&next).await {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        expansions += 1;
                        if expansions > MAX_SYMLINK_EXPANSIONS {
                            return true;
                        }
                        let Ok(target) = tokio::fs::read_link(&next).await else {
                            return true;
                        };
                        push_resolve_steps(&mut pending, &target);
                    }
                    Ok(meta) => {
                        if !meta.is_dir() && !pending.is_empty() {
                            // A non-directory cannot be traversed; resolution
                            // fails without reaching the destination.
                            return false;
                        }
                        current = next;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        // The link text dangles without touching `dest`.
                        return false;
                    }
                    Err(_) => return true,
                }
            }
        }
    }
    false
}

pub(crate) enum ResolveStep {
    Prefix(OsString),
    Root,
    Parent,
    Normal(OsString),
}

/// Prepend the components of `path` so they are resolved before whatever is
/// already pending, matching how the kernel expands a symlink target.
pub(crate) fn push_resolve_steps(pending: &mut VecDeque<ResolveStep>, path: &Path) {
    let steps: Vec<ResolveStep> = path
        .components()
        .filter_map(|component| match component {
            Component::Prefix(prefix) => {
                Some(ResolveStep::Prefix(prefix.as_os_str().to_os_string()))
            }
            Component::RootDir => Some(ResolveStep::Root),
            Component::CurDir => None,
            Component::ParentDir => Some(ResolveStep::Parent),
            Component::Normal(name) => Some(ResolveStep::Normal(name.to_os_string())),
        })
        .collect();
    for step in steps.into_iter().rev() {
        pending.push_front(step);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_normal(step: Option<ResolveStep>, expected: &str) {
        match step {
            Some(ResolveStep::Normal(name)) => assert_eq!(name, expected),
            _ => panic!("expected normal component `{expected}`"),
        }
    }

    #[test]
    fn push_resolve_steps_prepends_before_pending_work() {
        let mut pending = VecDeque::new();
        pending.push_back(ResolveStep::Normal(OsString::from("z")));
        push_resolve_steps(&mut pending, Path::new("a/./b"));
        assert_eq!(pending.len(), 3);
        assert_normal(pending.pop_front(), "a");
        assert_normal(pending.pop_front(), "b");
        assert_normal(pending.pop_front(), "z");
    }

    #[test]
    fn push_resolve_steps_preserves_parent_components() {
        let mut pending = VecDeque::new();
        push_resolve_steps(&mut pending, Path::new("a/../b"));
        assert_eq!(pending.len(), 3);
        assert_normal(pending.pop_front(), "a");
        assert!(matches!(pending.pop_front(), Some(ResolveStep::Parent)));
        assert_normal(pending.pop_front(), "b");
        assert!(!matches!(pending.pop_front(), Some(ResolveStep::Prefix(_))));
    }

    #[tokio::test]
    async fn dest_parent_in_dir_handles_inside_outside_and_missing_paths() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("src").create_dir_all().unwrap();
        dir.child("other").create_dir_all().unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let src = root.join("src");

        assert!(dest_parent_in_dir(&src.join("file.txt"), &src).await);
        assert!(dest_parent_in_dir(&src.join("missing/deep/file.txt"), &src).await);
        assert!(!dest_parent_in_dir(&root.join("other/file.txt"), &src).await);
        assert!(!dest_parent_in_dir(&root.join("file.txt"), &src).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dest_parent_in_dir_resolves_symlink_aliases() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("src").create_dir_all().unwrap();
        dir.child("outside").create_dir_all().unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let src = root.join("src");
        symlink("src", root.join("alias")).unwrap();
        symlink("outside", root.join("escape")).unwrap();

        assert!(dest_parent_in_dir(&root.join("alias/new/file.txt"), &src).await);
        assert!(!dest_parent_in_dir(&root.join("escape/new/file.txt"), &src).await);
    }

    #[tokio::test]
    async fn entry_identity_distinguishes_existing_and_missing_paths() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("file.txt").write_str("x").unwrap();
        let path = dir.path().join("file.txt");

        assert!(entry_identity(&path).await.is_some());
        assert!(same_entry(&path, &path).await);
        assert!(!same_entry(&path, &dir.path().join("missing.txt")).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_move_would_loop_detects_self_references() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("dest.txt").write_str("data").unwrap();
        dir.child("other.txt").write_str("data").unwrap();
        dir.child("sub").create_dir_all().unwrap();
        dir.child("target-dir").create_dir_all().unwrap();
        let root = dir.path();
        let dest = root.join("dest.txt");

        let link = root.join("link");
        let make_link = |target: &str| {
            let _ = std::fs::remove_file(&link);
            symlink(target, &link).unwrap();
        };

        make_link("dest.txt");
        assert!(symlink_move_would_loop(&link, &dest).await);

        make_link("./sub/../dest.txt");
        assert!(symlink_move_would_loop(&link, &dest).await);

        make_link(dest.to_str().unwrap());
        assert!(symlink_move_would_loop(&link, &dest).await);

        make_link("other.txt");
        assert!(!symlink_move_would_loop(&link, &dest).await);

        make_link("missing.txt");
        assert!(!symlink_move_would_loop(&link, &dest).await);

        make_link("dest.txt");
        assert!(!symlink_move_would_loop(&link, &root.join("missing.txt")).await);
        assert!(!symlink_move_would_loop(&link, &root.join("target-dir")).await);
        assert!(!symlink_move_would_loop(&link, &root.join("missing/child.txt")).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_move_would_loop_follows_intermediate_links() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("dest.txt").write_str("data").unwrap();
        let root = dir.path();
        let dest = root.join("dest.txt");
        symlink("dest.txt", root.join("chain")).unwrap();
        let link = root.join("link");
        symlink("chain", &link).unwrap();

        assert!(symlink_move_would_loop(&link, &dest).await);
    }

    #[tokio::test]
    async fn symlink_move_would_loop_ignores_non_symlink_sources() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("dest.txt").write_str("data").unwrap();
        dir.child("source.txt").write_str("data").unwrap();
        assert!(
            !symlink_move_would_loop(&dir.path().join("source.txt"), &dir.path().join("dest.txt"))
                .await
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_move_would_loop_bounds_expansions_and_stops_at_non_dir() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("dest.txt").write_str("data").unwrap();
        dir.child("other.txt").write_str("data").unwrap();
        let root = dir.path();
        let dest = root.join("dest.txt");
        let link = root.join("link");

        // A chain longer than MAX_SYMLINK_EXPANSIONS must terminate conservatively.
        for i in 0..45 {
            let target = if i == 44 {
                "other.txt".to_string()
            } else {
                format!("s{}", i + 1)
            };
            symlink(target, root.join(format!("s{i}"))).unwrap();
        }
        symlink("s0", &link).unwrap();
        assert!(symlink_move_would_loop(&link, &dest).await);

        // Traversing through a regular file with pending components cannot loop.
        std::fs::remove_file(&link).unwrap();
        symlink("other.txt/child", &link).unwrap();
        assert!(!symlink_move_would_loop(&link, &dest).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dest_parent_in_dir_fails_closed_on_dangling_ancestor() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("src").create_dir_all().unwrap();
        symlink("missing-target", dir.path().join("dangling")).unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        assert!(
            !dest_parent_in_dir(&root.join("dangling/child/file.txt"), &root.join("src")).await
        );
    }
}
