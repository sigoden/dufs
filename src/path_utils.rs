use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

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
            let link = match tokio::fs::read_link(&abs).await {
                Ok(link) => link,
                Err(_) => return ResolvedTarget::Unresolved,
            };
            let parent = match abs.parent() {
                Some(parent) => parent,
                None => return ResolvedTarget::Unresolved,
            };
            let parent = match tokio::fs::canonicalize(parent).await {
                Ok(parent) => parent,
                Err(_) => return ResolvedTarget::Unresolved,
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
/// Returns `None` when the path is not lexically below `root` or contains
/// components other than normal names.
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
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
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
async fn resolve_missing_rel(abs: &Path, root: &Path) -> ResolvedTarget {
    let mut ancestor = abs;
    let mut missing: Vec<&std::ffi::OsStr> = vec![];
    while tokio::fs::symlink_metadata(ancestor).await.is_err() {
        let name = match ancestor.file_name() {
            Some(name) => name,
            None => return ResolvedTarget::Unresolved,
        };
        missing.push(name);
        ancestor = match ancestor.parent() {
            Some(parent) => parent,
            None => return ResolvedTarget::Unresolved,
        };
    }
    let canonical = match tokio::fs::canonicalize(ancestor).await {
        Ok(canonical) => canonical,
        Err(_) => return ResolvedTarget::Unresolved,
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

fn path_to_rel(path: &Path) -> Option<String> {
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
fn identity_sync(path: &Path, follow_final_symlink: bool) -> Option<EntryIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = if follow_final_symlink {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    }
    .ok()?;
    Some(EntryIdentity::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

#[cfg(windows)]
fn identity_sync(path: &Path, follow_final_symlink: bool) -> Option<EntryIdentity> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT,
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
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return None;
    }
    Some(EntryIdentity::Windows {
        volume: info.dwVolumeSerialNumber,
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    })
}

#[cfg(not(any(unix, windows)))]
fn identity_sync(_path: &Path, _follow_final_symlink: bool) -> Option<EntryIdentity> {
    None
}

async fn identity_async(path: &Path, follow_final_symlink: bool) -> Option<EntryIdentity> {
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

/// Whether both paths name the same directory entry without following a final
/// symbolic link.
pub(crate) async fn same_entry(a: &Path, b: &Path) -> bool {
    match (entry_identity(a).await, entry_identity(b).await) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Whether both paths resolve to the same object after following a final
/// symbolic link.
pub(crate) async fn same_target(a: &Path, b: &Path) -> bool {
    match (target_identity(a).await, target_identity(b).await) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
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
    // from the real directory after the move.
    let parent = match tokio::fs::canonicalize(parent).await {
        Ok(parent) => parent,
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
    let text = match tokio::fs::read_link(link).await {
        Ok(text) => text,
        Err(_) => return true,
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
                        let target = match tokio::fs::read_link(&next).await {
                            Ok(target) => target,
                            Err(_) => return true,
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

enum ResolveStep {
    Prefix(OsString),
    Root,
    Parent,
    Normal(OsString),
}

/// Prepend the components of `path` so they are resolved before whatever is
/// already pending, matching how the kernel expands a symlink target.
fn push_resolve_steps(pending: &mut VecDeque<ResolveStep>, path: &Path) {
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

/// Resolve the on-disk entry identity of `root/<prefix...>/<name>`.
pub(crate) async fn path_identity(
    root: &Path,
    prefix: &[&str],
    name: &str,
) -> Option<EntryIdentity> {
    let mut path = root.to_path_buf();
    for part in prefix {
        path.push(part);
    }
    path.push(name);
    entry_identity(&path).await
}
