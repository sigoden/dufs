use std::path::{Component, Path};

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
