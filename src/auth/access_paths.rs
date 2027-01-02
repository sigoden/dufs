use super::*;

/// Upper bound on the depth of an auth rule path. The permission tree is built
/// and traversed recursively, so an absurdly deep rule would otherwise risk a
/// stack overflow (which aborts the process under `panic = "abort"`).
pub(crate) const MAX_ACCESS_PATH_DEPTH: usize = 128;

/// Effective permission tree for one guarded request.
///
/// When the request path resolves to a different canonical target, the tree
/// is the intersection of the rules for the requested path and for the target.
/// The stricter rule applies at the path itself and throughout its configured
/// descendants, so rules attached to the requested path cannot re-widen access
/// to a restricted target. Without an alias the request's own tree is kept and
/// ordinary child overrides keep working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedAccess {
    pub(crate) paths: AccessPaths,
}

impl GuardedAccess {
    pub fn new(perm: AccessPerm) -> Self {
        Self {
            paths: AccessPaths::new(perm),
        }
    }
    pub(crate) fn from_paths(paths: AccessPaths) -> Self {
        Self { paths }
    }
    pub fn perm(&self) -> AccessPerm {
        self.paths.perm()
    }
    pub async fn entry_access(
        &self,
        path: &str,
        prefix: &[&str],
        root: Option<&Path>,
    ) -> EntryAccess {
        self.paths.entry_access(path, prefix, root).await
    }
    pub fn has_stricter_descendant(&self, required: AccessPerm) -> bool {
        self.paths.has_stricter_descendant(required)
    }
    pub fn child_names(&self) -> Vec<&String> {
        self.paths.child_names()
    }
    pub fn entry_paths(&self, base: &Path) -> Vec<PathBuf> {
        self.paths.entry_paths(base)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AccessPaths {
    pub(crate) perm: AccessPerm,
    pub(crate) children: IndexMap<String, AccessPaths>,
}

impl AccessPaths {
    pub fn new(perm: AccessPerm) -> Self {
        Self {
            perm,
            ..Default::default()
        }
    }
    pub fn perm(&self) -> AccessPerm {
        self.perm
    }
    pub fn merge(&mut self, paths: &str) -> Option<()> {
        for item in paths.trim_matches(',').split(',') {
            let (path, perm) = match item.split_once(':') {
                None => (item, AccessPerm::ReadOnly),
                Some((path, "ro")) => (path, AccessPerm::ReadOnly),
                Some((path, "rw")) => (path, AccessPerm::ReadWrite),
                _ => return None,
            };
            // Empty items from an accidental `,,` or a permission-only `:rw`
            // item must not silently parse as the root path and grant
            // permission on the whole tree. Explicit root rules like `/` or
            // `/:rw` still have a non-empty path here.
            if path.is_empty() {
                return None;
            }
            let trimmed = path.trim_matches('/');
            if !trimmed.is_empty() && trimmed.split('/').count() > MAX_ACCESS_PATH_DEPTH {
                return None;
            }
            if !is_valid_access_path(trimmed) {
                return None;
            }
            self.try_add(path, perm)?;
        }
        Some(())
    }
    /// Whether two sibling rule names could refer to the same entry on a
    /// case-insensitive or normalization-insensitive filesystem.
    pub fn has_conflicting_names(&self) -> bool {
        let keys: Vec<&String> = self.children.keys().collect();
        for (i, a) in keys.iter().enumerate() {
            for b in keys.iter().skip(i + 1) {
                if names_conflict(a, b) {
                    return true;
                }
            }
        }
        self.children
            .values()
            .any(AccessPaths::has_conflicting_names)
    }
    /// Guard `path` for `method` and return the resolved permission subtree.
    ///
    /// The result keeps the configured children of the matched node (instead of
    /// only its permission) so recursive operations can call
    /// [`Self::has_stricter_descendant`] to find rules the request path alone
    /// does not reveal.
    pub async fn guard(&self, path: &str, method: &Method, root: Option<&Path>) -> Option<Self> {
        // NTFS alternate data stream paths are aliases of the base entry and
        // must not bypass its rule. Reject them even when the caller supplies
        // a path that did not come through the HTTP path resolver, such as a
        // resolved symlink target.
        if contains_ntfs_stream_syntax(path) {
            return None;
        }
        let target = match self.resolve(path, root).await {
            Ok((node, perm)) => {
                let mut target = node.clone();
                // An index-only node has no permission of its own; its
                // effective permission is the one inherited from its parent.
                if !perm.indexonly() {
                    target.perm = perm;
                }
                target
            }
            Err(ResolveError::Unmatched(perm)) => {
                if perm.indexonly() {
                    return None;
                }
                AccessPaths::new(perm)
            }
            Err(ResolveError::Ambiguous) => return None,
        };
        if !is_readonly_method(method) && !target.perm().readwrite() {
            return None;
        }
        Some(target)
    }
    /// Resolve a canonical symlink target for intersecting with the request
    /// path.
    ///
    /// Only an explicit permission rule (`ro`/`rw`) on the target itself or an
    /// ancestor (including `/`) restricts the target's own permission. Without
    /// one, the default `IndexOnly` is replaced by neutral `ReadWrite` so target
    /// resolution neither denies the request nor lowers the request path's
    /// permission, while explicit descendant rules are kept for subtree checks.
    pub(crate) async fn guard_symlink_target(
        &self,
        path: &str,
        method: &Method,
        root: Option<&Path>,
    ) -> Option<Self> {
        if contains_ntfs_stream_syntax(path) {
            return None;
        }
        let target = match self.resolve(path, root).await {
            Ok((node, perm)) => {
                let mut target = node.clone();
                target.perm = if perm.indexonly() {
                    AccessPerm::ReadWrite
                } else {
                    perm
                };
                target
            }
            Err(ResolveError::Unmatched(perm)) => AccessPaths::new(if perm.indexonly() {
                AccessPerm::ReadWrite
            } else {
                perm
            }),
            // Ambiguous filesystem aliases between configured rules must stay
            // fail-closed; they are not the same as an unconfigured target.
            Err(ResolveError::Ambiguous) => return None,
        };
        if !is_readonly_method(method) && !target.perm().readwrite() {
            return None;
        }
        Some(target)
    }
    #[cfg(test)]
    pub(crate) fn add(&mut self, path: &str, perm: AccessPerm) {
        let _ = self.try_add(path, perm);
    }
    pub(crate) fn try_add(&mut self, path: &str, perm: AccessPerm) -> Option<()> {
        let path = path.trim_matches('/');
        if path.is_empty() {
            if self.perm != AccessPerm::IndexOnly && self.perm != perm {
                return None;
            }
            self.perm = perm;
            return Some(());
        }
        let parts: Vec<&str> = path.split('/').collect();
        self.try_add_impl(&parts, perm)
    }
    pub(crate) fn try_add_impl(&mut self, parts: &[&str], perm: AccessPerm) -> Option<()> {
        if parts.is_empty() {
            if self.perm != AccessPerm::IndexOnly && self.perm != perm {
                return None;
            }
            self.perm = perm;
            return Some(());
        }
        let name = parts[0];
        if name.is_empty() || name == "." || name == ".." {
            return None;
        }
        if !self.children.contains_key(name)
            && self
                .children
                .keys()
                .any(|key| name_collision_key(key) == name_collision_key(name))
        {
            return None;
        }
        let child = self.children.entry(name.to_string()).or_default();
        child.try_add_impl(&parts[1..], perm)
    }
    /// Merge anonymous `AccessPaths` into `self` (a user's paths) with "higher perm wins" semantics.
    /// `orig_user` is a snapshot of `self` before any anonymous merging begins, used so that
    /// the user's own effective perm is measured against the pre-merge state.
    pub(crate) fn absorb_anon(
        &mut self,
        anon: &AccessPaths,
        orig_user: &AccessPaths,
        user_inherited: AccessPerm,
        anon_inherited: AccessPerm,
    ) {
        let anon_eff = if !anon.perm.indexonly() {
            anon.perm
        } else {
            anon_inherited
        };
        let orig_user_eff = if !orig_user.perm.indexonly() {
            orig_user.perm
        } else {
            user_inherited
        };

        let combined = std::cmp::max(anon_eff, orig_user_eff);
        if !combined.indexonly() && combined > self.perm {
            self.perm = combined;
        }

        let default_ap = AccessPaths::default();
        for (name, anon_child) in &anon.children {
            let orig_user_child = orig_user.children.get(name).unwrap_or(&default_ap);
            let user_child = self.children.entry(name.clone()).or_default();
            user_child.absorb_anon(anon_child, orig_user_child, orig_user_eff, anon_eff);
        }
    }
    /// Resolve `path` against the permission tree.
    ///
    /// This is used by unit tests only. It keeps the configured children when
    /// the resolved effective permission is `IndexOnly` and drops them
    /// otherwise; production callers use [`Self::guard`], which keeps them so
    /// recursive operations can inspect the subtree.
    ///
    /// `root` is the on-disk directory the relative `path` resolves against. It
    /// is used to recognize filesystem aliases of configured names: the backing
    /// filesystem may resolve several different spellings (case variants, ...)
    /// to the same object. Entry points reject NTFS data stream and 8.3
    /// short-name spellings on Windows outright; matching any remaining alias
    /// against the canonical rule instead of falling back to the parent
    /// permission keeps a restrictive child rule enforceable. Pass `None` for
    /// pure string matching.
    #[cfg(test)]
    pub async fn find(&self, path: &str, root: Option<&Path>) -> Option<AccessPaths> {
        match self.resolve(path, root).await {
            Ok((node, perm)) => {
                if perm.indexonly() {
                    Some(node.clone())
                } else {
                    Some(AccessPaths::new(perm))
                }
            }
            Err(ResolveError::Unmatched(perm)) => {
                if perm.indexonly() {
                    None
                } else {
                    Some(AccessPaths::new(perm))
                }
            }
            Err(ResolveError::Ambiguous) => None,
        }
    }
    /// Resolve an entry below this (guarded) path and return its effective
    /// permission as well as whether it protects a stricter descendant rule.
    ///
    /// `prefix` is this node's path relative to `root`, used to recognize
    /// filesystem aliases of configured names. Pass `None` for `root` in pure
    /// string matching tests.
    pub async fn entry_access(
        &self,
        path: &str,
        prefix: &[&str],
        root: Option<&Path>,
    ) -> EntryAccess {
        // Without configured children every entry inherits this node's
        // permission, so the common no-auth case needs no per-entry lookup.
        if self.children.is_empty() {
            return EntryAccess {
                perm: self.perm,
                restricted: false,
                deletable: self.perm.readwrite(),
            };
        }
        match self.resolve_from(path, root, prefix).await {
            Ok((node, perm)) => EntryAccess {
                perm,
                restricted: perm.readwrite()
                    && node.has_stricter_child(perm, AccessPerm::ReadWrite),
                deletable: perm.readwrite(),
            },
            Err(ResolveError::Unmatched(perm)) => EntryAccess {
                perm,
                restricted: false,
                deletable: perm.readwrite(),
            },
            Err(ResolveError::Ambiguous) => EntryAccess {
                perm: AccessPerm::IndexOnly,
                restricted: false,
                deletable: false,
            },
        }
    }
    /// Resolve `path` to its configured node and effective permission.
    ///
    /// `Ok((node, perm))` means every path component matched a configured rule
    /// (or a filesystem alias of one). `Err(Unmatched(perm))` means a component
    /// has no rule, so the path falls back to the inherited `perm`.
    /// `Err(Ambiguous)` means several configured rules alias the same entry and
    /// the path must be denied.
    pub(crate) async fn resolve<'a>(
        &'a self,
        path: &str,
        root: Option<&Path>,
    ) -> Result<(&'a AccessPaths, AccessPerm), ResolveError> {
        self.resolve_from(path, root, &[]).await
    }
    /// Resolve `path` relative to this node with `prefix` locating it under
    /// `root` for filesystem alias matching.
    pub(crate) async fn resolve_from<'a>(
        &'a self,
        path: &str,
        root: Option<&Path>,
        prefix: &[&str],
    ) -> Result<(&'a AccessPaths, AccessPerm), ResolveError> {
        let mut perm = self.perm;
        let mut paths = self;
        let mut base: Vec<&str> = prefix.to_vec();
        for name in path.trim_matches('/').split('/').filter(|v| !v.is_empty()) {
            if !paths.perm.indexonly() {
                perm = paths.perm;
            }
            let child = match paths.children.get(name) {
                Some(child) => child,
                None => match paths.find_alias(name, &base, root).await {
                    AliasMatch::Matched(child) => child,
                    AliasMatch::None => return Err(ResolveError::Unmatched(perm)),
                    AliasMatch::Ambiguous => return Err(ResolveError::Ambiguous),
                },
            };
            paths = child;
            base.push(name);
        }
        if !paths.perm.indexonly() {
            perm = paths.perm;
        }
        Ok((paths, perm))
    }
    /// Whether the subtree rooted at this (guarded) path contains a rule more
    /// restrictive than `required`.
    ///
    /// [`Self::guard`] only resolves the permission of the request path itself,
    /// but deleting or moving a directory affects every descendant. Without
    /// this check an account with `:rw` on an ancestor could remove or relocate
    /// a child that is explicitly `:ro`, because the recursive filesystem
    /// operation never re-evaluates the child rule.
    pub fn has_stricter_descendant(&self, required: AccessPerm) -> bool {
        self.has_stricter_child(self.perm, required)
    }
    pub(crate) fn has_stricter_child(&self, inherited: AccessPerm, required: AccessPerm) -> bool {
        self.children.values().any(|child| {
            let perm = if child.perm.indexonly() {
                inherited
            } else {
                child.perm
            };
            perm < required || child.has_stricter_child(perm, required)
        })
    }
    /// Find a configured child that the backing filesystem resolves to the
    /// same existing directory entry as `name` under `prefix` (a path relative
    /// to `root`).
    ///
    /// Only existing entries can be matched, by directory-entry identity. A
    /// name that does not exist yet has no identity to compare, so it is left
    /// to exact path matching. Filesystem name folding on not-yet-created
    /// names is a documented deployment limitation rather than something dufs
    /// tries to predict.
    pub(crate) async fn find_alias<'a>(
        &'a self,
        name: &str,
        prefix: &[&str],
        root: Option<&Path>,
    ) -> AliasMatch<'a> {
        if self.children.is_empty() {
            return AliasMatch::None;
        }
        let Some(root) = root else {
            return AliasMatch::None;
        };
        if contains_ntfs_stream_syntax(name) {
            return AliasMatch::None;
        }
        let mut base = root.to_path_buf();
        for part in prefix {
            base.push(part);
        }
        let identities = entry_identities(vec![base.join(name)]).await;
        let Some(name_ident) = identities[0].as_ref() else {
            return AliasMatch::None;
        };
        let paths: Vec<PathBuf> = self.children.keys().map(|key| base.join(key)).collect();
        let identities = entry_identities(paths).await;
        let mut matched = None;
        for ((_, child), identity) in self.children.iter().zip(identities.iter()) {
            if identity.as_ref() == Some(name_ident) {
                if matched.is_some() {
                    // Ambiguous aliases between configured rules must not
                    // silently pick whichever rule happens to come first.
                    return AliasMatch::Ambiguous;
                }
                matched = Some(child);
            }
        }
        match matched {
            Some(child) => AliasMatch::Matched(child),
            None => AliasMatch::None,
        }
    }
    pub fn child_names(&self) -> Vec<&String> {
        self.children.keys().collect()
    }
    pub fn entry_paths(&self, base: &Path) -> Vec<PathBuf> {
        if !self.perm().indexonly() {
            return vec![base.to_path_buf()];
        }
        let mut output = vec![];
        self.entry_paths_impl(&mut output, base);
        output
    }
    pub(crate) fn entry_paths_impl(&self, output: &mut Vec<PathBuf>, base: &Path) {
        for (name, child) in self.children.iter() {
            let base = base.join(name);
            if child.perm().indexonly() {
                child.entry_paths_impl(output, &base);
            } else {
                output.push(base)
            }
        }
    }
}

/// Intersect the permissions of two rule subtrees at the same filesystem
/// location. A path may only be accessed when both the request path and its
/// canonical target allow it, so each permission is the stricter of the two.
pub(crate) fn intersect_access_trees(a: &AccessPaths, b: &AccessPaths) -> AccessPaths {
    intersect_access_nodes(
        Some(a),
        AccessPerm::IndexOnly,
        Some(b),
        AccessPerm::IndexOnly,
    )
}

pub(crate) fn intersect_access_nodes(
    a: Option<&AccessPaths>,
    a_inherited: AccessPerm,
    b: Option<&AccessPaths>,
    b_inherited: AccessPerm,
) -> AccessPaths {
    let a_nodes: Vec<&AccessPaths> = a.into_iter().collect();
    let b_nodes: Vec<&AccessPaths> = b.into_iter().collect();
    intersect_access_node_groups(&a_nodes, a_inherited, &b_nodes, b_inherited)
}

/// Intersect nodes at the same filesystem location by exact child key.
///
/// Child keys that merely alias on a folding filesystem are not grouped here;
/// configuration collisions are a documented deployment limitation.
pub(crate) fn intersect_access_node_groups(
    a_nodes: &[&AccessPaths],
    a_inherited: AccessPerm,
    b_nodes: &[&AccessPaths],
    b_inherited: AccessPerm,
) -> AccessPaths {
    let effective_perm = |nodes: &[&AccessPaths], inherited: AccessPerm| {
        nodes
            .iter()
            .map(|node| {
                if node.perm.indexonly() {
                    inherited
                } else {
                    node.perm
                }
            })
            .min()
            .unwrap_or(inherited)
    };
    let a_perm = effective_perm(a_nodes, a_inherited);
    let b_perm = effective_perm(b_nodes, b_inherited);

    let mut names: Vec<&str> = vec![];
    for node in a_nodes.iter().chain(b_nodes.iter()) {
        for name in node.children.keys() {
            if !names.contains(&name.as_str()) {
                names.push(name);
            }
        }
    }

    let mut children = IndexMap::with_capacity(names.len());
    for name in names {
        let mut child_a_nodes: Vec<&AccessPaths> = vec![];
        let mut child_b_nodes: Vec<&AccessPaths> = vec![];
        for node in a_nodes {
            if let Some(child) = node.children.get(name) {
                if !child_a_nodes.iter().any(|v| std::ptr::eq(*v, child)) {
                    child_a_nodes.push(child);
                }
            }
        }
        for node in b_nodes {
            if let Some(child) = node.children.get(name) {
                if !child_b_nodes.iter().any(|v| std::ptr::eq(*v, child)) {
                    child_b_nodes.push(child);
                }
            }
        }
        let merged = intersect_access_node_groups(&child_a_nodes, a_perm, &child_b_nodes, b_perm);
        children.insert(name.to_string(), merged);
    }
    AccessPaths {
        perm: a_perm.min(b_perm),
        children,
    }
}

/// Effective permission of an entry below a guarded path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryAccess {
    pub perm: AccessPerm,
    /// Whether the subtree rooted at the entry contains a rule stricter than
    /// read-write. For directories this blocks recursive delete and move.
    /// [`AccessPaths::entry_access`] only sets this for read-write entries, but
    /// callers may downgrade `perm` afterwards without clearing it.
    pub restricted: bool,
    /// Whether the access rules allow deleting the entry itself. For a final
    /// symlink this depends on the link path rather than its target, so it can
    /// remain true even when `perm` follows a read-only target.
    pub deletable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum AccessPerm {
    #[default]
    IndexOnly,
    ReadOnly,
    ReadWrite,
}

impl AccessPerm {
    pub fn indexonly(self) -> bool {
        self == AccessPerm::IndexOnly
    }
    pub fn readwrite(self) -> bool {
        self == AccessPerm::ReadWrite
    }
}

pub(crate) enum AliasMatch<'a> {
    None,
    Matched(&'a AccessPaths),
    Ambiguous,
}

/// Failure to resolve a path against the permission tree.
pub(crate) enum ResolveError {
    /// No configured rule matched; carries the permission inherited from ancestors.
    Unmatched(AccessPerm),
    /// Multiple configured rules alias to the same directory entry; deny.
    Ambiguous,
}

pub(crate) fn is_valid_access_path(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
        if part.contains(['\\', '\0']) {
            return false;
        }
        if cfg!(windows) && !is_valid_new_component(part) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_access_paths() {
        let mut paths = AccessPaths::default();
        paths.add("/dir1", AccessPerm::ReadWrite);
        paths.add("/dir2/dir21", AccessPerm::ReadWrite);
        paths.add("/dir2/dir21/dir211", AccessPerm::ReadOnly);
        paths.add("/dir2/dir22", AccessPerm::ReadOnly);
        paths.add("/dir2/dir22/dir221", AccessPerm::ReadWrite);
        paths.add("/dir2/dir23/dir231", AccessPerm::ReadWrite);
        assert_eq!(
            paths.entry_paths(Path::new("/tmp")),
            [
                "/tmp/dir1",
                "/tmp/dir2/dir21",
                "/tmp/dir2/dir22",
                "/tmp/dir2/dir23/dir231",
            ]
            .iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>()
        );
        assert_eq!(
            paths
                .find("dir2", None)
                .await
                .map(|v| v.entry_paths(Path::new("/tmp/dir2"))),
            Some(
                [
                    "/tmp/dir2/dir21",
                    "/tmp/dir2/dir22",
                    "/tmp/dir2/dir23/dir231"
                ]
                .iter()
                .map(PathBuf::from)
                .collect::<Vec<_>>()
            )
        );
        assert_eq!(
            paths.find("dir1/file", None).await,
            Some(AccessPaths::new(AccessPerm::ReadWrite))
        );
        assert_eq!(
            paths.find("dir2/dir21/file", None).await,
            Some(AccessPaths::new(AccessPerm::ReadWrite))
        );
        assert_eq!(
            paths.find("dir2/dir21/dir211/file", None).await,
            Some(AccessPaths::new(AccessPerm::ReadOnly))
        );
        assert_eq!(
            paths.find("dir2/dir22/file", None).await,
            Some(AccessPaths::new(AccessPerm::ReadOnly))
        );
        assert_eq!(
            paths.find("dir2/dir22/dir221/file", None).await,
            Some(AccessPaths::new(AccessPerm::ReadWrite))
        );
        assert_eq!(paths.find("dir2/dir23/file", None).await, None);
        assert_eq!(
            paths.find("dir2/dir23//dir231/file", None).await,
            Some(AccessPaths::new(AccessPerm::ReadWrite))
        );
    }

    #[tokio::test]
    async fn test_has_stricter_descendant() {
        let mut paths = AccessPaths::default();
        paths.add("/", AccessPerm::ReadWrite);
        paths.add("/dir1", AccessPerm::ReadWrite);
        paths.add("/dir1/protected", AccessPerm::ReadOnly);
        paths.add("/dir1/open", AccessPerm::ReadWrite);
        paths.add("/dir2/deep/protected", AccessPerm::ReadOnly);

        let guarded = paths.guard("", &Method::DELETE, None).await.unwrap();
        // A stricter rule below a writable path must be found.
        assert!(guarded.has_stricter_descendant(AccessPerm::ReadWrite));

        let guarded = paths.guard("dir1", &Method::DELETE, None).await.unwrap();
        assert!(guarded.has_stricter_descendant(AccessPerm::ReadWrite));

        // Intermediate index-only nodes inherit the writable permission.
        let guarded = paths.guard("dir2", &Method::DELETE, None).await.unwrap();
        assert!(guarded.has_stricter_descendant(AccessPerm::ReadWrite));

        // Nothing stricter below a fully writable path.
        let guarded = paths
            .guard("dir1/open", &Method::DELETE, None)
            .await
            .unwrap();
        assert!(!guarded.has_stricter_descendant(AccessPerm::ReadWrite));

        // A path without configured rules has nothing to protect.
        let guarded = paths.guard("unknown", &Method::DELETE, None).await.unwrap();
        assert!(!guarded.has_stricter_descendant(AccessPerm::ReadWrite));

        // Read-only requests are not affected by read-only descendants.
        let guarded = paths.guard("dir1", &Method::GET, None).await.unwrap();
        assert!(!guarded.has_stricter_descendant(AccessPerm::ReadOnly));
    }

    #[tokio::test]
    async fn test_entry_access() {
        let mut paths = AccessPaths::default();
        paths.add("/", AccessPerm::ReadWrite);
        paths.add("/dir1", AccessPerm::ReadOnly);
        paths.add("/dir2/protected", AccessPerm::ReadOnly);
        paths.add("/dir3/open", AccessPerm::ReadWrite);
        paths.add("/dir4", AccessPerm::ReadOnly);
        paths.add("/dir4/open", AccessPerm::ReadWrite);

        assert_eq!(
            paths.entry_access("dir1", &[], None).await,
            EntryAccess {
                perm: AccessPerm::ReadOnly,
                restricted: false,
                deletable: false,
            }
        );
        // A writable directory with a read-only descendant cannot be removed.
        assert_eq!(
            paths.entry_access("dir2", &[], None).await,
            EntryAccess {
                perm: AccessPerm::ReadWrite,
                restricted: true,
                deletable: true,
            }
        );
        // Intermediate index-only nodes inherit their parent's permission.
        assert_eq!(
            paths.entry_access("dir3", &[], None).await,
            EntryAccess {
                perm: AccessPerm::ReadWrite,
                restricted: false,
                deletable: true,
            }
        );
        assert_eq!(
            paths.entry_access("unknown", &[], None).await,
            EntryAccess {
                perm: AccessPerm::ReadWrite,
                restricted: false,
                deletable: true,
            }
        );

        // Direct children resolve from the guarded node, including a writable
        // child below a read-only parent.
        let guarded = paths.guard("dir2", &Method::GET, None).await.unwrap();
        assert_eq!(
            guarded.entry_access("protected", &["dir2"], None).await,
            EntryAccess {
                perm: AccessPerm::ReadOnly,
                restricted: false,
                deletable: false,
            }
        );
        let guarded = paths.guard("dir4", &Method::GET, None).await.unwrap();
        assert_eq!(
            guarded.entry_access("open", &["dir4"], None).await,
            EntryAccess {
                perm: AccessPerm::ReadWrite,
                restricted: false,
                deletable: true,
            }
        );
    }

    #[tokio::test]
    async fn test_missing_names_use_exact_lexical_matching() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("public/file.txt").write_str("x").unwrap();
        dir.child("123").create_dir_all().unwrap();

        // Missing names have no directory-entry identity. They inherit the
        // parent permission instead of being predicted to alias a rule.
        let mut paths = AccessPaths::default();
        paths.add("/", AccessPerm::ReadOnly);
        paths.add("/public", AccessPerm::ReadWrite);
        paths.add("/Café", AccessPerm::ReadWrite);
        let root = Some(dir.path());
        for path in ["x~", "秘密", "Cafe\u{301}"] {
            assert_eq!(
                paths.find(path, root).await,
                Some(AccessPaths::new(AccessPerm::ReadOnly)),
                "{path}"
            );
        }
        // On a case-insensitive filesystem `PUBLIC` is not a missing name but
        // an existing alias of `public`, so it legitimately matches that rule.
        if std::fs::symlink_metadata(dir.path().join("PUBLIC")).is_err() {
            assert_eq!(
                paths.find("PUBLIC", root).await,
                Some(AccessPaths::new(AccessPerm::ReadOnly))
            );
        }
        // Existing entries still match their exact rules.
        assert_eq!(
            paths.find("public", root).await,
            Some(AccessPaths::new(AccessPerm::ReadWrite))
        );
    }

    #[tokio::test]
    async fn test_find_alias() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("dir1/test.txt").write_str("x").unwrap();
        dir.child("dir1/other.txt").write_str("x").unwrap();
        dir.child("Protected/file.txt").write_str("x").unwrap();

        let mut paths = AccessPaths::default();
        paths.add("/", AccessPerm::ReadWrite);
        paths.add("/dir1/test.txt", AccessPerm::ReadOnly);
        paths.add("/Protected", AccessPerm::ReadOnly);

        let root = Some(dir.path());
        // exact spellings
        assert_eq!(
            paths.find("dir1/test.txt", root).await,
            Some(AccessPaths::new(AccessPerm::ReadOnly))
        );
        // an unrelated sibling still inherits the parent permission
        assert_eq!(
            paths.find("dir1/other.txt", root).await,
            Some(AccessPaths::new(AccessPerm::ReadWrite))
        );

        // Missing alias spellings are not predicted; they inherit the parent
        // permission. On case-insensitive filesystems these spellings name
        // existing entries and are matched by entry identity instead.
        if std::fs::symlink_metadata(dir.path().join("dir1/TEST.TXT")).is_err() {
            assert_eq!(
                paths.find("dir1/TEST.TXT", root).await,
                Some(AccessPaths::new(AccessPerm::ReadWrite))
            );
        }
        if std::fs::symlink_metadata(dir.path().join("PROTECTED/file.txt")).is_err() {
            assert_eq!(
                paths.find("PROTECTED/file.txt", root).await,
                Some(AccessPaths::new(AccessPerm::ReadWrite))
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_find_alias_matches_existing_entry_identity() {
        let dir = assert_fs::TempDir::new().unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, "SECRET").unwrap();
        // A second existing directory entry with the same inode proves an
        // alias without dufs having to model filesystem name folding.
        std::fs::hard_link(&secret, dir.path().join("alias.txt")).unwrap();

        let mut paths = AccessPaths::default();
        paths.add("/", AccessPerm::ReadWrite);
        paths.add("/secret.txt", AccessPerm::ReadOnly);

        assert_eq!(
            paths.find("alias.txt", Some(dir.path())).await,
            Some(AccessPaths::new(AccessPerm::ReadOnly))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_find_alias_does_not_match_symlink_target() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("actual/file.txt").write_str("ACTUAL").unwrap();
        symlink("actual", dir.path().join("Link")).unwrap();
        dir.child("target/file.txt").write_str("TARGET").unwrap();
        dir.child("资料").create_dir_all().unwrap();
        symlink("target", dir.path().join("链接")).unwrap();

        let mut paths = AccessPaths::default();
        paths.add("/", AccessPerm::ReadOnly);
        paths.add("/Link", AccessPerm::ReadWrite);
        paths.add("/链接", AccessPerm::ReadWrite);

        let root = Some(dir.path());
        // A rule for a symlink must not authorize its target through entry
        // identity matching.
        assert_eq!(
            paths.find("actual/file.txt", root).await,
            Some(AccessPaths::new(AccessPerm::ReadOnly))
        );
        assert_eq!(
            paths.find("target/file.txt", root).await,
            Some(AccessPaths::new(AccessPerm::ReadOnly))
        );
        // The link itself still matches its exact rule.
        assert_eq!(
            paths.find("Link/file.txt", root).await,
            Some(AccessPaths::new(AccessPerm::ReadWrite))
        );
    }

    #[tokio::test]
    async fn test_intersect_access_merges_exact_child_keys() {
        let mut request = AccessPaths::default();
        request.add("/", AccessPerm::ReadWrite);
        request.add("/public/link/Foo", AccessPerm::ReadWrite);
        let mut target = AccessPaths::default();
        target.add("/", AccessPerm::ReadWrite);
        target.add("/secret/Foo", AccessPerm::ReadOnly);
        target.add("/secret/baz", AccessPerm::ReadOnly);

        let request_node = request
            .guard("public/link", &Method::GET, None)
            .await
            .unwrap();
        let target_node = target.guard("secret", &Method::GET, None).await.unwrap();
        let merged = intersect_access_trees(&request_node, &target_node);

        assert_eq!(
            merged.entry_access("Foo", &[], None).await.perm,
            AccessPerm::ReadOnly
        );
        assert_eq!(
            merged.entry_access("baz", &[], None).await.perm,
            AccessPerm::ReadOnly
        );

        // Unrelated siblings keep their own permissions.
        let mut other = AccessPaths::default();
        other.add("/", AccessPerm::ReadWrite);
        other.add("/secret/bar", AccessPerm::ReadOnly);
        let other_node = other.guard("secret", &Method::GET, None).await.unwrap();
        let merged = intersect_access_trees(&request_node, &other_node);
        assert_eq!(
            merged.entry_access("Foo", &[], None).await.perm,
            AccessPerm::ReadWrite
        );
        assert_eq!(
            merged.entry_access("bar", &[], None).await.perm,
            AccessPerm::ReadOnly
        );
    }

    #[tokio::test]
    async fn test_guard_rejects_ntfs_stream_paths_on_windows() {
        let mut paths = AccessPaths::default();
        paths.add("/", AccessPerm::ReadWrite);
        paths.add("/dir1/test.txt", AccessPerm::ReadOnly);

        for path in [
            "dir1/test.txt:seedstream",
            "dir1/test.txt:stream:$DATA",
            "dir1/test.txt::$DATA",
            "dir1/TEST.TXT:stream",
        ] {
            let guarded = paths.guard(path, &Method::PUT, None).await;
            if cfg!(windows) {
                assert!(guarded.is_none(), "stream path `{path}` was allowed");
            } else {
                assert!(
                    guarded.is_some(),
                    "colon is a valid Unix file name character"
                );
            }
        }
    }

    #[test]
    fn merge_enforces_depth_and_permission_limits() {
        let mut paths = AccessPaths::default();
        let deep = |depth: usize| format!("/{}:rw", vec!["d"; depth].join("/"));
        assert!(paths.merge(&deep(MAX_ACCESS_PATH_DEPTH)).is_some());
        assert!(AccessPaths::default()
            .merge(&deep(MAX_ACCESS_PATH_DEPTH + 1))
            .is_none());
        assert!(AccessPaths::default().merge("/:rwx").is_none());
        assert!(AccessPaths::default().merge("/:rw,/:ro").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn entry_access_fails_closed_on_ambiguous_hardlink_alias() {
        use assert_fs::prelude::*;
        let dir = assert_fs::TempDir::new().unwrap();
        let secret = dir.child("secret.txt");
        secret.write_str("secret").unwrap();
        std::fs::hard_link(secret.path(), dir.child("alias.txt").path()).unwrap();
        std::fs::hard_link(secret.path(), dir.child("probe.txt").path()).unwrap();

        let mut paths = AccessPaths::default();
        paths.merge("/secret.txt:ro,/alias.txt:rw").unwrap();
        let access = paths.entry_access("probe.txt", &[], Some(dir.path())).await;
        assert_eq!(access.perm, AccessPerm::IndexOnly);
        assert!(!access.deletable);
        assert!(!access.restricted);
    }
}
