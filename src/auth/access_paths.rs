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
            self.try_add(path, perm).ok()?;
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
            .any(|child| child.has_conflicting_names())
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
    pub(crate) fn try_add(&mut self, path: &str, perm: AccessPerm) -> Result<(), ()> {
        let path = path.trim_matches('/');
        if path.is_empty() {
            if self.perm != AccessPerm::IndexOnly && self.perm != perm {
                return Err(());
            }
            self.perm = perm;
            return Ok(());
        }
        let parts: Vec<&str> = path.split('/').collect();
        self.try_add_impl(&parts, perm)
    }
    pub(crate) fn try_add_impl(&mut self, parts: &[&str], perm: AccessPerm) -> Result<(), ()> {
        if parts.is_empty() {
            if self.perm != AccessPerm::IndexOnly && self.perm != perm {
                return Err(());
            }
            self.perm = perm;
            return Ok(());
        }
        let name = parts[0];
        if name.is_empty() || name == "." || name == ".." {
            return Err(());
        }
        let key = if self.children.contains_key(name) {
            name.to_string()
        } else if self
            .children
            .keys()
            .any(|key| name_collision_key(key) == name_collision_key(name))
        {
            return Err(());
        } else {
            name.to_string()
        };
        let child = self.children.entry(key).or_default();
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
    /// This drops the configured children of the matched node and is used by
    /// unit tests only; production callers use [`Self::guard`], which keeps
    /// them so recursive operations can inspect the subtree.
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
        let parts: Vec<&str> = path
            .trim_matches('/')
            .split('/')
            .filter(|v| !v.is_empty())
            .collect();
        let mut perm = self.perm;
        let mut paths = self;
        let mut base: Vec<&str> = prefix.to_vec();
        for name in parts {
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
        let Some(root) = root else {
            return AliasMatch::None;
        };
        if contains_ntfs_stream_syntax(name) {
            return AliasMatch::None;
        }
        let Some(name_ident) = path_identity(root, prefix, name).await else {
            return AliasMatch::None;
        };
        let mut matched = None;
        for (key, child) in &self.children {
            if path_identity(root, prefix, key)
                .await
                .is_some_and(|v| v == name_ident)
            {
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
    pub fn indexonly(&self) -> bool {
        self == &AccessPerm::IndexOnly
    }
    pub fn readwrite(&self) -> bool {
        self == &AccessPerm::ReadWrite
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
