#[cfg(test)]
use crate::args::DEFAULT_DIGEST_AUTH_TIMEOUT;
use crate::{
    args::Args,
    path_utils::{is_symlink_entry, path_identity, resolve_target_rel, ResolvedTarget},
    server::Response,
    utils::{
        contains_ntfs_stream_syntax, is_valid_new_component, name_collision_key, names_conflict,
        unix_now,
    },
};

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{ed25519::signature::Signer, Signature, SigningKey};
use headers::HeaderValue;
use hyper::{header::WWW_AUTHENTICATE, Method};
use indexmap::IndexMap;
use md5::Context;
use sha2::{Digest, Sha256};
use sha_crypt::PasswordVerifier;
use std::{
    collections::HashMap,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

const REALM: &str = "DUFS";
/// Upper bound on the depth of an auth rule path. The permission tree is built
/// and traversed recursively, so an absurdly deep rule would otherwise risk a
/// stack overflow (which aborts the process under `panic = "abort"`).
const MAX_ACCESS_PATH_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq)]
pub struct AccessControl {
    empty: bool,
    use_hashed_password: bool,
    users: IndexMap<String, (String, AccessPaths)>,
    anonymous: Option<AccessPaths>,
    tokengen_secret: TokengenSecret,
    nonce_secret: NonceSecret,
}

impl Default for AccessControl {
    fn default() -> Self {
        AccessControl {
            empty: true,
            use_hashed_password: false,
            users: IndexMap::new(),
            anonymous: Some(AccessPaths::new(AccessPerm::ReadWrite)),
            tokengen_secret: TokengenSecret::random(),
            nonce_secret: NonceSecret::random(),
        }
    }
}

impl AccessControl {
    pub fn new(raw_rules: &[&str]) -> Result<Self> {
        if raw_rules.is_empty() {
            return Ok(Self::default());
        }
        let new_raw_rules = split_rules(raw_rules);
        let mut use_hashed_password = false;
        let mut annoy_paths = None;
        let mut account_paths_pairs = vec![];
        for rule in &new_raw_rules {
            let (account, paths) =
                split_account_paths(rule).ok_or_else(|| anyhow!("Invalid auth `{rule}`"))?;
            if account.is_empty() {
                if annoy_paths.is_some() {
                    bail!("Invalid auth, no duplicate anonymous rules");
                }
                annoy_paths = Some(paths)
            } else if let Some((user, pass)) = account.split_once(':') {
                if user.is_empty() || pass.is_empty() {
                    bail!("Invalid auth `{rule}`");
                }
                account_paths_pairs.push((user, pass, paths));
            } else {
                bail!("Invalid auth `{rule}`");
            }
        }
        let mut anonymous = None;
        if let Some(paths) = annoy_paths {
            let mut access_paths = AccessPaths::default();
            access_paths
                .merge(paths)
                .ok_or_else(|| anyhow!("Invalid auth value `@{paths}"))?;
            if access_paths.has_conflicting_names() {
                bail!("Ambiguous auth paths `@{paths}`: names may alias on some filesystems");
            }
            anonymous = Some(access_paths);
        }
        let mut users = IndexMap::new();
        for (user, pass, paths) in account_paths_pairs.into_iter() {
            let mut access_paths = AccessPaths::default();
            access_paths
                .merge(paths)
                .ok_or_else(|| anyhow!("Invalid auth value `{user}:{pass}@{paths}"))?;
            if let Some(anon_ap) = &anonymous {
                let orig_user = access_paths.clone();
                access_paths.absorb_anon(
                    anon_ap,
                    &orig_user,
                    AccessPerm::IndexOnly,
                    AccessPerm::IndexOnly,
                );
            }
            if access_paths.has_conflicting_names() {
                bail!("Ambiguous auth paths for `{user}`: names may alias on some filesystems");
            }
            if pass.starts_with("$6$") {
                use_hashed_password = true;
            }
            users.insert(user.to_string(), (pass.to_string(), access_paths));
        }

        Ok(Self {
            empty: false,
            use_hashed_password,
            users,
            anonymous,
            tokengen_secret: TokengenSecret::random(),
            nonce_secret: NonceSecret::random(),
        })
    }

    /// Configure the secret used to sign share tokens. When not configured,
    /// each `AccessControl` instance starts with a random secret.
    pub fn set_tokengen_secret(&mut self, secret: &str) -> Result<()> {
        if secret.trim().is_empty() {
            bail!("Invalid tokengen-secret, must not be empty");
        }
        self.tokengen_secret = TokengenSecret::from_str(secret);
        Ok(())
    }

    /// Configure the secret used to sign Digest authentication nonces.
    /// When not configured, each `AccessControl` instance starts with a random
    /// secret.
    pub fn set_nonce_secret(&mut self, secret: &str) -> Result<()> {
        if secret.trim().is_empty() {
            bail!("Invalid nonce-secret, must not be empty");
        }
        self.nonce_secret = NonceSecret::from_str(secret);
        Ok(())
    }

    pub fn has_users(&self) -> bool {
        !self.users.is_empty()
    }

    /// Whether any access rule is configured, including anonymous-only rules.
    pub fn has_rules(&self) -> bool {
        !self.empty
    }

    /// Returns the guarded `(user, access_paths, via_token, stale)`. `via_token`
    /// is true only when the identity was established by a share token rather
    /// than primary credentials or anonymous access. `stale` is true when the
    /// credentials were valid but the Digest nonce has expired, so the caller
    /// should answer with a `stale=true` challenge instead of a plain 401.
    /// `request_target` is the raw request target from the request line (path
    /// and query), used to bind Digest credentials to the request they were
    /// computed for. `root` is the served directory, used to resolve filesystem
    /// aliases of configured names.
    #[allow(clippy::too_many_arguments)]
    pub async fn guard(
        &self,
        path: &str,
        method: &Method,
        request_target: &str,
        authorization: Option<&HeaderValue>,
        token: Option<&String>,
        root: &Path,
        digest_auth_timeout: Duration,
    ) -> (Option<String>, Option<GuardedAccess>, bool, bool) {
        if self.empty {
            return (
                None,
                Some(GuardedAccess::new(AccessPerm::ReadWrite)),
                false,
                false,
            );
        }

        if method == Method::GET || method == Method::HEAD {
            if let Some(token) = token {
                if let Ok((user, ap)) = self.verify_token(token, path) {
                    return (
                        Some(user),
                        self.guard_with_target(ap, path, method, root).await,
                        true,
                        false,
                    );
                }
            }
        }

        if let Some(authorization) = authorization {
            if let Some(user) = get_auth_user(authorization) {
                if let Some((pass, ap)) = self.users.get(&user) {
                    match check_auth_with_timeout(
                        authorization,
                        method.as_str(),
                        request_target,
                        &user,
                        pass,
                        &self.nonce_secret,
                        digest_auth_timeout,
                    ) {
                        AuthResult::Valid => {
                            if method == Method::OPTIONS {
                                return (
                                    Some(user),
                                    Some(GuardedAccess::new(AccessPerm::ReadOnly)),
                                    false,
                                    false,
                                );
                            }
                            return (
                                Some(user),
                                self.guard_with_target(ap, path, method, root).await,
                                false,
                                false,
                            );
                        }
                        AuthResult::Stale => return (None, None, false, true),
                        AuthResult::Invalid => {}
                    }
                }
            }

            return (None, None, false, false);
        }

        if method == Method::OPTIONS {
            return (
                None,
                Some(GuardedAccess::new(AccessPerm::ReadOnly)),
                false,
                false,
            );
        }

        if let Some(ap) = self.anonymous.as_ref() {
            return (
                None,
                self.guard_with_target(ap, path, method, root).await,
                false,
                false,
            );
        }

        (None, None, false, false)
    }

    /// Resolve `path` against `access_paths` for `method`, and honor explicit
    /// rules for the canonical target when it differs from the request path.
    ///
    /// A request path and the object it resolves to can differ when the path
    /// contains a symbolic link. Only an explicit permission rule on the
    /// target path itself or one of its ancestors restricts the target: without
    /// one, the permission is decided by the request path alone. When the
    /// target has such a rule, the effective permission is the stricter of the
    /// request path and the target, and stricter target descendants still
    /// block recursive operations.
    ///
    /// The target check only applies inside the served root. Content outside
    /// the root has no path rules and keeps being governed by `--external-symlinks`
    /// and the requested path's permission. Targets that cannot be resolved are
    /// denied.
    async fn guard_with_target(
        &self,
        access_paths: &AccessPaths,
        path: &str,
        method: &Method,
        root: &Path,
    ) -> Option<GuardedAccess> {
        let mut target = access_paths.guard(path, method, Some(root)).await?;
        if self.empty || matches!(method.as_str(), "CHECKAUTH" | "LOGOUT") {
            return Some(GuardedAccess::from_paths(target));
        }
        let trimmed = path.trim_matches('/');
        // Removing a final symlink only unlinks the link entry itself; it does
        // not touch or modify the target. The request path's permission and
        // stricter descendant rules under it are still enforced, but the
        // target's permission (and subtree) must not block the unlink,
        // otherwise a read-only target would make the link undeletable. Moving
        // the link can make it available under a new name, so `MOVE` continues
        // to check the target.
        let checks_link_entry = method == Method::DELETE || method.as_str() == "MOVE";
        let is_final_symlink = checks_link_entry && is_symlink_entry(path, root).await;
        let is_final_symlink_delete = is_final_symlink && method == Method::DELETE;
        if is_final_symlink {
            // Both unlinking and renaming a link entry, as a `MOVE` source or
            // destination, act on the real link entry, which may be reached
            // through a symlink parent. Resolve that parent and authorize the
            // canonical link item itself so explicit rules for it (or a
            // writable child under a read-only parent) are honored just like a
            // direct request to the canonical path. This must not depend on
            // where the final link target resolves, since neither operation
            // touches that target.
            self.guard_canonical_link_entry(access_paths, trimmed, method, root)
                .await?;
        }
        match resolve_target_rel(path, root).await {
            ResolvedTarget::Inside(resolved) => {
                if resolved != trimmed && !is_final_symlink_delete {
                    let target_node = access_paths
                        .guard_symlink_target(&resolved, method, Some(root))
                        .await?;
                    // `DELETE` and `MOVE` act on a whole directory. A symlink
                    // parent can make the request path look unrestricted while
                    // the real target contains a stricter rule, so recursive
                    // methods must also inspect the resolved target's subtree.
                    if is_recursive_write(method)
                        && target_node.has_stricter_descendant(AccessPerm::ReadWrite)
                    {
                        return None;
                    }
                    target = intersect_access_trees(&target, &target_node);
                }
            }
            ResolvedTarget::Outside => {}
            ResolvedTarget::Unresolved => return None,
        }
        Some(GuardedAccess::from_paths(target))
    }

    /// Authorize a final link entry reached through one or more symlinked
    /// parent components.
    ///
    /// Unlinking a link entry or accessing it as a `MOVE` source or destination
    /// modifies the real directory entry, which may live under a different
    /// canonical path than the request path. Apply the rules for that canonical
    /// link path (including stricter rules below it) so a writable alias cannot
    /// bypass a rule attached to the actual entry. When the parent is already
    /// canonical the request path's own check has covered this entry, and
    /// targets outside the served root have no path rules.
    async fn guard_canonical_link_entry(
        &self,
        access_paths: &AccessPaths,
        trimmed: &str,
        method: &Method,
        root: &Path,
    ) -> Option<()> {
        let (lexical_parent, link_name) = trimmed
            .rsplit_once('/')
            .map_or(("", trimmed), |(parent, name)| (parent, name));
        match resolve_target_rel(lexical_parent, root).await {
            ResolvedTarget::Inside(resolved_parent) => {
                if resolved_parent != lexical_parent {
                    let canonical_link = if resolved_parent.is_empty() {
                        link_name.to_string()
                    } else {
                        format!("{resolved_parent}/{link_name}")
                    };
                    let canonical_node = access_paths
                        .guard_symlink_target(&canonical_link, method, Some(root))
                        .await?;
                    // A directory symlink still cannot remove a rule that
                    // protects its canonical link path subtree, matching a
                    // direct request to the canonical link.
                    if tokio::fs::metadata(root.join(trimmed))
                        .await
                        .is_ok_and(|meta| meta.is_dir())
                        && canonical_node.has_stricter_descendant(AccessPerm::ReadWrite)
                    {
                        return None;
                    }
                }
                Some(())
            }
            ResolvedTarget::Outside => Some(()),
            ResolvedTarget::Unresolved => None,
        }
    }

    /// Whether the canonical target of `path` contains a rule stricter than
    /// read-write. This is the target-side counterpart of
    /// [`AccessPaths::entry_access`]'s `restricted` flag, used to avoid
    /// advertising recursive delete for a directory behind a link.
    pub async fn target_has_restricted_descendant(
        &self,
        user: Option<&str>,
        path: &str,
        root: &Path,
    ) -> bool {
        if self.empty {
            return false;
        }
        let access_paths = match user {
            Some(user) => match self.users.get(user) {
                Some((_, access_paths)) => access_paths,
                None => return false,
            },
            None => match self.anonymous.as_ref() {
                Some(access_paths) => access_paths,
                None => return false,
            },
        };
        let resolved = match resolve_target_rel(path, root).await {
            ResolvedTarget::Inside(resolved) => resolved,
            // Targets outside the root have no path rules.
            ResolvedTarget::Outside | ResolvedTarget::Unresolved => return false,
        };
        if resolved == path.trim_matches('/') {
            return false;
        }
        match access_paths
            .guard_symlink_target(&resolved, &Method::GET, Some(root))
            .await
        {
            Some(target) => target.has_stricter_descendant(AccessPerm::ReadWrite),
            None => true,
        }
    }

    /// Authorize an additional path for a principal that has already been
    /// authenticated for the current request.
    ///
    /// This is used for secondary request targets such as WebDAV `Destination`
    /// headers. It only checks the already authenticated principal's access
    /// rules and does not validate credentials again.
    pub async fn guard_for(
        &self,
        user: Option<&str>,
        path: &str,
        method: &Method,
        root: &Path,
    ) -> Option<GuardedAccess> {
        if self.empty {
            return Some(GuardedAccess::new(AccessPerm::ReadWrite));
        }
        let access_paths = match user {
            Some(user) => self.users.get(user).map(|(_, access_paths)| access_paths)?,
            None => self.anonymous.as_ref()?,
        };
        self.guard_with_target(access_paths, path, method, root)
            .await
    }

    /// Whether `user` may perform `method` on `path`, including the canonical
    /// target of a symbolic link when that target is inside the served root.
    pub async fn can_access(
        &self,
        user: Option<&str>,
        path: &str,
        method: &Method,
        root: &Path,
    ) -> bool {
        if self.empty {
            return true;
        }
        let access_paths = match user {
            Some(user) => match self.users.get(user) {
                Some((_, access_paths)) => access_paths,
                None => return false,
            },
            None => match self.anonymous.as_ref() {
                Some(access_paths) => access_paths,
                None => return false,
            },
        };
        self.guard_with_target(access_paths, path, method, root)
            .await
            .is_some()
    }

    /// Whether `user` may perform `method` on the regular file at `path`,
    /// including the canonical target of a symbolic link when that target is
    /// inside the served root.
    ///
    /// Unlike [`Self::can_access`], an index-only node is rejected: it grants
    /// traversal through intermediate path components, not permission to read
    /// or otherwise operate on a regular file that happens to have that name.
    pub async fn can_access_file(
        &self,
        user: Option<&str>,
        path: &str,
        method: &Method,
        root: &Path,
    ) -> bool {
        if self.empty {
            return true;
        }
        let access_paths = match user {
            Some(user) => match self.users.get(user) {
                Some((_, access_paths)) => access_paths,
                None => return false,
            },
            None => match self.anonymous.as_ref() {
                Some(access_paths) => access_paths,
                None => return false,
            },
        };
        self.guard_with_target(access_paths, path, method, root)
            .await
            .is_some_and(|access_paths| !access_paths.perm().indexonly())
    }

    /// Whether `user` may read `path` according to the complete rule tree.
    ///
    /// Unlike [`Self::guard`], the check is not scoped to the request path. It
    /// is used for files that are served implicitly, such as the index file
    /// rendered for a directory request or used as the SPA fallback. A share
    /// token's path scope is intentionally not re-applied here: the token
    /// scopes the requested route, while the index file is part of that
    /// route's response.
    pub async fn can_read(&self, user: Option<&str>, path: &str, root: &Path) -> bool {
        self.can_access_file(user, path, &Method::GET, root).await
    }

    pub fn generate_token(
        &self,
        path: &str,
        user: &str,
        token_expiration: Duration,
    ) -> Result<String> {
        let (pass, _) = self
            .users
            .get(user)
            .ok_or_else(|| anyhow!("Not found user '{user}'"))?;
        let expires_in = u64::try_from(token_expiration.as_millis()).unwrap_or(u64::MAX);
        let exp = (unix_now().as_millis() as u64).saturating_add(expires_in);
        let message = format!("{path}:{exp}");
        let signing_key = derive_secret_key(&self.tokengen_secret, user, pass);
        let sig = signing_key.sign(message.as_bytes()).to_bytes();

        let mut raw = Vec::with_capacity(64 + 8 + user.len());
        raw.extend_from_slice(&sig);
        raw.extend_from_slice(&exp.to_be_bytes());
        raw.extend_from_slice(user.as_bytes());

        Ok(hex::encode(raw))
    }

    fn verify_token<'a>(&'a self, token: &str, path: &str) -> Result<(String, &'a AccessPaths)> {
        let raw = hex::decode(token)?;

        if raw.len() < 72 {
            bail!("Invalid token");
        }

        let sig_bytes = &raw[..64];
        let exp_bytes = &raw[64..72];
        let user_bytes = &raw[72..];

        let exp = u64::from_be_bytes(exp_bytes.try_into()?);
        if unix_now().as_millis() as u64 > exp {
            bail!("Token expired");
        }

        let user = std::str::from_utf8(user_bytes)?;
        let (pass, ap) = self
            .users
            .get(user)
            .ok_or_else(|| anyhow!("Not found user '{user}'"))?;

        let sig = Signature::from_bytes(&<[u8; 64]>::try_from(sig_bytes)?);

        let message = format!("{path}:{exp}");
        derive_secret_key(&self.tokengen_secret, user, pass).verify(message.as_bytes(), &sig)?;
        Ok((user.to_string(), ap))
    }
}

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
    paths: AccessPaths,
}

impl GuardedAccess {
    pub fn new(perm: AccessPerm) -> Self {
        Self {
            paths: AccessPaths::new(perm),
        }
    }

    fn from_paths(paths: AccessPaths) -> Self {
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
    perm: AccessPerm,
    children: IndexMap<String, AccessPaths>,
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
    async fn guard_symlink_target(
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
    fn add(&mut self, path: &str, perm: AccessPerm) {
        let _ = self.try_add(path, perm);
    }

    fn try_add(&mut self, path: &str, perm: AccessPerm) -> Result<(), ()> {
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

    fn try_add_impl(&mut self, parts: &[&str], perm: AccessPerm) -> Result<(), ()> {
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
    fn absorb_anon(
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
    async fn resolve<'a>(
        &'a self,
        path: &str,
        root: Option<&Path>,
    ) -> Result<(&'a AccessPaths, AccessPerm), ResolveError> {
        self.resolve_from(path, root, &[]).await
    }

    /// Resolve `path` relative to this node with `prefix` locating it under
    /// `root` for filesystem alias matching.
    async fn resolve_from<'a>(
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

    fn has_stricter_child(&self, inherited: AccessPerm, required: AccessPerm) -> bool {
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
    async fn find_alias<'a>(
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

    fn entry_paths_impl(&self, output: &mut Vec<PathBuf>, base: &Path) {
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
fn intersect_access_trees(a: &AccessPaths, b: &AccessPaths) -> AccessPaths {
    intersect_access_nodes(
        Some(a),
        AccessPerm::IndexOnly,
        Some(b),
        AccessPerm::IndexOnly,
    )
}

fn intersect_access_nodes(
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
fn intersect_access_node_groups(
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

pub fn www_authenticate(res: &mut Response, args: &Args, stale: bool) -> Result<()> {
    if args.auth.use_hashed_password {
        let basic = HeaderValue::from_str(&format!("Basic realm=\"{REALM}\""))?;
        res.headers_mut().insert(WWW_AUTHENTICATE, basic);
    } else {
        let nonce = create_nonce(&args.auth.nonce_secret)?;
        let stale = if stale { ", stale=true" } else { "" };
        let digest = HeaderValue::from_str(&format!(
            "Digest realm=\"{REALM}\", nonce=\"{nonce}\", qop=\"auth\"{stale}"
        ))?;
        let basic = HeaderValue::from_str(&format!("Basic realm=\"{REALM}\""))?;
        res.headers_mut().append(WWW_AUTHENTICATE, digest);
        res.headers_mut().append(WWW_AUTHENTICATE, basic);
    }
    Ok(())
}

pub fn get_auth_user(authorization: &HeaderValue) -> Option<String> {
    if let Some(value) = strip_prefix(authorization.as_bytes(), b"Basic ") {
        let value: Vec<u8> = STANDARD.decode(value).ok()?;
        let parts: Vec<&str> = std::str::from_utf8(&value).ok()?.split(':').collect();
        Some(parts[0].to_string())
    } else if let Some(value) = strip_prefix(authorization.as_bytes(), b"Digest ") {
        let digest_map = to_headermap(value).ok()?;
        let username = digest_map.get(b"username".as_ref())?;
        std::str::from_utf8(username).map(|v| v.to_string()).ok()
    } else {
        None
    }
}

/// Result of checking an `Authorization` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    /// Credentials are valid for this request.
    Valid,
    /// Credentials are valid, but the Digest nonce has expired. The client
    /// should retry with a fresh nonce without re-prompting the user.
    Stale,
    /// Credentials are missing, malformed, or forged.
    Invalid,
}

#[cfg(test)]
fn check_auth(
    authorization: &HeaderValue,
    method: &str,
    request_target: &str,
    auth_user: &str,
    auth_pass: &str,
) -> AuthResult {
    check_auth_with_timeout(
        authorization,
        method,
        request_target,
        auth_user,
        auth_pass,
        &NonceSecret::from_str("test-nonce-secret"),
        DEFAULT_DIGEST_AUTH_TIMEOUT,
    )
}

fn check_auth_with_timeout(
    authorization: &HeaderValue,
    method: &str,
    request_target: &str,
    auth_user: &str,
    auth_pass: &str,
    nonce_secret: &NonceSecret,
    digest_auth_timeout: Duration,
) -> AuthResult {
    if let Some(value) = strip_prefix(authorization.as_bytes(), b"Basic ") {
        let Some(value) = STANDARD.decode(value).ok() else {
            return AuthResult::Invalid;
        };
        let Some((user, pass)) = std::str::from_utf8(&value)
            .ok()
            .and_then(|v| v.split_once(':'))
        else {
            return AuthResult::Invalid;
        };

        if user != auth_user {
            return AuthResult::Invalid;
        }

        if auth_pass.starts_with("$6$") {
            if sha_crypt::ShaCrypt::SHA512
                .verify_password(pass.as_bytes(), auth_pass)
                .is_ok()
            {
                return AuthResult::Valid;
            }
        } else if pass == auth_pass {
            return AuthResult::Valid;
        }

        AuthResult::Invalid
    } else if let Some(value) = strip_prefix(authorization.as_bytes(), b"Digest ") {
        // A stored password hash is not a password. In particular it must not
        // be usable as the HA1 secret for Digest authentication.
        if auth_pass.starts_with("$6$") {
            return AuthResult::Invalid;
        }
        check_digest_auth(
            value,
            method,
            request_target,
            auth_user,
            auth_pass,
            nonce_secret,
            digest_auth_timeout,
        )
        .unwrap_or(AuthResult::Invalid)
    } else {
        AuthResult::Invalid
    }
}

/// Verify a Digest `Authorization` header. Returns `None` for malformed input;
/// `check_auth` maps that to [`AuthResult::Invalid`].
fn check_digest_auth(
    value: &[u8],
    method: &str,
    request_target: &str,
    auth_user: &str,
    auth_pass: &str,
    nonce_secret: &NonceSecret,
    digest_auth_timeout: Duration,
) -> Option<AuthResult> {
    let digest_map = to_headermap(value).ok()?;
    let username = digest_map
        .get(b"username".as_ref())
        .and_then(|b| std::str::from_utf8(b).ok())?;
    let nonce = digest_map.get(b"nonce".as_ref())?;
    let user_response = digest_map.get(b"response".as_ref())?;
    let uri = digest_map.get(b"uri".as_ref())?;

    // RFC 7616 §3.4.6: the `uri` directive must designate the resource
    // actually being requested. Without this check a captured header would
    // authenticate a request for any other path that uses the same method.
    if std::str::from_utf8(uri).ok()? != request_target {
        return Some(AuthResult::Invalid);
    }
    if auth_user != username {
        return Some(AuthResult::Invalid);
    }

    // `Ok(false)` means the nonce is authentic but expired. The response is
    // still verified below so an expired nonce can be answered with
    // `stale=true` instead of forcing the client to prompt the user again.
    let nonce_valid = match validate_nonce(nonce, nonce_secret, digest_auth_timeout) {
        Ok(v) => v,
        Err(_) => return Some(AuthResult::Invalid),
    };

    let mut h = Context::new();
    h.consume(format!("{auth_user}:{REALM}:{auth_pass}").as_bytes());
    let auth_pass = format!("{:x}", h.finalize());

    let mut ha = Context::new();
    ha.consume(method);
    ha.consume(b":");
    ha.consume(uri);
    let ha = format!("{:x}", ha.finalize());

    let qop = *digest_map.get(b"qop".as_ref())?;
    if qop != b"auth" {
        return Some(AuthResult::Invalid);
    }
    // `nc` and `cnonce` are mandatory for qop=auth (RFC 7616 §3.4.1) and are
    // part of the response digest.
    let nc = digest_map.get(b"nc".as_ref())?;
    if nc.len() != 8 || !nc.iter().all(u8::is_ascii_hexdigit) {
        return Some(AuthResult::Invalid);
    }
    let cnonce = digest_map.get(b"cnonce".as_ref())?;

    let mut c = Context::new();
    c.consume(&auth_pass);
    c.consume(b":");
    c.consume(nonce);
    c.consume(b":");
    c.consume(nc);
    c.consume(b":");
    c.consume(cnonce);
    c.consume(b":");
    c.consume(qop);
    c.consume(b":");
    c.consume(&*ha);
    let correct_response = format!("{:x}", c.finalize());

    if correct_response.as_bytes() != *user_response {
        return Some(AuthResult::Invalid);
    }

    if !nonce_valid {
        // The digest is valid but the nonce is too old. A compliant client
        // retries with the fresh nonce and does not re-prompt the user.
        return Some(AuthResult::Stale);
    }

    Some(AuthResult::Valid)
}

#[derive(Clone, PartialEq, Eq)]
struct TokengenSecret([u8; 32]);

impl fmt::Debug for TokengenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokengenSecret(..)")
    }
}

fn random_secret() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes
}

impl TokengenSecret {
    fn random() -> Self {
        Self(random_secret())
    }

    fn from_str(secret: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"dufs-tokengen-secret-v1\0");
        hasher.update(secret.as_bytes());
        Self(hasher.finalize().into())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct NonceSecret([u8; 32]);

impl fmt::Debug for NonceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceSecret(..)")
    }
}

impl NonceSecret {
    fn random() -> Self {
        Self(random_secret())
    }

    fn from_str(secret: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"dufs-nonce-secret-v1\0");
        hasher.update(secret.as_bytes());
        Self(hasher.finalize().into())
    }

    fn tag(&self, secs: u32, random: u64) -> [u8; 32] {
        let mut data = [0u8; 12];
        data[..4].copy_from_slice(&secs.to_be_bytes());
        data[4..].copy_from_slice(&random.to_be_bytes());
        hmac_sha256(&self.0, &data)
    }
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    key_block[..key.len()].copy_from_slice(key);
    let mut ipad = [0x36; BLOCK_SIZE];
    let mut opad = [0x5c; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn derive_secret_key(secret: &TokengenSecret, user: &str, pass: &str) -> SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(b"dufs-tokengen-key-v1\0");
    hasher.update(secret.0);
    hasher.update((user.len() as u64).to_be_bytes());
    hasher.update(user.as_bytes());
    hasher.update((pass.len() as u64).to_be_bytes());
    hasher.update(pass.as_bytes());
    SigningKey::from_bytes(&hasher.finalize().into())
}

/// Layout of a digest nonce: 8 hex digits of time, 16 hex digits of randomness
/// and 26 hex digits of HMAC. The random part keeps every challenge unique.
const NONCE_TIME_LEN: usize = 8;
const NONCE_RANDOM_LEN: usize = 16;
const NONCE_HASH_LEN: usize = 26;
const NONCE_HASH_OFFSET: usize = NONCE_TIME_LEN + NONCE_RANDOM_LEN;
const NONCE_LEN: usize = NONCE_HASH_OFFSET + NONCE_HASH_LEN;

const NONCE_MAX_CLOCK_SKEW_SECS: i64 = 2;

/// Check if a nonce is still valid.
/// Return an error if it was never valid
fn validate_nonce(
    nonce: &[u8],
    nonce_secret: &NonceSecret,
    digest_auth_timeout: Duration,
) -> Result<bool> {
    validate_nonce_at(
        nonce,
        nonce_secret,
        digest_auth_timeout,
        unix_now().as_secs() as i64,
    )
}

fn validate_nonce_at(
    nonce: &[u8],
    nonce_secret: &NonceSecret,
    digest_auth_timeout: Duration,
    secs_now: i64,
) -> Result<bool> {
    if nonce.len() != NONCE_LEN || !nonce.iter().all(u8::is_ascii_hexdigit) {
        bail!("invalid nonce");
    }
    //parse hex
    let n = std::str::from_utf8(nonce)?;
    //get time and randomness
    if let (Ok(secs_nonce), Ok(random)) = (
        u32::from_str_radix(&n[..NONCE_TIME_LEN], 16),
        u64::from_str_radix(&n[NONCE_TIME_LEN..NONCE_HASH_OFFSET], 16),
    ) {
        //check tag before evaluating time so clock skew never turns an authentic nonce into an invalid one
        let tag = hex::encode(nonce_secret.tag(secs_nonce, random));
        if constant_time_eq(
            &tag.as_bytes()[..NONCE_HASH_LEN],
            &n.as_bytes()[NONCE_HASH_OFFSET..],
        ) {
            let age = secs_now - i64::from(secs_nonce);
            if age < -NONCE_MAX_CLOCK_SKEW_SECS {
                bail!("nonce timestamp too far in future");
            }
            if age < 0 {
                return Ok(true);
            }
            return Ok(Duration::from_secs(age as u64) < digest_auth_timeout);
        }
    }
    bail!("invalid nonce");
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

enum AliasMatch<'a> {
    None,
    Matched(&'a AccessPaths),
    Ambiguous,
}

/// Failure to resolve a path against the permission tree.
enum ResolveError {
    /// No configured rule matched; carries the permission inherited from ancestors.
    Unmatched(AccessPerm),
    /// Multiple configured rules alias to the same directory entry; deny.
    Ambiguous,
}

fn is_valid_access_path(path: &str) -> bool {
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

fn is_readonly_method(method: &Method) -> bool {
    method == Method::GET
        || method == Method::OPTIONS
        || method == Method::HEAD
        || method.as_str() == "PROPFIND"
        || method.as_str() == "CHECKAUTH"
        || method.as_str() == "LOGOUT"
}

/// Methods that operate on every descendant of the request path.
fn is_recursive_write(method: &Method) -> bool {
    method == Method::DELETE || method.as_str() == "MOVE"
}

fn strip_prefix<'a>(search: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let l = prefix.len();
    if search.len() < l {
        return None;
    }
    if &search[..l] == prefix {
        Some(&search[l..])
    } else {
        None
    }
}

fn to_headermap(header: &[u8]) -> Result<HashMap<&[u8], &[u8]>, ()> {
    let mut sep = Vec::new();
    let mut assign = Vec::new();
    let mut i: usize = 0;
    let mut esc = false;
    for c in header {
        match (c, esc) {
            (b'=', false) => assign.push(i),
            (b',', false) => sep.push(i),
            (b'"', false) => esc = true,
            (b'"', true) => esc = false,
            _ => {}
        }
        i += 1;
    }
    sep.push(i);

    i = 0;
    let mut ret = HashMap::new();
    for (&k, &a) in sep.iter().zip(assign.iter()) {
        while header.get(i) == Some(&b' ') {
            i += 1;
        }
        if a <= i || k <= 1 + a || k > header.len() {
            //keys and values must contain one char
            return Err(());
        }
        let key = &header[i..a];
        let val = if header[1 + a] == b'"' && header[k - 1] == b'"' {
            //escaped
            if 2 + a > k - 1 {
                return Err(());
            }
            &header[2 + a..k - 1]
        } else {
            //not escaped
            &header[1 + a..k]
        };
        i = 1 + k;
        ret.insert(key, val);
    }
    Ok(ret)
}

fn create_nonce(nonce_secret: &NonceSecret) -> Result<String> {
    let secs = unix_now().as_secs() as u32;
    let mut random_bytes = [0u8; 8];
    random_bytes.copy_from_slice(&Uuid::new_v4().as_bytes()[..8]);
    let random = u64::from_be_bytes(random_bytes);
    Ok(build_nonce(nonce_secret, secs, random))
}

fn build_nonce(nonce_secret: &NonceSecret, secs: u32, random: u64) -> String {
    let tag = hex::encode(nonce_secret.tag(secs, random));
    format!("{:08x}{:016x}{}", secs, random, &tag[..NONCE_HASH_LEN])
}

fn split_account_paths(s: &str) -> Option<(&str, &str)> {
    let i = s.find("@/")?;
    Some((&s[0..i], &s[i + 1..]))
}

fn split_rules(rules: &[&str]) -> Vec<String> {
    let mut output = vec![];
    for rule in rules {
        let parts: Vec<&str> = rule.split('|').collect();
        let mut rules_list = vec![];
        let mut concated_part = String::new();
        for (i, part) in parts.iter().enumerate() {
            if part.contains("@/") {
                concated_part.push_str(part);
                let mut concated_part_tmp = String::new();
                std::mem::swap(&mut concated_part_tmp, &mut concated_part);
                rules_list.push(concated_part_tmp);
                continue;
            }
            concated_part.push_str(part);
            if i < parts.len() - 1 {
                concated_part.push('|');
            }
        }
        if !concated_part.is_empty() {
            rules_list.push(concated_part)
        }
        output.extend(rules_list);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_account_paths() {
        assert_eq!(
            split_account_paths("user:pass@/:rw"),
            Some(("user:pass", "/:rw"))
        );
        assert_eq!(
            split_account_paths("user:pass@@/:rw"),
            Some(("user:pass@", "/:rw"))
        );
        assert_eq!(
            split_account_paths("user:pass@1@/:rw"),
            Some(("user:pass@1", "/:rw"))
        );
    }

    #[test]
    fn test_reject_ambiguous_and_invalid_auth_paths() {
        for rule in [
            "user:pass@/:rw,/Foo:ro,/foo:rw",
            "user:pass@/:rw,/café:ro,/cafe\u{301}:rw",
            "user:pass@/:rw,/Σ:ro,/ς:rw",
            "user:pass@/:rw,/s:ro,/ſ:rw",
            "user:pass@/:rw,/µ:ro,/μ:rw",
            "user:pass@/:rw,/dir/../secret:ro",
            "user:pass@/:rw,/dir//secret:ro",
            "user:pass@/:rw,/dir\\secret:ro",
            "user:pass@/:rw,/dir:ro,/dir:rw",
            "user:pass@/public,,/other",
            "user:pass@/public,,,,/other",
            "user:pass@/dir:rw,:rw",
            "user:pass@/dir:rw,:ro",
            "@/public,,/other",
            "@/dir:rw,:rw",
            "@/dir:rw,:ro",
            "user@/:rw",
        ] {
            assert!(AccessControl::new(&[rule]).is_err(), "{rule}");
        }
        assert!(AccessControl::new(&["user:pass@/:rw,/dir:ro,/dir/sub:rw"]).is_ok());
        assert!(AccessControl::new(&["@/"]).is_ok());
        assert!(AccessControl::new(&["@/:ro"]).is_ok());
        assert!(AccessControl::new(&["@/:rw"]).is_ok());
    }

    #[test]
    fn test_tokengen_secret() {
        let mut auth = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        auth.set_tokengen_secret("instance-secret").unwrap();
        let token = auth
            .generate_token("index.html", "user", Duration::from_secs(60))
            .unwrap();
        assert!(auth.verify_token(&token, "index.html").is_ok());
        assert!(auth.verify_token(&token, "other.html").is_err());

        let mut same = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        same.set_tokengen_secret("instance-secret").unwrap();
        assert!(same.verify_token(&token, "index.html").is_ok());

        let mut different = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        different.set_tokengen_secret("another-secret").unwrap();
        assert!(different.verify_token(&token, "index.html").is_err());

        let mut changed_password = AccessControl::new(&["user:newpass@/:rw"]).unwrap();
        changed_password
            .set_tokengen_secret("instance-secret")
            .unwrap();
        assert!(changed_password.verify_token(&token, "index.html").is_err());
    }

    #[test]
    fn test_tokengen_secret_default_is_random() {
        let a = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        let b = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        let token = a
            .generate_token("index.html", "user", Duration::from_secs(60))
            .unwrap();
        assert!(a.verify_token(&token, "index.html").is_ok());
        assert!(b.verify_token(&token, "index.html").is_err());
    }

    #[test]
    fn test_tokengen_secret_rejects_empty() {
        let mut auth = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        assert!(auth.set_tokengen_secret("").is_err());
        assert!(auth.set_tokengen_secret("   ").is_err());
    }

    #[test]
    fn test_compact_split_rules() {
        assert_eq!(
            split_rules(&["user1:pass1@/:rw|user2:pass2@/:rw"]),
            ["user1:pass1@/:rw", "user2:pass2@/:rw"]
        );
        assert_eq!(
            split_rules(&["user1:pa|ss1@/:rw|user2:pa|ss2@/:rw"]),
            ["user1:pa|ss1@/:rw", "user2:pa|ss2@/:rw"]
        );
        assert_eq!(
            split_rules(&["user1:pa|ss1@/:rw|@/"]),
            ["user1:pa|ss1@/:rw", "@/"]
        );
    }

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

    #[cfg(unix)]
    #[tokio::test]
    async fn test_guard_caps_request_permission_by_canonical_target() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("public").create_dir_all().unwrap();
        dir.child("locked/secret").write_str("SECRET").unwrap();
        symlink("../locked", dir.path().join("public/link")).unwrap();

        let auth =
            AccessControl::new(&["alice:pass@/:ro,/public:rw,/public/link/child:rw,/locked:ro"])
                .unwrap();
        let (_, paths) = auth.users.get("alice").unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();

        let guarded = auth
            .guard_with_target(paths, "public/link", &Method::GET, &root)
            .await
            .unwrap();
        assert_eq!(guarded.perm(), AccessPerm::ReadOnly);
        assert_eq!(
            guarded
                .entry_access("secret", &["public", "link"], Some(&root))
                .await
                .perm,
            AccessPerm::ReadOnly
        );
        // A writable rule below the requested path cannot override the
        // read-only rule inherited from the canonical target.
        assert_eq!(
            guarded
                .entry_access("child", &["public", "link"], Some(&root))
                .await
                .perm,
            AccessPerm::ReadOnly
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_symlink_target_without_explicit_rule_follows_request_path() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("public").create_dir_all().unwrap();
        dir.child("locked/secret").create_dir_all().unwrap();
        dir.child("locked/secret/inner").write_str("INNER").unwrap();
        dir.child("open/file").write_str("OPEN").unwrap();
        symlink("../locked/secret", dir.path().join("public/link")).unwrap();
        symlink("../open", dir.path().join("public/open-link")).unwrap();

        let auth =
            AccessControl::new(&["alice:pass@/public:rw,/locked/secret/inner:ro,/readonly:ro"])
                .unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        // The link target has no explicit rule of its own or on an ancestor,
        // so the request path governs even though the direct `locked/secret`
        // path only has the default index-only permission.
        assert!(
            auth.can_access_file(Some("alice"), "public/link", &Method::GET, &root)
                .await
        );
        assert!(
            auth.can_access_file(Some("alice"), "public/link", &Method::PUT, &root)
                .await
        );
        assert!(
            !auth
                .can_access_file(Some("alice"), "locked/secret", &Method::GET, &root)
                .await
        );
        // A target descendant rule stays confined to that descendant.
        assert!(
            auth.can_access_file(Some("alice"), "public/link", &Method::GET, &root)
                .await
        );
        assert!(
            auth.can_access_file(Some("alice"), "public/link/inner", &Method::GET, &root)
                .await
        );
        assert!(
            !auth
                .can_access_file(Some("alice"), "public/link/inner", &Method::PUT, &root)
                .await
        );
        // An explicit rule on a target ancestor caps the request path.
        dir.child("readonly/doc").write_str("DOC").unwrap();
        symlink("../readonly/doc", dir.path().join("public/ro-link")).unwrap();
        assert!(
            auth.can_access_file(Some("alice"), "public/ro-link", &Method::GET, &root)
                .await
        );
        assert!(
            !auth
                .can_access_file(Some("alice"), "public/ro-link", &Method::PUT, &root)
                .await
        );
        // A neutral target with explicit descendant rules applies them.
        let guarded = auth
            .guard_with_target(
                &auth.users.get("alice").unwrap().1,
                "public/open-link",
                &Method::GET,
                &root,
            )
            .await
            .unwrap();
        assert_eq!(guarded.perm(), AccessPerm::ReadWrite);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_guard_symlink_target_explicit_root_rule_overrides_default() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("public").create_dir_all().unwrap();
        dir.child("locked/doc").write_str("DOC").unwrap();
        symlink("../locked/doc", dir.path().join("public/link")).unwrap();

        let auth = AccessControl::new(&["alice:pass@/:ro,/public:rw"]).unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        assert!(
            auth.can_access_file(Some("alice"), "public/link", &Method::GET, &root)
                .await
        );
        assert!(
            !auth
                .can_access_file(Some("alice"), "public/link", &Method::PUT, &root)
                .await
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_ambiguous_target_aliases_stay_denied_through_symlink() {
        use assert_fs::prelude::*;
        use std::os::unix::fs::symlink;

        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("public").create_dir_all().unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, "SECRET").unwrap();
        std::fs::hard_link(&secret, dir.path().join("alias.txt")).unwrap();
        std::fs::hard_link(&secret, dir.path().join("c.txt")).unwrap();
        symlink("../c.txt", dir.path().join("public/link")).unwrap();

        let auth =
            AccessControl::new(&["alice:pass@/public:rw,/secret.txt:ro,/alias.txt:rw"]).unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        // The target entry's name resolves to two conflicting configured rules.
        for path in ["c.txt", "public/link"] {
            for method in [Method::GET, Method::PUT] {
                assert!(
                    !auth
                        .can_access_file(Some("alice"), path, &method, &root)
                        .await,
                    "{path} {method}"
                );
            }
        }
        assert!(
            auth.target_has_restricted_descendant(Some("alice"), "public/link", &root)
                .await
        );
    }

    #[test]
    fn test_digest_rejects_hashed_password_and_auth_int() {
        let user = "hashed-user";
        let hash = "$6$salt$hash";
        let nonce = nonce_with_offset(50);
        let auth = digest_authorization(user, hash, &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, hash),
            AuthResult::Invalid
        );

        let user = "auth-int-user";
        let nonce = nonce_with_offset(51);
        let mut ha1 = Context::new();
        ha1.consume(format!("{user}:{REALM}:pass").as_bytes());
        let ha1 = format!("{:x}", ha1.finalize());
        let mut ha2 = Context::new();
        ha2.consume(b"GET:/file.txt");
        let ha2 = format!("{:x}", ha2.finalize());
        let mut resp = Context::new();
        resp.consume(ha1.as_bytes());
        resp.consume(b":");
        resp.consume(nonce.as_bytes());
        resp.consume(b":00000001:0123456789abcdef:auth-int:");
        resp.consume(ha2.as_bytes());
        let response = format!("{:x}", resp.finalize());
        let auth = HeaderValue::from_str(&format!(
            "Digest username=\"{user}\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"/file.txt\", response=\"{response}\", qop=auth-int, nc=00000001, cnonce=\"0123456789abcdef\""
        ))
        .unwrap();
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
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
    fn test_to_headermap() {
        let map = to_headermap(br#"username="user", realm="DUFS", nonce="abc""#).unwrap();
        assert_eq!(map.get(b"username".as_ref()), Some(&b"user".as_ref()));
        assert_eq!(map.get(b"realm".as_ref()), Some(&b"DUFS".as_ref()));
        assert_eq!(map.get(b"nonce".as_ref()), Some(&b"abc".as_ref()));
    }

    #[test]
    fn test_to_headermap_malformed_no_panic() {
        for header in [
            &b"a=\""[..],
            b"a==,",
            b"a=",
            b"=,",
            b"a=\"b",
            b"a=\"\"",
            b"a=\"b\",",
            b"a=\"b\" , c",
            b" , =, \"",
            b"",
            b",",
            b"\"",
        ] {
            // must not panic; the caller treats Err as invalid credentials
            let _ = to_headermap(header);
        }
    }

    #[test]
    fn test_validate_nonce_no_panic() {
        let secret = test_nonce_secret();
        // a multi-byte UTF-8 char straddling the byte-8 boundary must not panic
        let mut nonce = b"0000000".to_vec();
        nonce.extend_from_slice("é".as_bytes());
        nonce.extend_from_slice(&[b'A'; NONCE_LEN - 9]);
        assert_eq!(nonce.len(), NONCE_LEN);
        assert!(validate_nonce(&nonce, &secret, DEFAULT_DIGEST_AUTH_TIMEOUT).is_err());

        assert!(validate_nonce(b"short", &secret, DEFAULT_DIGEST_AUTH_TIMEOUT).is_err());
        assert!(validate_nonce(&[0xff; NONCE_LEN], &secret, DEFAULT_DIGEST_AUTH_TIMEOUT).is_err());

        // a freshly created nonce still validates
        let nonce = create_nonce(&secret).unwrap();
        assert!(matches!(
            validate_nonce(nonce.as_bytes(), &secret, DEFAULT_DIGEST_AUTH_TIMEOUT),
            Ok(true)
        ));

        // nonces minted back to back must differ, even within the same second
        assert_ne!(nonce, create_nonce(&secret).unwrap());
    }

    #[test]
    fn test_nonce_secret_cross_instance() {
        let a = NonceSecret::from_str("shared-nonce-secret");
        let b = NonceSecret::from_str("shared-nonce-secret");
        let other = NonceSecret::from_str("other-secret");
        let nonce = build_nonce(&a, unix_now().as_secs() as u32, 42);
        assert!(validate_nonce(nonce.as_bytes(), &b, DEFAULT_DIGEST_AUTH_TIMEOUT).unwrap());
        assert!(validate_nonce(nonce.as_bytes(), &other, DEFAULT_DIGEST_AUTH_TIMEOUT).is_err());
    }

    #[test]
    fn test_validate_nonce_clock_skew() {
        let secret = test_nonce_secret();
        let now: i64 = 1_700_000_000;
        let timeout = Duration::from_secs(300);

        for skew in 0..=NONCE_MAX_CLOCK_SKEW_SECS {
            let nonce = build_nonce(&secret, (now + skew) as u32, 42);
            assert!(validate_nonce_at(nonce.as_bytes(), &secret, timeout, now).unwrap());
        }

        let far_future = build_nonce(&secret, (now + NONCE_MAX_CLOCK_SKEW_SECS + 1) as u32, 42);
        assert!(validate_nonce_at(far_future.as_bytes(), &secret, timeout, now).is_err());

        let forged_future =
            build_nonce(&NonceSecret::from_str("other-secret"), (now + 1) as u32, 42);
        assert!(validate_nonce_at(forged_future.as_bytes(), &secret, timeout, now).is_err());

        let expired = build_nonce(&secret, (now - timeout.as_secs() as i64) as u32, 42);
        assert!(!validate_nonce_at(expired.as_bytes(), &secret, timeout, now).unwrap());
    }

    #[test]
    fn test_nonce_secret_default_is_random_and_empty_rejected() {
        let a = NonceSecret::random();
        let b = NonceSecret::random();
        assert_ne!(a, b);
        let mut auth = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        assert!(auth.set_nonce_secret("").is_err());
        assert!(auth.set_nonce_secret("   ").is_err());
    }

    #[test]
    fn test_validate_nonce_custom_timeout() {
        let secret = test_nonce_secret();
        let nonce = nonce_with_offset(120);
        assert!(!validate_nonce(nonce.as_bytes(), &secret, Duration::from_secs(60)).unwrap());
        assert!(validate_nonce(nonce.as_bytes(), &secret, Duration::from_secs(300)).unwrap());

        let user = "custom-timeout";
        let auth = digest_authorization(user, "pass", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth_with_timeout(
                &auth,
                "GET",
                "/file.txt",
                user,
                "pass",
                &secret,
                Duration::from_secs(60)
            ),
            AuthResult::Stale
        );
        let valid_nonce = nonce_with_offset(121);
        let auth = digest_authorization(user, "pass", &valid_nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth_with_timeout(
                &auth,
                "GET",
                "/file.txt",
                user,
                "pass",
                &secret,
                Duration::from_secs(300)
            ),
            AuthResult::Valid
        );
    }

    fn test_nonce_secret() -> NonceSecret {
        NonceSecret::from_str("test-nonce-secret")
    }

    /// Mint a valid nonce whose timestamp is `offset` seconds in the past.
    /// Tests use distinct offsets so they do not share nonces.
    fn nonce_with_offset(offset: u32) -> String {
        let secs = (unix_now().as_secs() as u32).saturating_sub(offset);
        let random = offset as u64 + 1;
        build_nonce(&test_nonce_secret(), secs, random)
    }

    fn digest_authorization(
        user: &str,
        pass: &str,
        nonce: &str,
        uri: &str,
        nc: &str,
    ) -> HeaderValue {
        let mut ha1 = Context::new();
        ha1.consume(format!("{user}:{REALM}:{pass}").as_bytes());
        let ha1 = format!("{:x}", ha1.finalize());
        let mut ha2 = Context::new();
        ha2.consume(b"GET:");
        ha2.consume(uri.as_bytes());
        let ha2 = format!("{:x}", ha2.finalize());
        let cnonce = "0123456789abcdef";
        let mut resp = Context::new();
        resp.consume(ha1.as_bytes());
        resp.consume(b":");
        resp.consume(nonce.as_bytes());
        resp.consume(b":");
        resp.consume(nc.as_bytes());
        resp.consume(b":");
        resp.consume(cnonce.as_bytes());
        resp.consume(b":auth:");
        resp.consume(ha2.as_bytes());
        let response = format!("{:x}", resp.finalize());
        HeaderValue::from_str(&format!(
            "Digest username=\"{user}\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{response}\", qop=auth, nc={nc}, cnonce=\"{cnonce}\""
        ))
        .unwrap()
    }

    #[test]
    fn test_digest_binds_uri_to_request_target() {
        let user = "uri-user";
        let nonce = nonce_with_offset(10);
        let auth = digest_authorization(user, "pass", &nonce, "/public/hello.txt", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/public/hello.txt", user, "pass"),
            AuthResult::Valid
        );
        // the same header must not authenticate a different resource
        assert_eq!(
            check_auth(&auth, "GET", "/private/secret.txt", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_digest_binds_query_to_request_target() {
        let user = "query-user";
        let nonce = nonce_with_offset(20);
        let auth = digest_authorization(user, "pass", &nonce, "/dir/?simple", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/dir/?simple", user, "pass"),
            AuthResult::Valid
        );
        // query flags such as ?zip must be covered by the digest too
        assert_eq!(
            check_auth(&auth, "GET", "/dir/?zip", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_digest_replay_is_allowed() {
        let user = "replay-user";
        let nonce = nonce_with_offset(30);
        let auth = digest_authorization(user, "pass", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, "pass"),
            AuthResult::Valid
        );
        // Digest replay protection is intentionally not tracked: replaying the
        // same header while the nonce is valid is accepted.
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, "pass"),
            AuthResult::Valid
        );
        // Counts out of order and repeated are accepted for the same reason.
        let next = digest_authorization(user, "pass", &nonce, "/file.txt", "00000002");
        assert_eq!(
            check_auth(&next, "GET", "/file.txt", user, "pass"),
            AuthResult::Valid
        );
        let older = digest_authorization(user, "pass", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&older, "GET", "/file.txt", user, "pass"),
            AuthResult::Valid
        );
        // malformed / non-8-digit counts are still rejected
        let malformed = digest_authorization(user, "pass", &nonce, "/file.txt", "000003");
        assert_eq!(
            check_auth(&malformed, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_digest_expired_nonce_is_stale() {
        let user = "stale-user";
        let nonce = nonce_with_offset(DEFAULT_DIGEST_AUTH_TIMEOUT.as_secs() as u32 + 60);
        let auth = digest_authorization(user, "pass", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, "pass"),
            AuthResult::Stale
        );

        // Only a valid digest gets the stale hint.
        let wrong_pass = digest_authorization(user, "wrong", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&wrong_pass, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );
        let wrong_uri = digest_authorization(user, "pass", &nonce, "/other.txt", "00000001");
        assert_eq!(
            check_auth(&wrong_uri, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );

        // A forged nonce must never be reported as stale.
        let mut tampered = nonce.into_bytes();
        let last = tampered.last_mut().unwrap();
        *last = if *last == b'0' { b'1' } else { b'0' };
        let tampered = std::str::from_utf8(&tampered).unwrap().to_string();
        let forged = digest_authorization(user, "pass", &tampered, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&forged, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_www_authenticate_stale_flag() {
        let args = Args::default();

        let mut res = Response::default();
        www_authenticate(&mut res, &args, true).unwrap();
        let challenges: Vec<&str> = res
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(challenges.iter().any(|v| v.contains("stale=true")));

        let mut res = Response::default();
        www_authenticate(&mut res, &args, false).unwrap();
        let challenges: Vec<&str> = res
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(challenges.iter().all(|v| !v.contains("stale=true")));
    }
}
