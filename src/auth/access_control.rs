use super::*;

pub struct GuardRequest<'a> {
    pub path: &'a str,
    pub method: &'a Method,
    pub request_target: &'a str,
    pub authorization: Option<&'a HeaderValue>,
    pub token: Option<&'a str>,
    pub root: &'a Path,
    pub digest_auth_timeout: Duration,
}

pub enum GuardOutcome {
    Granted {
        user: Option<String>,
        access: GuardedAccess,
        via_token: bool,
    },
    Unauthorized {
        stale: bool,
    },
    Forbidden,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AccessControl {
    pub(crate) empty: bool,
    pub(crate) use_hashed_password: bool,
    pub(crate) users: IndexMap<String, (String, AccessPaths)>,
    pub(crate) anonymous: Option<AccessPaths>,
    pub(crate) tokengen_secret: TokengenSecret,
    pub(crate) nonce_secret: NonceSecret,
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
        let mut anon_paths = None;
        let mut account_paths_pairs = vec![];
        for rule in &new_raw_rules {
            let (account, paths) =
                split_account_paths(rule).ok_or_else(|| anyhow!("Invalid auth `{rule}`"))?;
            if account.is_empty() {
                if anon_paths.is_some() {
                    bail!("Invalid auth, no duplicate anonymous rules");
                }
                anon_paths = Some(paths)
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
        if let Some(paths) = anon_paths {
            let mut access_paths = AccessPaths::default();
            access_paths
                .merge(paths)
                .ok_or_else(|| anyhow!("Invalid auth value `@{paths}`"))?;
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
                .ok_or_else(|| anyhow!("Invalid auth value `{user}:{pass}@{paths}`"))?;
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
            if users.contains_key(user) {
                bail!(
                    "Invalid auth, duplicate user `{user}`: combine paths with commas in a single rule"
                );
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
        self.tokengen_secret = TokengenSecret::from(secret);
        Ok(())
    }
    /// Configure the secret used to sign Digest authentication nonces.
    /// When not configured, each `AccessControl` instance starts with a random
    /// secret.
    pub fn set_nonce_secret(&mut self, secret: &str) -> Result<()> {
        if secret.trim().is_empty() {
            bail!("Invalid nonce-secret, must not be empty");
        }
        self.nonce_secret = NonceSecret::from(secret);
        Ok(())
    }
    pub fn has_users(&self) -> bool {
        !self.users.is_empty()
    }
    /// Whether any access rule is configured, including anonymous-only rules.
    pub fn has_rules(&self) -> bool {
        !self.empty
    }
    /// Authenticate the request and resolve its effective permissions.
    ///
    /// `request_target` is the raw request target from the request line (path
    /// and query), used to bind Digest credentials to the request they were
    /// computed for. `root` is the served directory, used to resolve filesystem
    /// aliases of configured names. `via_token` in the granted outcome is true
    /// only when the identity was established by a share token rather than
    /// primary credentials or anonymous access. `Unauthorized { stale: true }`
    /// means the credentials were valid but the Digest nonce has expired, so
    /// the caller should answer with a `stale=true` challenge instead of a
    /// plain 401.
    pub async fn guard(&self, request: &GuardRequest<'_>) -> GuardOutcome {
        let path = request.path;
        let method = request.method;
        let root = request.root;
        if self.empty {
            return GuardOutcome::Granted {
                user: None,
                access: GuardedAccess::new(AccessPerm::ReadWrite),
                via_token: false,
            };
        }

        if method == Method::GET || method == Method::HEAD {
            if let Some(token) = request.token {
                if let Ok((user, ap)) = self.verify_token(token, path) {
                    return match self.guard_with_target(ap, path, method, root).await {
                        Some(access) => GuardOutcome::Granted {
                            user: Some(user),
                            access,
                            via_token: true,
                        },
                        None => GuardOutcome::Forbidden,
                    };
                }
            }
        }

        if let Some(authorization) = request.authorization {
            if let Some(user) = get_auth_user(authorization) {
                if let Some((pass, ap)) = self.users.get(&user) {
                    match check_auth_with_timeout(
                        authorization,
                        method.as_str(),
                        request.request_target,
                        &user,
                        pass,
                        &self.nonce_secret,
                        request.digest_auth_timeout,
                    ) {
                        AuthResult::Valid => {
                            return match self.guard_with_target(ap, path, method, root).await {
                                Some(access) => GuardOutcome::Granted {
                                    user: Some(user),
                                    access,
                                    via_token: false,
                                },
                                None => GuardOutcome::Forbidden,
                            };
                        }
                        AuthResult::Stale => return GuardOutcome::Unauthorized { stale: true },
                        AuthResult::Invalid => {}
                    }
                }
            }

            return GuardOutcome::Unauthorized { stale: false };
        }

        if let Some(ap) = self.anonymous.as_ref() {
            if let Some(access) = self.guard_with_target(ap, path, method, root).await {
                return GuardOutcome::Granted {
                    user: None,
                    access,
                    via_token: false,
                };
            }
            if method != Method::OPTIONS {
                return GuardOutcome::Unauthorized { stale: false };
            }
        }

        // OPTIONS remains available without credentials so clients can discover
        // server and WebDAV capabilities before authenticating. Allow is computed
        // from the read-only permission as a conservative default.
        if method == Method::OPTIONS {
            return GuardOutcome::Granted {
                user: None,
                access: GuardedAccess::new(AccessPerm::ReadOnly),
                via_token: false,
            };
        }

        GuardOutcome::Unauthorized { stale: false }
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
    pub(crate) async fn guard_with_target(
        &self,
        access_paths: &AccessPaths,
        path: &str,
        method: &Method,
        root: &Path,
    ) -> Option<GuardedAccess> {
        self.guard_with_target_mode(access_paths, path, method, root, false)
            .await
    }
    async fn guard_with_target_mode(
        &self,
        access_paths: &AccessPaths,
        path: &str,
        method: &Method,
        root: &Path,
        replace_final_symlink: bool,
    ) -> Option<GuardedAccess> {
        let mut target = access_paths.guard(path, method, Some(root)).await?;
        if self.empty || matches!(method.as_str(), "CHECKAUTH" | "LOGOUT") {
            return Some(GuardedAccess::from_paths(target));
        }
        let trimmed = path.trim_matches('/');
        // Removing or replacing a final symlink only acts on the link entry
        // itself; it does not touch or modify the target. The request path's
        // permission and stricter descendant rules under it are still enforced,
        // but the target's permission (and subtree) must not block the unlink,
        // otherwise a read-only target would make the link undeletable. Moving
        // the link can make it available under a new name, so `MOVE` continues
        // to check the target.
        let checks_link_entry = is_recursive_write(method) || replace_final_symlink;
        let is_final_symlink = checks_link_entry && is_symlink_entry(path, root).await;
        let is_final_symlink_entry_only =
            is_final_symlink && (method == Method::DELETE || replace_final_symlink);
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
                if resolved != trimmed && !is_final_symlink_entry_only {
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
    pub(crate) async fn guard_canonical_link_entry(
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
        let Some(access_paths) = self.access_paths_for(user) else {
            return false;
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
        self.guard_for_mode(user, path, method, root, false).await
    }
    /// Authorize a destination that may replace a final symlink entry itself.
    /// The canonical link path is checked, but the link target is not treated
    /// as modified, matching DELETE's final-symlink semantics.
    pub async fn guard_for_entry_replacement(
        &self,
        user: Option<&str>,
        path: &str,
        method: &Method,
        root: &Path,
    ) -> Option<GuardedAccess> {
        self.guard_for_mode(user, path, method, root, true).await
    }
    async fn guard_for_mode(
        &self,
        user: Option<&str>,
        path: &str,
        method: &Method,
        root: &Path,
        replace_final_symlink: bool,
    ) -> Option<GuardedAccess> {
        if self.empty {
            return Some(GuardedAccess::new(AccessPerm::ReadWrite));
        }
        let access_paths = self.access_paths_for(user)?;
        self.guard_with_target_mode(access_paths, path, method, root, replace_final_symlink)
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
        let Some(access_paths) = self.access_paths_for(user) else {
            return false;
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
        let Some(access_paths) = self.access_paths_for(user) else {
            return false;
        };
        self.guard_with_target(access_paths, path, method, root)
            .await
            .is_some_and(|access_paths| !access_paths.perm().indexonly())
    }

    fn access_paths_for(&self, user: Option<&str>) -> Option<&AccessPaths> {
        match user {
            Some(user) => self.users.get(user).map(|(_, access_paths)| access_paths),
            None => self.anonymous.as_ref(),
        }
    }
    /// Whether `user` may read `path` according to the complete rule tree.
    ///
    /// Unlike [`Self::guard`], the check is not scoped to the request path. It
    /// is used for files that are served implicitly, such as the index file
    /// rendered for a directory request. A share token's path scope is
    /// intentionally not re-applied here: the token scopes the requested
    /// directory route, while its index file is part of that route's response.
    /// The SPA fallback is not covered by this exception because it can read
    /// an index file outside the token's route; callers must reject it for
    /// token-authenticated requests.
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
    pub(crate) fn verify_token<'a>(
        &'a self,
        token: &str,
        path: &str,
    ) -> Result<(String, &'a AccessPaths)> {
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

pub(crate) fn is_readonly_method(method: &Method) -> bool {
    matches!(method, &Method::GET | &Method::OPTIONS | &Method::HEAD)
        || matches!(method.as_str(), "PROPFIND" | "CHECKAUTH" | "LOGOUT")
}

/// Methods that may replace a final symlink entry or operate on every
/// descendant of the request path.
pub(crate) fn is_recursive_write(method: &Method) -> bool {
    matches!(method, &Method::DELETE) || matches!(method.as_str(), "MOVE" | "COPY")
}

pub(crate) fn split_account_paths(s: &str) -> Option<(&str, &str)> {
    let i = s.find("@/")?;
    Some((&s[..i], &s[i + 1..]))
}

pub(crate) fn split_rules(rules: &[&str]) -> Vec<String> {
    let mut output = vec![];
    for rule in rules {
        let parts: Vec<&str> = rule.split('|').collect();
        let mut rules_list = vec![];
        let mut concated_part = String::new();
        for (i, part) in parts.iter().enumerate() {
            if part.contains("@/") {
                concated_part.push_str(part);
                rules_list.push(std::mem::take(&mut concated_part));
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
    #[cfg(unix)]
    use assert_fs::prelude::*;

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
    fn test_reject_invalid_rule_syntax_and_duplicate_anonymous() {
        for rules in [
            vec!["@/", "@/"],
            vec!["user:pass@/:rw", "@/", "@/:ro"],
            vec![":pass@/:rw"],
            vec!["user:@/:rw"],
            vec!["user:pass@/:rwx"],
            vec!["user:pass@/:rw,/:ro"],
            vec!["alice:pass@/secret:ro", "alice:pass@/:rw"],
            vec!["alice:$6$salt$hash@/secret:ro", "alice:plain@/:rw"],
        ] {
            assert!(AccessControl::new(&rules).is_err(), "{rules:?}");
        }
    }

    #[tokio::test]
    async fn guard_propagates_stale_digest_nonce() {
        use crate::auth::test_util::*;
        let mut auth = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        auth.nonce_secret = test_nonce_secret();
        let nonce = nonce_with_offset(DEFAULT_DIGEST_AUTH_TIMEOUT.as_secs() as u32 + 60);
        let authorization = digest_authorization("user", "pass", &nonce, "/index.html", "00000001");
        let outcome = auth
            .guard(&GuardRequest {
                path: "index.html",
                method: &Method::GET,
                request_target: "/index.html",
                authorization: Some(&authorization),
                token: None,
                root: Path::new("."),
                digest_auth_timeout: DEFAULT_DIGEST_AUTH_TIMEOUT,
            })
            .await;
        assert!(matches!(
            outcome,
            GuardOutcome::Unauthorized { stale: true }
        ));
    }

    #[tokio::test]
    async fn verify_token_rejects_malformed_and_removed_user() {
        let mut auth = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        auth.set_tokengen_secret("instance-secret").unwrap();
        let token = auth
            .generate_token("index.html", "user", Duration::from_secs(60))
            .unwrap();
        assert!(auth.verify_token("deadbeef", "index.html").is_err());
        assert!(auth
            .verify_token(&token.replace('a', "z"), "index.html")
            .is_err());

        let mut changed = AccessControl::new(&["other:pass@/:rw"]).unwrap();
        changed.set_tokengen_secret("instance-secret").unwrap();
        assert!(changed.verify_token(&token, "index.html").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guard_denies_unresolved_symlink_target() {
        let dir = assert_fs::TempDir::new().unwrap();
        std::os::unix::fs::symlink("loop", dir.path().join("loop")).unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let auth = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        assert!(
            !auth
                .can_access(Some("user"), "loop", &Method::GET, &root)
                .await
        );
        assert!(
            !auth
                .can_access(Some("user"), "loop", &Method::DELETE, &root)
                .await
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guard_token_denies_unresolved_symlink_target() {
        let dir = assert_fs::TempDir::new().unwrap();
        dir.child("public").create_dir_all().unwrap();
        std::os::unix::fs::symlink("loop", dir.path().join("public/loop")).unwrap();
        let root = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let mut auth = AccessControl::new(&["user:pass@/public:rw"]).unwrap();
        auth.set_tokengen_secret("instance-secret").unwrap();
        let token = auth
            .generate_token("public/loop", "user", Duration::from_secs(60))
            .unwrap();
        let outcome = auth
            .guard(&GuardRequest {
                path: "public/loop",
                method: &Method::GET,
                request_target: "/public/loop",
                authorization: None,
                token: Some(&token),
                root: &root,
                digest_auth_timeout: DEFAULT_DIGEST_AUTH_TIMEOUT,
            })
            .await;
        assert!(matches!(outcome, GuardOutcome::Forbidden));
    }
}
