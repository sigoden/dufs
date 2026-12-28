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

    let auth = AccessControl::new(&["alice:pass@/:ro,/public:rw,/public/link/child:rw,/locked:ro"])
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

    let auth = AccessControl::new(&["alice:pass@/public:rw,/locked/secret/inner:ro,/readonly:ro"])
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

    let auth = AccessControl::new(&["alice:pass@/public:rw,/secret.txt:ro,/alias.txt:rw"]).unwrap();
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

    let forged_future = build_nonce(&NonceSecret::from_str("other-secret"), (now + 1) as u32, 42);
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

fn digest_authorization(user: &str, pass: &str, nonce: &str, uri: &str, nc: &str) -> HeaderValue {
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
