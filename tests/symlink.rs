mod fixtures;
mod utils;

use assert_fs::fixture::TempDir;
use fixtures::{server, tmpdir, Error, TestServer};
use rstest::rstest;

#[cfg(unix)]
use std::os::unix::fs::symlink as symlink_dir;
#[cfg(unix)]
use std::os::unix::fs::symlink as symlink_file;
#[cfg(windows)]
use std::os::windows::fs::symlink_dir;

/// Moving a file to a directory symlink with `Overwrite: F` must report the
/// destination as a directory container so the UI appends the source name
/// instead of replacing the link entry itself.
#[cfg(unix)]
#[rstest]
fn move_file_to_directory_symlink_reports_destination_is_dir(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("real-dir"))?;
    symlink_dir("real-dir", server.path().join("linkdir"))?;

    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}linkdir", server.url()))
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert_eq!(
        resp.headers().get("x-dufs-error-code").unwrap(),
        "destination-exists"
    );
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-is-dir")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-entry-is-dir")
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert!(std::fs::symlink_metadata(server.path().join("linkdir"))?.is_symlink());
    assert!(server.path().join("test.txt").is_file());

    Ok(())
}

/// Two directory symlink entries can replace each other because the overwrite
/// type check compares the link entries themselves, not their resolved targets.
#[cfg(unix)]
#[rstest]
fn move_directory_symlink_onto_directory_symlink_replaces_entry(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("real-src"))?;
    std::fs::create_dir(server.path().join("real-dst"))?;
    symlink_dir("real-src", server.path().join("src-link"))?;
    symlink_dir("real-dst", server.path().join("dst-link"))?;

    let resp = fetch!(b"MOVE", format!("{}src-link", server.url()))
        .header("Destination", format!("{}dst-link", server.url()))
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert_eq!(
        resp.headers().get("x-dufs-error-code").unwrap(),
        "destination-exists"
    );
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-is-dir")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-entry-is-dir")
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );

    let resp = fetch!(b"MOVE", format!("{}src-link", server.url()))
        .header("Destination", format!("{}dst-link", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("src-link")).is_err());
    assert_eq!(
        std::fs::read_link(server.path().join("dst-link"))?,
        std::path::PathBuf::from("real-src")
    );
    assert!(server.path().join("real-src").is_dir());
    assert!(server.path().join("real-dst").is_dir());
    Ok(())
}

/// A real directory cannot replace a directory symlink entry, so the conflict
/// response must report the entry type separately from its resolved target.
#[cfg(unix)]
#[rstest]
fn move_directory_onto_directory_symlink_rejected(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("srcdir"))?;
    std::fs::write(server.path().join("srcdir/file.txt"), "DATA")?;
    std::fs::create_dir(server.path().join("realdir"))?;
    symlink_dir("realdir", server.path().join("linkdir"))?;

    let resp = fetch!(b"MOVE", format!("{}srcdir", server.url()))
        .header("Destination", format!("{}linkdir", server.url()))
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-is-dir")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-entry-is-dir")
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );

    let resp = fetch!(b"MOVE", format!("{}srcdir", server.url()))
        .header("Destination", format!("{}linkdir", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert_eq!(
        std::fs::read_to_string(server.path().join("linkdir/file.txt"))?,
        "DATA"
    );
    assert!(!server.path().join("srcdir").exists());
    assert!(!std::fs::symlink_metadata(server.path().join("linkdir"))?.is_symlink());
    assert!(server.path().join("realdir").is_dir());
    Ok(())
}

#[rstest]
fn default_denies_external_symlinks(server: TestServer, tmpdir: TempDir) -> Result<(), Error> {
    // Create symlink directory "foo" to point outside the root
    let dir = "foo";
    symlink_dir(tmpdir.path(), server.path().join(dir)).expect("Couldn't create symlink");
    let resp = reqwest::blocking::get(format!("{}{}", server.url(), dir))?;
    assert_eq!(resp.status(), 404);
    let resp = reqwest::blocking::get(format!("{}{}/index.html", server.url(), dir))?;
    assert_eq!(resp.status(), 404);
    let resp = reqwest::blocking::get(server.url())?;
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert!(!paths.is_empty());
    assert!(!paths.contains(&format!("{dir}/")));
    Ok(())
}

#[rstest]
fn allow_all_does_not_follow_external_symlinks(
    #[with(&["-A"])] server: TestServer,
    tmpdir: TempDir,
) -> Result<(), Error> {
    let dir = "foo";
    symlink_dir(tmpdir.path(), server.path().join(dir)).expect("Couldn't create symlink");
    let resp = reqwest::blocking::get(format!("{}{}", server.url(), dir))?;
    assert_eq!(resp.status(), 404);
    let resp = reqwest::blocking::get(format!("{}{}/index.html", server.url(), dir))?;
    assert_eq!(resp.status(), 404);
    let resp = reqwest::blocking::get(server.url())?;
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert!(!paths.contains(&format!("{dir}/")));
    Ok(())
}

#[rstest]
fn copy_overwrite_false_still_enforces_root_containment(
    #[with(&["-A"])] server: TestServer,
    tmpdir: TempDir,
) -> Result<(), Error> {
    std::fs::write(tmpdir.path().join("secret.txt"), "OUTSIDE")?;
    symlink_dir(tmpdir.path(), server.path().join("foo")).expect("Couldn't create symlink");

    for target in ["foo/secret.txt", "foo/missing.txt"] {
        let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
            .header("Destination", format!("{}{}", server.url(), target))
            .header("Overwrite", "F")
            .send()?;
        assert_eq!(resp.status(), 400);
        assert_eq!(
            resp.headers().get("x-dufs-error-code").unwrap(),
            "invalid-destination"
        );
    }
    assert_eq!(
        std::fs::read_to_string(tmpdir.path().join("secret.txt"))?,
        "OUTSIDE"
    );
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn listing_uses_symlink_target_metadata(server: TestServer) -> Result<(), Error> {
    symlink_file("test.txt", server.path().join("link"))?;
    let resp = reqwest::blocking::get(format!("{}?json", server.url()))?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    let paths = value["paths"].as_array().unwrap();
    let find = |name: &str| paths.iter().find(|item| item["name"] == name).unwrap();
    let link = find("link");
    let target = find("test.txt");
    assert_eq!(link["path_type"], "SymlinkFile");
    assert_eq!(link["size"], target["size"]);
    assert_eq!(link["mtime"], target["mtime"]);
    assert_eq!(link["etag"], target["etag"]);
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn copy_dangling_symlink_overwrite_false_reports_missing_source(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("missing-target", server.path().join("broken"))?;

    for dest in ["copy.txt", "test.txt"] {
        let resp = fetch!(b"COPY", format!("{}broken", server.url()))
            .header("Destination", format!("{}{}", server.url(), dest))
            .header("Overwrite", "F")
            .send()?;
        assert_eq!(resp.status(), 404);
    }
    Ok(())
}

#[rstest]
fn external_symlinks(
    #[with(&["--external-symlinks"])] server: TestServer,
    tmpdir: TempDir,
) -> Result<(), Error> {
    // Create symlink directory "foo" to point outside the root
    let dir = "foo";
    symlink_dir(tmpdir.path(), server.path().join(dir)).expect("Couldn't create symlink");
    let resp = reqwest::blocking::get(format!("{}{}", server.url(), dir))?;
    assert_eq!(resp.status(), 200);
    let resp = reqwest::blocking::get(format!("{}{}/index.html", server.url(), dir))?;
    assert_eq!(resp.status(), 200);
    let resp = reqwest::blocking::get(server.url())?;
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert!(!paths.is_empty());
    assert!(paths.contains(&format!("{dir}/")));
    Ok(())
}

/// The toolchain must classify a directory junction as a reparse-point link;
/// dufs relies on `FileType::is_symlink()` to detect and restrict such entries.
#[cfg(windows)]
#[test]
fn junction_is_reported_as_symlink() -> Result<(), Error> {
    let dir = assert_fs::TempDir::new()?;
    let target = dir.path().join("target");
    std::fs::create_dir_all(&target)?;
    std::fs::write(target.join("keep.txt"), "KEEP")?;
    let link = dir.path().join("link");
    utils::junction_dir(&link, &target)?;

    let meta = std::fs::symlink_metadata(&link)?;
    use std::os::windows::fs::FileTypeExt;
    assert!(meta.file_type().is_symlink());
    assert!(meta.file_type().is_symlink_dir());
    Ok(())
}

/// A junction to a directory outside the root is hidden from listings and is
/// not followed unless external links are explicitly enabled.
#[cfg(windows)]
#[rstest]
fn junction_external_denied(server: TestServer, tmpdir: TempDir) -> Result<(), Error> {
    let link = server.path().join("external-junction");
    utils::junction_dir(&link, tmpdir.path())?;

    let resp = fetch!(
        b"GET",
        format!("{}external-junction/test.txt", server.url())
    )
    .send()?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"GET", server.url()).send()?;
    assert_eq!(resp.status(), 200);
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert!(!paths.contains(&"external-junction/".to_string()));
    Ok(())
}

/// Access through a junction must be authorized against its canonical target,
/// just like a symbolic link.
#[cfg(windows)]
#[rstest]
fn junction_target_permissions(
    #[with(&["--auth", "alice:alice@/public:rw,/public/locked:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public/locked"))?;
    std::fs::write(server.path().join("public/locked/secret.txt"), "PROTECTED")?;
    utils::junction_dir(
        &server.path().join("public").join("linkdir"),
        &server.path().join("public").join("locked"),
    )?;

    let resp = fetch!(b"GET", format!("{}public/linkdir/secret.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "PROTECTED");

    let resp = fetch!(b"PUT", format!("{}public/linkdir/secret.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("hacked")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/locked/secret.txt"))?,
        "PROTECTED"
    );
    Ok(())
}

/// `MOVE` must treat a junction like a link entry: it refuses to move the
/// junction to another directory and to move a directory containing one.
#[cfg(windows)]
#[rstest]
fn move_junction_with_restrictions(
    #[with(&["--auth", "alice:alice@/public:rw,/target:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("target"))?;
    std::fs::write(server.path().join("target/keep.txt"), "KEEP")?;
    std::fs::create_dir_all(server.path().join("public/other"))?;
    std::fs::create_dir_all(server.path().join("public/container"))?;
    utils::junction_dir(
        &server.path().join("public").join("link"),
        &server.path().join("target"),
    )?;
    utils::junction_dir(
        &server.path().join("public").join("container").join("link"),
        &server.path().join("target"),
    )?;

    let resp = fetch!(b"MOVE", format!("{}public/link", server.url()))
        .basic_auth("alice", Some("alice"))
        .header(
            "Destination",
            format!("{}public/other/renamed", server.url()),
        )
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/link").exists());
    assert!(!server.path().join("public/other/renamed").exists());

    let resp = fetch!(b"MOVE", format!("{}public/container", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/container2", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/container").is_dir());
    assert!(!server.path().join("public/container2").exists());
    assert_eq!(
        std::fs::read_to_string(server.path().join("target/keep.txt"))?,
        "KEEP"
    );
    Ok(())
}

/// Deleting a junction or a directory containing it must unlink the junction
/// without following it into the target directory.
#[cfg(windows)]
#[rstest]
fn delete_junction_does_not_follow_target(
    #[with(&["--allow-delete"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("target"))?;
    std::fs::write(server.path().join("target/keep.txt"), "KEEP")?;
    std::fs::create_dir_all(server.path().join("container"))?;
    let target = server.path().join("target");
    utils::junction_dir(&server.path().join("direct-link"), &target)?;
    utils::junction_dir(&server.path().join("container").join("link"), &target)?;

    let resp = fetch!(b"DELETE", format!("{}direct-link", server.url())).send()?;
    assert_eq!(resp.status(), 204);
    assert!(!server.path().join("direct-link").exists());
    assert_eq!(
        std::fs::read_to_string(server.path().join("target/keep.txt"))?,
        "KEEP"
    );

    let resp = fetch!(b"DELETE", format!("{}container", server.url())).send()?;
    assert_eq!(resp.status(), 204);
    assert!(!server.path().join("container").exists());
    assert_eq!(
        std::fs::read_to_string(server.path().join("target/keep.txt"))?,
        "KEEP"
    );
    Ok(())
}

/// A link must not grant more permission than its canonical target. This covers
/// links to a restricted directory, to a file inside it, and to a subdirectory.
#[cfg(unix)]
#[rstest]
fn symlink_target_permissions(
    #[with(&["--auth", "alice:alice@/public:rw,/public/locked:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public/locked/sub"))?;
    std::fs::write(server.path().join("public/locked/secret.txt"), "PROTECTED")?;
    std::fs::write(server.path().join("public/locked/sub/file.txt"), "SUBFILE")?;
    symlink_file("locked", server.path().join("public/linkdir"))?;
    symlink_file("locked/secret.txt", server.path().join("public/linkfile"))?;
    symlink_file("locked/sub", server.path().join("public/linksub"))?;

    let resp = fetch!(b"GET", format!("{}public/linkdir/secret.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);

    for path in [
        "public/linkdir/w1.txt",
        "public/linkfile",
        "public/linksub/w2.txt",
    ] {
        let resp = fetch!(b"PUT", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .body("hacked")
            .send()?;
        assert_eq!(resp.status(), 403, "{path}");
    }
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/locked/secret.txt"))?,
        "PROTECTED"
    );
    assert!(!server.path().join("public/locked/w1.txt").exists());
    assert!(!server.path().join("public/locked/sub/w2.txt").exists());
    Ok(())
}

/// A rule configured for a symlink name must not authorize the link's target
/// merely because the two names are filesystem alias-shaped.
#[cfg(unix)]
#[rstest]
fn symlink_rule_does_not_authorize_target(
    #[with(&["--auth", "alice:alice@/:ro,/Link:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("actual"))?;
    symlink_file("actual", server.path().join("Link"))?;

    let resp = fetch!(b"PUT", format!("{}actual/new.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("hacked")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(!server.path().join("actual/new.txt").exists());
    Ok(())
}

/// A target with no explicit rule of its own or on an ancestor follows the
/// request path even when its direct path would be index-only.
#[cfg(unix)]
#[rstest]
fn symlink_to_unconfigured_file_follows_request_path(
    #[with(&["--auth", "alice:alice@/public:rw,/locked/secret/inner:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("locked"))?;
    std::fs::write(server.path().join("locked/secret"), "SECRET")?;
    symlink_file("../locked/secret", server.path().join("public/link"))?;

    let resp = fetch!(b"GET", format!("{}public/link", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "SECRET");
    let resp = fetch!(b"GET", format!("{}locked/secret", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

/// Ambiguous filesystem alias matches between configured rules must stay
/// fail-closed when reached through a symlink, just like a direct request.
#[cfg(unix)]
#[rstest]
fn symlink_to_ambiguous_target_alias_denied(
    #[with(&[
        "--auth",
        "alice:alice@/public:rw,/secret.txt:ro,/alias.txt:rw",
        "--allow-upload",
        "-A",
    ])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    let secret = server.path().join("secret.txt");
    std::fs::write(&secret, "SECRET")?;
    std::fs::hard_link(&secret, server.path().join("alias.txt"))?;
    std::fs::hard_link(&secret, server.path().join("c.txt"))?;
    symlink_file("../c.txt", server.path().join("public/link"))?;

    for path in ["c.txt", "public/link"] {
        let resp = fetch!(b"GET", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .send()?;
        assert_eq!(resp.status(), 403, "GET {path}");
        let resp = fetch!(b"PUT", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .body("hacked")
            .send()?;
        assert_eq!(resp.status(), 403, "PUT {path}");
    }
    assert_eq!(std::fs::read_to_string(&secret)?, "SECRET");
    Ok(())
}

/// Moving a symlink whose target has restricted descendants, or moving a
/// directory containing a symlink, is refused even within the same parent.
#[cfg(unix)]
#[rstest]
fn move_symlink_with_restricted_target_or_container_denied(
    #[with(&["--auth", "alice:alice@/public:rw,/target:rw,/target/rochild:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public/container"))?;
    std::fs::create_dir_all(server.path().join("target/rochild"))?;
    symlink_file("../target", server.path().join("public/link"))?;
    symlink_file("../../target", server.path().join("public/container/link"))?;

    let resp = fetch!(b"MOVE", format!("{}public/link", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/renamed", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/link").is_symlink());

    let resp = fetch!(b"MOVE", format!("{}public/container", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/container2", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/container").is_dir());
    Ok(())
}

/// The target rule may be several levels below the link's parent.
#[cfg(unix)]
#[rstest]
fn symlink_target_permissions_deep_rule(
    #[with(&["--auth", "alice:alice@/public:rw,/public/a/locked:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public/a/locked"))?;
    std::fs::write(
        server.path().join("public/a/locked/secret.txt"),
        "PROTECTED",
    )?;
    symlink_file("a/locked", server.path().join("public/link"))?;

    let resp = fetch!(b"GET", format!("{}public/link/secret.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let resp = fetch!(b"PUT", format!("{}public/link/secret.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("hacked")
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

/// Sharing still works: a link to an explicitly read-only target is readable
/// but not writable, while a link to a target without explicit rules follows
/// the request path.
#[cfg(unix)]
#[rstest]
fn symlink_sharing_respects_explicit_target_rules(
    #[with(&["--auth", "alice:alice@/home/alice:rw,/shared/team:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("shared/team"))?;
    std::fs::write(server.path().join("shared/team/file.txt"), "SHARED")?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("private/secret.txt"), "PRIVATE")?;
    std::fs::create_dir_all(server.path().join("home/alice"))?;
    symlink_file("../../shared/team", server.path().join("home/alice/team"))?;
    symlink_file(
        "../../private/secret.txt",
        server.path().join("home/alice/private-link"),
    )?;

    let resp = fetch!(b"GET", format!("{}home/alice/team/file.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "SHARED");

    let resp = fetch!(b"PUT", format!("{}home/alice/team/file.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("hacked")
        .send()?;
    assert_eq!(resp.status(), 403);

    let resp = fetch!(b"GET", format!("{}home/alice/private-link", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "PRIVATE");

    let resp = fetch!(b"GET", format!("{}home/alice/", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert!(paths.contains(&"team/".to_string()));
    assert!(paths.contains(&"private-link".to_string()));
    Ok(())
}

/// `MOVE` may not relocate a relative link to a different parent, because that
/// would change its target over HTTP. A rename within the same parent preserves
/// the target and is still allowed.
#[cfg(unix)]
#[rstest]
fn move_retarget_denied(
    #[with(&["--auth", "alice:alice@/public:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public/staging"))?;
    std::fs::create_dir_all(server.path().join("public/private"))?;
    std::fs::write(server.path().join("public/private/benign.txt"), "BENIGN")?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("private/secret.txt"), "PRIVATE")?;
    symlink_file("../private", server.path().join("public/staging/alias"))?;

    let resp = fetch!(b"MOVE", format!("{}public/staging/alias", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/alias", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/staging/alias").is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("private/secret.txt"))?,
        "PRIVATE"
    );

    let resp = fetch!(b"MOVE", format!("{}public/staging/alias", server.url()))
        .basic_auth("alice", Some("alice"))
        .header(
            "Destination",
            format!("{}public/staging/renamed", server.url()),
        )
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = fetch!(
        b"GET",
        format!("{}public/staging/renamed/benign.txt", server.url())
    )
    .basic_auth("alice", Some("alice"))
    .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "BENIGN");
    Ok(())
}

/// `--external-symlinks` keeps its meaning with access rules: a link that resolves
/// outside the root is served under the requested path's permission.
#[cfg(unix)]
#[rstest]
fn symlink_outside_root_follows_request_path(
    #[with(&["--auth", "alice:alice@/public:ro,/rw:rw", "--external-symlinks", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    let outside = assert_fs::TempDir::new()?;
    std::fs::write(outside.path().join("secret.txt"), "OUTSIDE")?;
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("rw"))?;
    symlink_file(
        outside.path().join("secret.txt"),
        server.path().join("public/outside-link"),
    )?;
    symlink_file(
        outside.path().join("secret.txt"),
        server.path().join("rw/outside-link"),
    )?;

    for path in ["public/outside-link", "rw/outside-link"] {
        let resp = fetch!(b"GET", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .send()?;
        assert_eq!(resp.status(), 200, "{path}");
        assert_eq!(resp.text()?, "OUTSIDE");
    }

    // The requested path's permission still governs writes through the link.
    let resp = fetch!(b"PUT", format!("{}public/outside-link", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("hacked")
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = fetch!(b"PUT", format!("{}rw/outside-link", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("through-link")
        .send()?;
    // Existing target file is overwritten, not created.
    assert_eq!(resp.status(), 204);
    assert_eq!(
        std::fs::read_to_string(outside.path().join("secret.txt"))?,
        "through-link"
    );
    Ok(())
}

/// Archives follow the same symlink target rules as direct requests.
#[cfg(unix)]
#[rstest]
fn zip_follows_symlink_target_rules(
    #[with(&["--auth", "alice:alice@/public:rw", "--allow-archive", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::write(server.path().join("public/legit.txt"), "LEGIT")?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("private/secret.txt"), "PRIVATE")?;
    symlink_file(
        "../private/secret.txt",
        server.path().join("public/secret-link"),
    )?;
    symlink_file("loop-b", server.path().join("public/loop-a"))?;
    symlink_file("loop-a", server.path().join("public/loop-b"))?;

    let resp = fetch!(b"GET", format!("{}public/?zip", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let entries = utils::read_zip_entries(&resp.bytes()?)?;
    let mut names: Vec<&str> = entries.keys().map(String::as_str).collect();
    names.sort();
    assert_eq!(names, ["legit.txt", "secret-link"]);
    assert_eq!(entries["legit.txt"], b"LEGIT");
    Ok(())
}

/// A dangling link is resolved through its link text. When that text itself
/// traverses another link, the resolved target must be authorized instead of
/// falling back to the link text.
#[cfg(unix)]
#[rstest]
fn dangling_link_through_symlink_denied(
    #[with(&["--auth", "alice:alice@/public:rw,/private:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("private/x"))?;
    std::fs::create_dir_all(server.path().join("public"))?;
    symlink_file("../private", server.path().join("public/aliasdir"))?;
    symlink_file("aliasdir/new.txt", server.path().join("public/dangling"))?;

    let resp = fetch!(b"PUT", format!("{}public/dangling", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("hacked")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(!server.path().join("private/new.txt").exists());
    Ok(())
}

/// Recursive operations must apply the target subtree rules as well: a link can
/// expose a writable-looking directory whose real target contains a protected
/// child, and `DELETE`/`MOVE` act on the whole real subtree.
#[cfg(unix)]
#[rstest]
fn recursive_delete_and_move_through_symlink_parent_respect_target(
    #[with(&["--auth", "alice:alice@/public:rw,/public/locked/sub/secret.txt:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public/locked/sub"))?;
    std::fs::write(server.path().join("public/locked/sub/secret.txt"), "SECRET")?;
    symlink_file("locked", server.path().join("public/linkdir"))?;

    let resp = fetch!(
        b"DELETE",
        format!("{}public/linkdir/sub/secret.txt", server.url())
    )
    .basic_auth("alice", Some("alice"))
    .send()?;
    assert_eq!(resp.status(), 403);

    // Deleting the containing directory must not bypass its child rule.
    let resp = fetch!(b"DELETE", format!("{}public/linkdir/sub", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/locked/sub/secret.txt").exists());

    // Moving it out of the protected path would make the file writable.
    let resp = fetch!(b"MOVE", format!("{}public/linkdir/sub", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/moved", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/locked/sub/secret.txt").exists());
    assert!(!server.path().join("public/moved").exists());

    // Deleting the link entry itself only unlinks it, so it stays allowed.
    let resp = fetch!(b"DELETE", format!("{}public/linkdir", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!server.path().join("public/linkdir").exists());
    assert!(server.path().join("public/locked/sub/secret.txt").exists());
    Ok(())
}

/// Listings and search results must derive the recursive-delete indicator from
/// the resolved target subtree, not only from the request path.
#[cfg(unix)]
#[rstest]
fn listing_and_search_follow_target_descendants(
    #[with(&["--auth", "alice:alice@/public:rw,/public/locked/sub/secret.txt:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public/locked/sub"))?;
    std::fs::write(server.path().join("public/locked/sub/secret.txt"), "SECRET")?;
    symlink_file("locked", server.path().join("public/linkdir"))?;

    let resp = fetch!(b"GET", format!("{}public/linkdir/?json", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    let sub = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "sub")
        .expect("sub should be listed");
    assert_eq!(sub["allow_delete"], false);
    assert_eq!(sub["readonly_descendant"], true);

    let resp = fetch!(b"GET", format!("{}public/?q=sub&json", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    let sub = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "linkdir/sub")
        .expect("linkdir/sub should be found");
    assert_eq!(sub["allow_delete"], false);
    assert_eq!(sub["readonly_descendant"], true);

    // The link entry itself can still be removed without touching the target.
    let resp = fetch!(b"GET", format!("{}public/?json", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    let link = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "linkdir")
        .expect("linkdir should be listed");
    assert_eq!(link["allow_delete"], true);
    assert_eq!(link["readonly_descendant"], false);
    Ok(())
}

/// Deleting a final symlink only unlinks the link entry, so a read-only target
/// must not block it or hide the delete control in listings.
#[cfg(unix)]
#[rstest]
fn delete_symlink_to_readonly_target_allowed(
    #[with(&["--auth", "alice:alice@/public:rw,/public/target:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public/target"))?;
    std::fs::write(server.path().join("public/target/secret.txt"), "SECRET")?;
    symlink_file("target", server.path().join("public/linkdir"))?;
    symlink_file("target/secret.txt", server.path().join("public/link"))?;

    let resp = fetch!(b"GET", format!("{}public/?json", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    for name in ["linkdir", "link"] {
        let item = value["paths"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == name)
            .unwrap_or_else(|| panic!("{name} should be listed"));
        assert_eq!(item["allow_upload"], false, "{name}");
        assert_eq!(item["allow_delete"], true, "{name}");
        assert_eq!(item["readonly_descendant"], false, "{name}");
    }

    let resp = fetch!(b"GET", format!("{}public/link?json", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(value["allow_upload"], false);
    assert_eq!(value["allow_delete"], true);

    let resp = fetch!(b"GET", format!("{}public/link?edit", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let value = utils::retrieve_json(&resp.text()?).unwrap();
    assert_eq!(value["allow_upload"], false);
    assert_eq!(value["allow_delete"], true);

    // Moving the link still checks the read-only target and stays forbidden.
    let resp = fetch!(b"MOVE", format!("{}public/linkdir", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/moved", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/linkdir").is_symlink());

    let resp = fetch!(b"DELETE", format!("{}public/link", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("public/link")).is_err());

    let resp = fetch!(b"DELETE", format!("{}public/linkdir", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("public/linkdir")).is_err());

    // The read-only target itself remains protected.
    let resp = fetch!(
        b"DELETE",
        format!("{}public/target/secret.txt", server.url())
    )
    .basic_auth("alice", Some("alice"))
    .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/target/secret.txt"))?,
        "SECRET"
    );
    let resp = fetch!(b"DELETE", format!("{}public/target", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("public/target").is_dir());
    Ok(())
}

/// Deleting a symlink inside a directory reached through another symlink acts
/// on the canonical link entry. An explicit read-only rule on its parent still
/// denies the unlink, while an unconfigured parent follows the writable alias.
#[cfg(unix)]
#[rstest]
fn delete_symlink_through_symlink_parent_enforces_explicit_parent_rule(
    #[with(&["--auth", "alice:alice@/public:rw,/private:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    for dir in ["private", "unconfigured"] {
        std::fs::create_dir_all(server.path().join(dir))?;
        std::fs::write(server.path().join(dir).join("target.txt"), "TARGET")?;
        symlink_file(
            format!("../{dir}"),
            server.path().join("public").join(format!("{dir}-alias")),
        )?;
    }
    symlink_file("target.txt", server.path().join("private/link"))?;
    symlink_file("target.txt", server.path().join("unconfigured/link"))?;

    let resp = fetch!(
        b"DELETE",
        format!("{}public/private-alias/link", server.url())
    )
    .basic_auth("alice", Some("alice"))
    .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("private/link").is_symlink());

    let resp = fetch!(
        b"DELETE",
        format!("{}public/unconfigured-alias/link", server.url())
    )
    .basic_auth("alice", Some("alice"))
    .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("unconfigured/link")).is_err());
    assert_eq!(
        std::fs::read_to_string(server.path().join("unconfigured/target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// A read-only rule for the canonical link item must still apply when the link
/// is deleted through a writable symlink alias of its parent directory.
#[cfg(unix)]
#[rstest]
fn delete_symlink_through_symlink_parent_enforces_canonical_link_rule(
    #[with(&["--auth", "alice:alice@/public:rw,/private:rw,/private/link:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("private/target.txt"), "TARGET")?;
    symlink_file("target.txt", server.path().join("private/link"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    for path in ["public/alias/link", "private/link"] {
        let resp = fetch!(b"DELETE", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .send()?;
        assert_eq!(resp.status(), 403, "{path}");
    }
    assert!(server.path().join("private/link").is_symlink());
    Ok(())
}

/// Renaming a final symlink within its parent acts on the canonical link
/// entry, so a read-only rule for it must also apply when it is reached
/// through a writable symlink alias of its parent directory.
#[cfg(unix)]
#[rstest]
fn move_symlink_through_symlink_parent_enforces_canonical_link_rule(
    #[with(&["--auth", "alice:alice@/public:rw,/private:rw,/private/link:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("public/target.txt"), "TARGET")?;
    symlink_file("../public/target.txt", server.path().join("private/link"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    for (src, dest) in [
        ("public/alias/link", "public/alias/renamed"),
        ("private/link", "private/renamed"),
    ] {
        let resp = fetch!(b"MOVE", format!("{}{}", server.url(), src))
            .basic_auth("alice", Some("alice"))
            .header("Destination", format!("{}{}", server.url(), dest))
            .send()?;
        assert_eq!(resp.status(), 403, "{src}");
    }
    assert!(server.path().join("private/link").is_symlink());
    assert!(std::fs::symlink_metadata(server.path().join("private/renamed")).is_err());
    Ok(())
}

/// A directory symlink renamed through a symlink alias must still honor
/// stricter descendant rules configured under the canonical link path.
#[cfg(unix)]
#[rstest]
fn move_dir_symlink_through_alias_enforces_canonical_link_descendant(
    #[with(&["--auth", "alice:alice@/public:rw,/private:rw,/private/link/sub:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private/target/sub"))?;
    symlink_file("target", server.path().join("private/link"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    for (src, dest) in [
        ("public/alias/link", "public/alias/renamed"),
        ("private/link", "private/renamed"),
    ] {
        let resp = fetch!(b"MOVE", format!("{}{}", server.url(), src))
            .basic_auth("alice", Some("alice"))
            .header("Destination", format!("{}{}", server.url(), dest))
            .send()?;
        assert_eq!(resp.status(), 403, "{src}");
    }
    assert!(server.path().join("private/link").is_symlink());
    assert!(std::fs::symlink_metadata(server.path().join("private/renamed")).is_err());
    Ok(())
}

/// Overwriting a final symlink destination through a symlink alias must honor
/// a read-only rule on the canonical destination link entry.
#[cfg(unix)]
#[rstest]
fn move_onto_symlink_destination_through_alias_enforces_canonical_link_rule(
    #[with(&["--auth", "alice:alice@/public:rw,/private:rw,/private/dest:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("public/src.txt"), "SOURCE")?;
    std::fs::write(server.path().join("private/target.txt"), "TARGET")?;
    symlink_file("target.txt", server.path().join("private/dest"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    for dest in ["public/alias/dest", "private/dest"] {
        let resp = fetch!(b"MOVE", format!("{}public/src.txt", server.url()))
            .basic_auth("alice", Some("alice"))
            .header("Destination", format!("{}{}", server.url(), dest))
            .header("Overwrite", "T")
            .send()?;
        assert_eq!(resp.status(), 403, "{dest}");
    }
    assert!(server.path().join("private/dest").is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("private/dest"))?,
        std::path::PathBuf::from("target.txt")
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/src.txt"))?,
        "SOURCE"
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("private/target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// Overwriting a final symlink destination with COPY through a symlink alias
/// must honor a read-only rule on the canonical destination link entry.
#[cfg(unix)]
#[rstest]
fn copy_onto_symlink_destination_through_alias_enforces_canonical_link_rule(
    #[with(&["--auth", "alice:alice@/public:rw,/private:rw,/private/dest:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("public/src.txt"), "SOURCE")?;
    std::fs::write(server.path().join("private/target.txt"), "TARGET")?;
    symlink_file("target.txt", server.path().join("private/dest"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    for dest in ["public/alias/dest", "private/dest"] {
        let resp = fetch!(b"COPY", format!("{}public/src.txt", server.url()))
            .basic_auth("alice", Some("alice"))
            .header("Destination", format!("{}{}", server.url(), dest))
            .header("Overwrite", "T")
            .send()?;
        assert_eq!(resp.status(), 403, "{dest}");
    }
    assert!(server.path().join("private/dest").is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("private/dest"))?,
        std::path::PathBuf::from("target.txt")
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/src.txt"))?,
        "SOURCE"
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("private/target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// A writable rule for the canonical link entry overrides a read-only parent
/// when COPY replaces the link through a symlink alias.
#[cfg(unix)]
#[rstest]
fn copy_onto_symlink_destination_through_alias_allows_canonical_override(
    #[with(&["--auth", "alice:alice@/public:rw,/private:ro,/private/dest:rw", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("public/src.txt"), "SOURCE")?;
    std::fs::write(server.path().join("public/target.txt"), "TARGET")?;
    symlink_file("../public/target.txt", server.path().join("private/dest"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    let resp = fetch!(b"COPY", format!("{}public/src.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/alias/dest", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!std::fs::symlink_metadata(server.path().join("private/dest"))?.is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("private/dest"))?,
        "SOURCE"
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// A writable rule for the canonical link item overrides a read-only parent
/// when the link is renamed through a symlink alias, provided the destination
/// and the in-root link target are also writable.
#[cfg(unix)]
#[rstest]
fn move_symlink_through_symlink_parent_allows_canonical_link_override(
    #[with(&[
        "--auth",
        "alice:alice@/public:rw,/private:ro,/private/link:rw,/private/renamed:rw",
        "-A",
    ])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("public/target.txt"), "TARGET")?;
    symlink_file("../public/target.txt", server.path().join("private/link"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    let resp = fetch!(b"MOVE", format!("{}public/alias/link", server.url()))
        .basic_auth("alice", Some("alice"))
        .header(
            "Destination",
            format!("{}public/alias/renamed", server.url()),
        )
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(std::fs::symlink_metadata(server.path().join("private/link")).is_err());
    assert!(server.path().join("private/renamed").is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("private/renamed"))?,
        std::path::PathBuf::from("../public/target.txt")
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// A writable rule for the canonical link item overrides a read-only parent
/// even when the link is deleted through a symlink alias.
#[cfg(unix)]
#[rstest]
fn delete_symlink_through_symlink_parent_allows_canonical_link_override(
    #[with(&["--auth", "alice:alice@/public:rw,/private:ro,/private/link:rw", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("private/target.txt"), "TARGET")?;
    symlink_file("target.txt", server.path().join("private/link"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    let resp = fetch!(b"DELETE", format!("{}public/alias/link", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("private/link")).is_err());
    assert_eq!(
        std::fs::read_to_string(server.path().join("private/target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// An out-of-root target must not bypass rules on the canonical link item
/// when the link is deleted through a symlinked parent.
#[cfg(unix)]
#[rstest]
fn delete_symlink_outside_target_enforces_canonical_link_rule(
    #[with(&["--auth", "alice:alice@/public:rw,/private:rw,/private/link:ro", "-A"])]
    server: TestServer,
    tmpdir: TempDir,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    let outside = tmpdir.path().join("secret.txt");
    std::fs::write(&outside, "SECRET")?;
    symlink_file(&outside, server.path().join("private/link"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    for path in ["public/alias/link", "private/link"] {
        let resp = fetch!(b"DELETE", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .send()?;
        assert_eq!(resp.status(), 403, "{path}");
    }
    assert!(std::fs::symlink_metadata(server.path().join("private/link"))?.is_symlink());
    assert_eq!(std::fs::read_to_string(&outside)?, "SECRET");
    Ok(())
}

/// A directory symlink reached through a symlinked parent must still honor
/// stricter descendant rules configured under the canonical link path.
#[cfg(unix)]
#[rstest]
fn delete_dir_symlink_through_alias_enforces_canonical_link_descendant(
    #[with(&["--auth", "alice:alice@/public:rw,/private:rw,/private/link/sub:ro", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private/target/sub"))?;
    symlink_file("target", server.path().join("private/link"))?;
    symlink_file("../private", server.path().join("public/alias"))?;

    for path in ["public/alias/link", "private/link"] {
        let resp = fetch!(b"DELETE", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .send()?;
        assert_eq!(resp.status(), 403, "{path}");
    }
    assert!(std::fs::symlink_metadata(server.path().join("private/link"))?.is_symlink());

    let resp = fetch!(b"GET", format!("{}public/alias/?json", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    let link = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "link")
        .expect("link should be listed");
    assert_eq!(link["allow_delete"], false);
    Ok(())
}

/// A directory reached through a link follows the request path when the target
/// has no explicit rule, while explicit target rules still apply to entries.
#[cfg(unix)]
#[rstest]
fn listing_through_symlink_respects_explicit_target_rules(
    #[with(&[
        "--auth",
        "alice:alice@/public:rw,/shared/team/secret.txt:ro",
        "--external-symlinks",
        "--allow-upload",
        "--allow-delete",
    ])]
    server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("shared/team"))?;
    std::fs::write(server.path().join("shared/team/secret.txt"), "SECRET")?;
    std::fs::write(server.path().join("shared/team/other.txt"), "OTHER")?;
    std::fs::create_dir_all(server.path().join("public"))?;
    symlink_file("../shared/team", server.path().join("public/team"))?;

    let resp = fetch!(b"GET", format!("{}public/team/?json", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(value["allow_upload"], true);
    assert_eq!(value["allow_delete"], true);
    let names: Vec<&str> = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["other.txt", "secret.txt"]);

    let other = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "other.txt")
        .unwrap();
    assert_eq!(other["allow_upload"], true);
    let secret = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "secret.txt")
        .unwrap();
    assert_eq!(secret["allow_upload"], false);

    let resp = fetch!(b"GET", format!("{}public/team/other.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "OTHER");
    let resp = fetch!(b"PUT", format!("{}public/team/other.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("updated")
        .send()?;
    assert_eq!(resp.status(), 204);

    let resp = fetch!(b"GET", format!("{}public/team/secret.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let resp = fetch!(b"PUT", format!("{}public/team/secret.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("hacked")
        .send()?;
    assert_eq!(resp.status(), 403);

    let resp = fetch!(
        b"GET",
        format!("{}public/team/secret.txt?json", server.url())
    )
    .basic_auth("alice", Some("alice"))
    .send()?;
    assert_eq!(resp.status(), 200);
    let value: serde_json::Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(value["allow_upload"], false);
    assert_eq!(value["allow_delete"], false);
    Ok(())
}

/// Two different symlink entries that point at the same target are different
/// resources for `MOVE`; replacing one with the other must not touch the target.
#[cfg(unix)]
#[rstest]
fn move_onto_symlink_alias_replaces_entry(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::write(server.path().join("target.txt"), "TARGET")?;
    symlink_file("target.txt", server.path().join("a"))?;
    symlink_file("target.txt", server.path().join("b"))?;

    let resp = fetch!(b"MOVE", format!("{}a", server.url()))
        .header("Destination", format!("{}b", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("a")).is_err());
    assert!(std::fs::symlink_metadata(server.path().join("b"))?.is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("b"))?,
        std::path::PathBuf::from("target.txt")
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// `MOVE` must not let a symlink overwrite the object it resolves to, which
/// would replace the target's content with a self-referential link.
#[cfg(unix)]
#[rstest]
fn move_symlink_onto_its_target_rejected(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    std::fs::write(server.path().join("b"), "TARGET")?;
    symlink_file("b", server.path().join("a"))?;

    let resp = fetch!(b"MOVE", format!("{}a", server.url()))
        .header("Destination", format!("{}b", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(std::fs::read_to_string(server.path().join("b"))?, "TARGET");
    assert!(std::fs::symlink_metadata(server.path().join("a"))?.is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("a"))?,
        std::path::PathBuf::from("b")
    );
    Ok(())
}

/// Moving a regular file onto a symlink that points to it only replaces the
/// link entry, so it must remain allowed.
#[cfg(unix)]
#[rstest]
fn move_file_onto_symlink_to_itself_allowed(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::write(server.path().join("a"), "DATA")?;
    symlink_file("a", server.path().join("b"))?;

    let resp = fetch!(b"MOVE", format!("{}a", server.url()))
        .header("Destination", format!("{}b", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("a")).is_err());
    assert!(!std::fs::symlink_metadata(server.path().join("b"))?.is_symlink());
    assert_eq!(std::fs::read_to_string(server.path().join("b"))?, "DATA");
    Ok(())
}

/// `COPY` must still reject distinct symlink entries that share a target,
/// because overwriting one would truncate the target read through the other.
#[cfg(unix)]
#[rstest]
fn copy_onto_symlink_alias_rejected(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    std::fs::write(server.path().join("target.txt"), "TARGET")?;
    symlink_file("target.txt", server.path().join("a"))?;
    symlink_file("target.txt", server.path().join("b"))?;

    let resp = fetch!(b"COPY", format!("{}a", server.url()))
        .header("Destination", format!("{}b", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        std::fs::read_to_string(server.path().join("target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// A dangling symlink is still an entry; moving it onto itself must be rejected
/// instead of turning into a successful no-op `rename`.
#[cfg(unix)]
#[rstest]
fn move_dangling_symlink_onto_itself_rejected(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("missing", server.path().join("broken"))?;

    let resp = fetch!(b"MOVE", format!("{}broken", server.url()))
        .header("Destination", format!("{}broken", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(std::fs::symlink_metadata(server.path().join("broken"))?.is_symlink());

    let resp = fetch!(b"COPY", format!("{}broken", server.url()))
        .header("Destination", format!("{}broken", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(std::fs::symlink_metadata(server.path().join("broken"))?.is_symlink());
    Ok(())
}

/// A case-only rename of a dangling symlink is valid on case-insensitive
/// filesystems, where destination resolution sees the same entry as an alias.
#[cfg(unix)]
#[rstest]
fn move_dangling_symlink_case_only_rename(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("missing", server.path().join("broken"))?;

    let resp = fetch!(b"MOVE", format!("{}broken", server.url()))
        .header("Destination", format!("{}BROKEN", server.url()))
        .header("Overwrite", "T")
        .send()?;
    let expected = if utils::fs_folds_case(server.path()) {
        204
    } else {
        201
    };
    assert_eq!(resp.status(), expected);
    let names: Vec<String> = std::fs::read_dir(server.path())?
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|name| name == "BROKEN"));
    assert!(!names.iter().any(|name| name == "broken"));
    Ok(())
}

/// Dangling symlinks are entries for MOVE/DELETE/COPY, but methods that need a
/// readable target must still treat them as missing.
#[cfg(unix)]
#[rstest]
fn dangling_symlink_target_dependent_methods(
    #[with(&["--external-symlinks", "-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("missing", server.path().join("broken"))?;
    let url = format!("{}broken", server.url());

    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "append")
        .body("data")
        .send()?;
    assert_eq!(resp.status(), 404);
    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "bytes=0-")
        .body("data")
        .send()?;
    assert_eq!(resp.status(), 404);
    let resp = fetch!(b"PATCH", &url).body("data").send()?;
    assert_eq!(resp.status(), 404);
    let resp = fetch!(b"PROPPATCH", &url).send()?;
    assert_eq!(resp.status(), 404);
    let resp = fetch!(b"UNLOCK", &url).send()?;
    assert_eq!(resp.status(), 501);
    let resp = fetch!(b"MKCOL", &url).send()?;
    assert_eq!(resp.status(), 405);
    assert!(std::fs::symlink_metadata(server.path().join("broken"))?.is_symlink());
    Ok(())
}

/// `DELETE` and `MOVE` operate on the final directory entry, so wildcard
/// preconditions must see an existing dangling symlink entry even when target
/// metadata is unavailable.
#[cfg(unix)]
#[rstest]
fn dangling_symlink_entry_wildcard_preconditions(
    #[with(&["--external-symlinks", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let delete_url = format!("{}delete-me", server.url());
    symlink_file("missing", server.path().join("delete-me"))?;

    let resp = fetch!(b"DELETE", &delete_url)
        .header("If-None-Match", "*")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert!(std::fs::symlink_metadata(server.path().join("delete-me"))?.is_symlink());

    let resp = fetch!(b"DELETE", &delete_url)
        .header("If-Match", "*")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("delete-me")).is_err());

    let move_url = format!("{}move-me", server.url());
    let moved_url = format!("{}moved", server.url());
    symlink_file("missing", server.path().join("move-me"))?;

    let resp = fetch!(b"MOVE", &move_url)
        .header("Destination", &moved_url)
        .header("If-None-Match", "*")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert!(std::fs::symlink_metadata(server.path().join("move-me"))?.is_symlink());

    let resp = fetch!(b"MOVE", &move_url)
        .header("Destination", &moved_url)
        .header("If-Match", "*")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(std::fs::symlink_metadata(server.path().join("move-me")).is_err());
    assert!(std::fs::symlink_metadata(server.path().join("moved"))?.is_symlink());
    Ok(())
}

/// `PUT` writes through a dangling symlink to its target, so wildcard
/// preconditions check whether that target representation exists, not whether
/// the symlink entry exists.
#[cfg(unix)]
#[rstest]
fn put_dangling_symlink_wildcard_preconditions(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("target.txt", server.path().join("link"))?;
    let url = format!("{}link", server.url());

    let resp = fetch!(b"PUT", &url)
        .header("If-Match", "*")
        .body("blocked")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert!(!server.path().join("target.txt").exists());

    let resp = fetch!(b"PUT", &url)
        .header("If-None-Match", "*")
        .body("created")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert_eq!(
        std::fs::read_to_string(server.path().join("target.txt"))?,
        "created"
    );
    Ok(())
}

/// Writing through a dangling symlink whose target is inside the served root
/// must create that target instead of rejecting the link as missing.
#[cfg(unix)]
#[rstest]
fn put_dangling_symlink_inside_root_creates_target(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("target.txt", server.path().join("link"))?;

    let resp = fetch!(b"PUT", format!("{}link", server.url()))
        .body("created through link")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(std::fs::symlink_metadata(server.path().join("link"))?.is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("target.txt"))?,
        "created through link"
    );
    Ok(())
}

/// `COPY` with overwrite must follow the same resolution for a dangling
/// interior symlink destination.
#[cfg(unix)]
#[rstest]
fn copy_to_dangling_symlink_inside_root_creates_target(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("target.txt", server.path().join("link"))?;

    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}link", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!std::fs::symlink_metadata(server.path().join("link"))?.is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("link"))?,
        "This is test.txt"
    );
    assert!(!server.path().join("target.txt").exists());
    Ok(())
}

/// COPY overwrite replaces a final destination symlink entry, so a link that
/// points outside the served root is still replaceable without following it.
#[cfg(unix)]
#[rstest]
fn copy_overwrite_external_symlink_replaces_entry(
    #[with(&["-A"])] server: TestServer,
    tmpdir: TempDir,
) -> Result<(), Error> {
    let outside = tmpdir.path().join("outside.txt");
    std::fs::write(&outside, "OUTSIDE")?;
    symlink_file(&outside, server.path().join("link"))?;

    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}link", server.url()))
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert!(server.path().join("link").is_symlink());

    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}link", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!std::fs::symlink_metadata(server.path().join("link"))?.is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("link"))?,
        "This is test.txt"
    );
    assert_eq!(std::fs::read_to_string(&outside)?, "OUTSIDE");
    Ok(())
}

/// COPY overwrite replaces the final link entry without modifying its target,
/// so a read-only target rule must not block replacing a writable link.
#[cfg(unix)]
#[rstest]
fn copy_overwrite_symlink_to_readonly_target_allowed(
    #[with(&["--auth", "alice:alice@/public:rw,/private:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("public/src.txt"), "SOURCE")?;
    std::fs::write(server.path().join("private/target.txt"), "TARGET")?;
    symlink_file("../private/target.txt", server.path().join("public/link"))?;

    let resp = fetch!(b"COPY", format!("{}public/src.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/link", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!std::fs::symlink_metadata(server.path().join("public/link"))?.is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/link"))?,
        "SOURCE"
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("private/target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// MOVE overwrite replaces the final link entry without modifying its target,
/// so a read-only target rule must not block moving a file onto a writable link.
#[cfg(unix)]
#[rstest]
fn move_over_file_onto_symlink_to_readonly_target_allowed(
    #[with(&["--auth", "alice:alice@/public:rw,/private:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    std::fs::create_dir_all(server.path().join("private"))?;
    std::fs::write(server.path().join("public/src.txt"), "SOURCE")?;
    std::fs::write(server.path().join("private/target.txt"), "TARGET")?;
    symlink_file("../private/target.txt", server.path().join("public/link"))?;

    let resp = fetch!(b"MOVE", format!("{}public/src.txt", server.url()))
        .basic_auth("alice", Some("alice"))
        .header("Destination", format!("{}public/link", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("public/src.txt")).is_err());
    assert!(!std::fs::symlink_metadata(server.path().join("public/link"))?.is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/link"))?,
        "SOURCE"
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("private/target.txt"))?,
        "TARGET"
    );
    Ok(())
}

/// Moving a symlink to a destination whose parent does not exist must not be
/// mistaken for a symlink loop.
#[cfg(unix)]
#[rstest]
fn move_symlink_to_missing_parent_allowed(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("target.txt", server.path().join("link"))?;

    let resp = fetch!(b"MOVE", format!("{}link", server.url()))
        .header("Destination", format!("{}newdir/moved", server.url()))
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("newdir/moved").is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("newdir/moved"))?,
        std::path::PathBuf::from("target.txt")
    );
    assert!(std::fs::symlink_metadata(server.path().join("link")).is_err());
    Ok(())
}

/// The symlink-loop validation is a non-precondition check, so it must run
/// before conditional headers are evaluated.
#[cfg(unix)]
#[rstest]
fn move_symlink_cycle_validation_precedes_preconditions(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::write(server.path().join("dest.txt"), "DATA")?;
    symlink_file("dest.txt", server.path().join("link"))?;

    let resp = fetch!(b"MOVE", format!("{}link", server.url()))
        .header("Destination", format!("{}dest.txt", server.url()))
        .header("Overwrite", "T")
        .header("If-Match", "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert!(server.path().join("link").is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("dest.txt"))?,
        "DATA"
    );
    Ok(())
}

/// A dangling symlink whose target text escapes the served root must remain
/// rejected even though the target does not exist yet.
#[cfg(unix)]
#[rstest]
fn put_dangling_symlink_outside_root_rejected(
    #[with(&["-A"])] server: TestServer,
    tmpdir: TempDir,
) -> Result<(), Error> {
    let outside = tmpdir.path().join("outside.txt");
    symlink_file(&outside, server.path().join("link"))?;

    let resp = fetch!(b"PUT", format!("{}link", server.url()))
        .body("escaped")
        .send()?;
    assert_eq!(resp.status(), 404);
    assert!(!outside.exists());
    Ok(())
}

/// A symlink loop is still an existing directory entry; MKCOL must reject it
/// as already existing instead of failing inside `create_dir_all`.
#[cfg(unix)]
#[rstest]
fn mkcol_on_symlink_loop_rejected(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("loop", server.path().join("loop"))?;

    let resp = fetch!(b"MKCOL", format!("{}loop", server.url())).send()?;
    assert_eq!(resp.status(), 405);
    assert!(std::fs::symlink_metadata(server.path().join("loop"))?.is_symlink());
    Ok(())
}

/// A dangling symlink is still an existing final entry in the default
/// configuration; MKCOL must not dereference it into a missing path.
#[cfg(unix)]
#[rstest]
fn mkcol_on_dangling_symlink_rejected(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("missing", server.path().join("broken"))?;

    let resp = fetch!(b"MKCOL", format!("{}broken", server.url())).send()?;
    assert_eq!(resp.status(), 405);
    assert!(std::fs::symlink_metadata(server.path().join("broken"))?.is_symlink());
    Ok(())
}

/// Renaming a directory over a dangling symlink fails with ENOTDIR on Unix;
/// reject it as an invalid destination instead of returning a server error.
#[cfg(unix)]
#[rstest]
fn move_dir_onto_dangling_symlink_rejected(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("srcdir"))?;
    std::fs::write(server.path().join("srcdir/file.txt"), "DATA")?;
    symlink_file("missing", server.path().join("broken"))?;

    let resp = fetch!(b"MOVE", format!("{}srcdir", server.url()))
        .header("Destination", format!("{}broken", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!server.path().join("srcdir").exists());
    assert!(server.path().join("broken/file.txt").is_file());
    assert!(!std::fs::symlink_metadata(server.path().join("broken"))?.is_symlink());
    Ok(())
}

/// MKCOL must distinguish an existing final entry from an unusable ancestor.
/// A dangling symlink or non-directory ancestor conflicts instead of returning
/// AlreadyExists for a path that does not exist.
#[cfg(unix)]
#[rstest]
fn mkcol_with_unusable_ancestor_conflict(
    #[with(&["--external-symlinks", "--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("missing", server.path().join("broken"))?;
    std::fs::write(server.path().join("file"), "DATA")?;

    let resp = fetch!(b"MKCOL", format!("{}broken/child", server.url())).send()?;
    assert_eq!(resp.status(), 409);
    assert!(std::fs::symlink_metadata(server.path().join("broken/child")).is_err());

    let resp = fetch!(b"MKCOL", format!("{}file/child", server.url())).send()?;
    assert_eq!(resp.status(), 409);

    let resp = fetch!(b"MKCOL", format!("{}new/child", server.url())).send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("new/child").is_dir());
    Ok(())
}

/// The new-file editor must not be opened for an existing dangling symlink or
/// through a dangling symlink ancestor, while a valid directory symlink remains
/// usable as an ancestor.
#[cfg(unix)]
#[rstest]
fn new_file_editor_rejects_dangling_symlink_paths(
    #[with(&["--external-symlinks", "--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("missing", server.path().join("broken"))?;
    std::fs::create_dir(server.path().join("target"))?;
    symlink_dir("target", server.path().join("link"))?;

    let resp = fetch!(b"GET", format!("{}broken?edit&new", server.url())).send()?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"GET", format!("{}broken/child?edit&new", server.url())).send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(resp.headers().get("x-dufs-error-code").unwrap(), "conflict");

    let resp = fetch!(b"HEAD", format!("{}broken?edit&new", server.url())).send()?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"GET", format!("{}link/child?edit&new", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let json = utils::retrieve_json(&resp.text()?).unwrap();
    assert_eq!(json["kind"].as_str(), Some("New"));

    let resp = fetch!(b"HEAD", format!("{}link/child?edit&new", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

/// A symlink moved across directories may change its relative target. If it
/// starts pointing outside the root, it is still an entry that DELETE can
/// remove without touching the external target.
#[cfg(unix)]
#[rstest]
fn moved_external_symlink_can_be_deleted(
    #[with(&["-A"])] server: TestServer,
    tmpdir: TempDir,
) -> Result<(), Error> {
    let secret = tmpdir.path().join("secret.txt");
    std::fs::write(&secret, "SECRET")?;
    let tmp_name = tmpdir.path().file_name().unwrap().to_str().unwrap();
    std::fs::create_dir(server.path().join("move-src"))?;
    symlink_file(
        format!("../{tmp_name}/secret.txt"),
        server.path().join("move-src/link"),
    )?;
    assert!(std::fs::metadata(server.path().join("move-src/link")).is_err());

    let resp = fetch!(b"MOVE", format!("{}move-src/link", server.url()))
        .header("Destination", format!("{}link", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(std::fs::metadata(server.path().join("link")).is_ok());

    let resp = reqwest::blocking::get(format!("{}link", server.url()))?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"DELETE", format!("{}link", server.url())).send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("link")).is_err());
    assert_eq!(std::fs::read_to_string(&secret)?, "SECRET");
    Ok(())
}

/// Moving a relative symlink to another directory can make its text resolve
/// back to the destination itself, overwriting a regular file with a loop.
#[cfg(unix)]
#[rstest]
fn move_relative_symlink_to_redirected_target_rejected(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("a"))?;
    std::fs::create_dir(server.path().join("b"))?;
    std::fs::write(server.path().join("a/target.txt"), "ORIGINAL")?;
    std::fs::write(server.path().join("b/target.txt"), "VICTIM")?;
    symlink_file("target.txt", server.path().join("a/link"))?;

    let resp = fetch!(b"MOVE", format!("{}a/link", server.url()))
        .header("Destination", format!("{}b/target.txt", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        std::fs::read_to_string(server.path().join("b/target.txt"))?,
        "VICTIM"
    );
    assert!(std::fs::symlink_metadata(server.path().join("a/link"))?.is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("a/link"))?,
        std::path::PathBuf::from("target.txt")
    );
    Ok(())
}

/// Reaching the destination entry in an intermediate component also loops
/// once `dest` holds the link itself: resolving `b/x` fails with `ENOTDIR`
/// before the move (since `b` is a regular file), but loops with `ELOOP`
/// afterwards.
#[cfg(unix)]
#[rstest]
fn move_symlink_child_text_onto_file_target_rejected(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::write(server.path().join("b"), "VICTIM")?;
    symlink_file("b/x", server.path().join("a"))?;

    let resp = fetch!(b"MOVE", format!("{}a", server.url()))
        .header("Destination", format!("{}b", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(std::fs::read_to_string(server.path().join("b"))?, "VICTIM");
    assert!(std::fs::symlink_metadata(server.path().join("a"))?.is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("a"))?,
        std::path::PathBuf::from("b/x")
    );
    Ok(())
}

/// A symlink whose text would resolve to a nonexistent destination is only
/// creating a loop at an unused path, not destroying regular file contents;
/// this guard intentionally leaves it allowed.
#[cfg(unix)]
#[rstest]
fn move_dangling_symlink_onto_unused_path_allowed(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink_file("b", server.path().join("a"))?;

    let resp = fetch!(b"MOVE", format!("{}a", server.url()))
        .header("Destination", format!("{}b", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(std::fs::symlink_metadata(server.path().join("a")).is_err());
    assert!(std::fs::symlink_metadata(server.path().join("b"))?.is_symlink());
    Ok(())
}

/// Replacing a symlink entry at the destination only replaces that link entry;
/// the final target's contents stay intact, matching #850's semantics.
#[cfg(unix)]
#[rstest]
fn move_symlink_chain_onto_next_hop_replaces_link_entry_only(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::write(server.path().join("c"), "DATA")?;
    symlink_file("c", server.path().join("b"))?;
    symlink_file("b", server.path().join("a"))?;

    let resp = fetch!(b"MOVE", format!("{}a", server.url()))
        .header("Destination", format!("{}b", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(std::fs::symlink_metadata(server.path().join("a")).is_err());
    assert!(std::fs::symlink_metadata(server.path().join("b"))?.is_symlink());
    assert_eq!(
        std::fs::read_link(server.path().join("b"))?,
        std::path::PathBuf::from("b")
    );
    assert_eq!(std::fs::read_to_string(server.path().join("c"))?, "DATA");
    Ok(())
}

/// Moving a directory under a symlink to an unrelated sibling directory is
/// not a self-move and must not be blocked by the containment check.
#[cfg(unix)]
#[rstest]
fn move_directory_under_sibling_symlink_allowed(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("realdir"))?;
    std::fs::write(server.path().join("realdir/file.txt"), "data")?;
    std::fs::create_dir_all(server.path().join("other/sub"))?;
    symlink_dir("other", server.path().join("sibling_link"))?;

    let resp = fetch!(b"MOVE", format!("{}realdir", server.url()))
        .header(
            "Destination",
            format!("{}sibling_link/sub/dir", server.url()),
        )
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(std::fs::symlink_metadata(server.path().join("realdir")).is_err());
    assert_eq!(
        std::fs::read_to_string(server.path().join("other/sub/dir/file.txt"))?,
        "data"
    );
    Ok(())
}
