mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

#[rstest]
fn invalid_path(#[with(&["--path-prefix", "/foo"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}bar", server.url())).send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("invalid-path"));
    Ok(())
}

#[rstest]
fn invalid_destination(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url())).send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("invalid-destination"));
    Ok(())
}

#[rstest]
fn invalid_depth(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1/", server.url()))
        .header("Depth", "2")
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("invalid-depth"));
    assert_eq!(resp.text()?, "Invalid depth: expected 0, 1, or infinity.");
    Ok(())
}

#[rstest]
fn invalid_upload_offset(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "bogus")
        .body("abc")
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("invalid-upload-offset"));
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );

    let resp = fetch!(b"PATCH", &url).body("abc").send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("missing-upload-offset"));
    Ok(())
}

#[rstest]
fn partial_put_not_supported(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let resp = fetch!(b"PUT", &url)
        .header("Content-Range", "bytes 3-5/6")
        .body("123")
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("partial-put-not-supported"));
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "This is test.txt");

    let url = format!("{}partial.txt", server.url());
    let resp = fetch!(b"PUT", &url)
        .header("Content-Range", "bytes 0-2/3")
        .body("abc")
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("partial-put-not-supported"));
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
#[case(b"PUT", "new.txt", Some("abc"), "upload-disabled")]
#[case(b"DELETE", "test.txt", None, "delete-disabled")]
#[case(b"GET", "test.txt?hash", None, "hash-disabled")]
fn permission_disabled(
    server: TestServer,
    #[case] method: &[u8],
    #[case] path: &str,
    #[case] body: Option<&str>,
    #[case] code: &str,
) -> Result<(), Error> {
    let mut request = fetch!(method, format!("{}{path}", server.url()));
    if let Some(body) = body {
        request = request.body(body.to_owned());
    }
    let resp = request.send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some(code));
    Ok(())
}

#[rstest]
fn put_directory(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PUT", format!("{}dir1/", server.url()))
        .body("abc")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("is-a-directory"));
    Ok(())
}

#[rstest]
fn copy_directory(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"COPY", format!("{}dir1/", server.url()))
        .header("Destination", format!("{}copied", server.url()))
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("copied").is_dir());
    assert_eq!(
        std::fs::read_to_string(server.path().join("copied/test.txt"))?,
        "This is dir1/test.txt"
    );
    Ok(())
}

#[rstest]
#[case("dir1")]
#[case("dir1/")]
fn mkcol_already_exists(
    #[with(&["-A"])] server: TestServer,
    #[case] dir: &str,
) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}{dir}", server.url())).send()?;
    assert_eq!(resp.status(), 405);
    assert_eq!(utils::error_code(&resp), Some("already-exists"));
    assert_eq!(
        resp.headers().get("allow").unwrap(),
        "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,COPY,PROPPATCH,DELETE,MOVE"
    );
    Ok(())
}

#[rstest]
fn method_not_implemented(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §15.6.2: unrecognized methods return 501, not 405.
    let resp = fetch!(b"FOO", server.url()).send()?;
    assert_eq!(resp.status(), 501);
    assert_eq!(utils::error_code(&resp), Some("not-implemented"));
    Ok(())
}

#[rstest]
fn precondition_failed(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}test.txt", server.url()))
        .header("If-Match", "\"bogus\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert_eq!(utils::error_code(&resp), Some("precondition-failed"));
    Ok(())
}

#[rstest]
#[case(b"COPY", "index.html", "F", (412, "destination-exists"), None, false)]
#[case(b"COPY", "index.html", "false", (400, "invalid-overwrite"), None, false)]
#[case(
    b"MOVE",
    "index.html",
    "F",
    (412, "destination-exists"),
    Some("false"),
    false
)]
#[case(b"MOVE", "dir1/", "F", (412, "destination-exists"), Some("true"), true)]
fn copy_move_overwrite_error(
    #[with(&["-A"])] server: TestServer,
    #[case] method: &[u8],
    #[case] destination: &str,
    #[case] overwrite: &str,
    #[case] expected_error: (u16, &str),
    #[case] dir_flags: Option<&str>,
    #[case] check_side_effects: bool,
) -> Result<(), Error> {
    let resp = fetch!(method, format!("{}test.txt", server.url()))
        .header("Destination", format!("{}{destination}", server.url()))
        .header("Overwrite", overwrite)
        .send()?;
    assert_eq!(resp.status(), expected_error.0);
    assert_eq!(utils::error_code(&resp), Some(expected_error.1));
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-is-dir")
            .and_then(|v| v.to_str().ok()),
        dir_flags
    );
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-entry-is-dir")
            .and_then(|v| v.to_str().ok()),
        dir_flags
    );
    if check_side_effects {
        assert!(server.path().join("test.txt").is_file());
        assert!(server.path().join("dir1/index.html").is_file());
    }
    Ok(())
}

#[rstest]
fn move_file_onto_directory(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}dir1/", server.url()))
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!server.path().join("test.txt").exists());
    assert!(server.path().join("dir1").is_file());
    assert_eq!(
        std::fs::read_to_string(server.path().join("dir1"))?,
        "This is test.txt"
    );
    Ok(())
}

#[rstest]
fn copy_file_onto_directory(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}dir1/", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "This is test.txt"
    );
    assert!(server.path().join("dir1").is_file());
    assert_eq!(
        std::fs::read_to_string(server.path().join("dir1"))?,
        "This is test.txt"
    );
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn copy_file_onto_directory_symlink(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("real-dir"))?;
    std::os::unix::fs::symlink("real-dir", server.path().join("dirlink"))?;

    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}dirlink", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!std::fs::symlink_metadata(server.path().join("dirlink"))?.is_symlink());
    assert_eq!(
        std::fs::read_to_string(server.path().join("dirlink"))?,
        "This is test.txt"
    );
    assert!(server.path().join("real-dir").is_dir());
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn copy_directory_symlink_source(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("target-dir"))?;
    std::os::unix::fs::symlink("target-dir", server.path().join("dirlink"))?;

    let resp = fetch!(b"COPY", format!("{}dirlink", server.url()))
        .header("Destination", format!("{}copied", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("is-a-directory"));
    assert!(!server.path().join("copied").exists());
    Ok(())
}

#[rstest]
fn copy_directory_into_itself(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"COPY", format!("{}dir1", server.url()))
        .header("Destination", format!("{}dir1/nested", server.url()))
        .send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(utils::error_code(&resp), Some("conflict"));
    assert!(server.path().join("dir1/index.html").is_file());
    assert!(!server.path().join("dir1/nested").exists());

    std::fs::create_dir(server.path().join("dir1/nested"))?;
    std::fs::write(server.path().join("dir1/nested/keep.txt"), "keep")?;
    let resp = fetch!(b"COPY", format!("{}dir1/nested", server.url()))
        .header("Destination", format!("{}dir1", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(utils::error_code(&resp), Some("conflict"));
    assert!(server.path().join("dir1/nested/keep.txt").is_file());
    Ok(())
}

#[rstest]
fn move_directory_into_itself(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MOVE", format!("{}dir1", server.url()))
        .header("Destination", format!("{}dir1/nested", server.url()))
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(utils::error_code(&resp), Some("conflict"));
    assert!(server.path().join("dir1/index.html").is_file());
    assert!(!server.path().join("dir1/nested").exists());

    let resp = fetch!(b"MOVE", format!("{}dir1", server.url()))
        .header("Destination", format!("{}dir1/new/nested", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(utils::error_code(&resp), Some("conflict"));
    assert!(server.path().join("dir1/index.html").is_file());
    assert!(!server.path().join("dir1/new").exists());
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn move_directory_into_itself_via_symlink_alias(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("realdir"))?;
    std::fs::write(server.path().join("realdir/keep.txt"), "keep")?;
    std::os::unix::fs::symlink("realdir", server.path().join("linkdir"))?;

    let resp = fetch!(b"MOVE", format!("{}realdir", server.url()))
        .header("Destination", format!("{}linkdir/newdir/sub", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(utils::error_code(&resp), Some("conflict"));
    assert!(!server.path().join("realdir/newdir").exists());
    assert_eq!(
        std::fs::read_to_string(server.path().join("realdir/keep.txt"))?,
        "keep"
    );
    Ok(())
}

#[rstest]
fn move_directory_onto_non_empty_directory(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"MOVE", format!("{}dir1", server.url()))
        .header("Destination", format!("{}dir2/", server.url()))
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!server.path().join("dir1").exists());
    assert_eq!(
        std::fs::read_to_string(server.path().join("dir2/test.txt"))?,
        "This is dir1/test.txt"
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("dir2/index.html"))?,
        "This is dir1/index.html"
    );
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn move_directory_onto_unreadable_empty_directory(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    let src = server.path().join("move-src");
    let dst = server.path().join("move-dst");
    std::fs::create_dir(&src)?;
    std::fs::write(src.join("a.txt"), "DATA")?;
    std::fs::create_dir(&dst)?;
    std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o300))?;
    if std::fs::read_dir(&dst).is_ok() {
        // Privileged users bypass directory permissions.
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o700))?;
        return Ok(());
    }
    let resp = fetch!(b"MOVE", format!("{}move-src", server.url()))
        .header("Destination", format!("{}move-dst/", server.url()))
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert_eq!(utils::error_code(&resp), Some("destination-exists"));
    assert_eq!(
        resp.headers()
            .get("x-dufs-destination-is-dir")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let resp = fetch!(b"MOVE", format!("{}move-src", server.url()))
        .header("Destination", format!("{}move-dst/", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert_eq!(std::fs::read_to_string(dst.join("a.txt"))?, "DATA");
    assert!(!src.exists());
    Ok(())
}

#[rstest]
fn archive_disabled(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}?zip", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    assert_eq!(utils::error_code(&resp), Some("archive-disabled"));
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn internal_error_on_unreadable_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    let dir = server.path().join("unreadable");
    std::fs::create_dir(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000))?;
    if std::fs::read_dir(&dir).is_ok() {
        // Privileged users bypass directory permissions.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        return Ok(());
    }

    let resp = fetch!(b"GET", format!("{}unreadable/", server.url())).send()?;
    assert_eq!(resp.status(), 500);
    assert_eq!(utils::error_code(&resp), Some("internal-error"));

    let resp = fetch!(b"PROPFIND", format!("{}unreadable/", server.url()))
        .header("Depth", "1")
        .send()?;
    assert_eq!(resp.status(), 500);
    Ok(())
}
