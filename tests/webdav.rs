mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer, FILES};
use jiff::{fmt::rfc2822, Span};
use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH, IF_UNMODIFIED_SINCE, LAST_MODIFIED};
use rstest::rstest;
use xml::escape::escape_str_pcdata;

fn file_etag(server: &TestServer, name: &str) -> Result<String, Error> {
    let resp = fetch!(b"HEAD", format!("{}{}", server.url(), name)).send()?;
    Ok(resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("Received no valid etag header")
        .to_owned())
}

fn file_last_modified(server: &TestServer, name: &str) -> Result<String, Error> {
    let resp = fetch!(b"HEAD", format!("{}{}", server.url(), name)).send()?;
    Ok(resp
        .headers()
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .expect("Received no valid last modified header")
        .to_owned())
}

#[rstest]
fn propfind_dir(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    assert!(body.contains("<D:displayname>dir1</D:displayname>"));
    for f in FILES {
        assert!(body.contains(&format!("<D:href>/dir1/{}</D:href>", utils::encode_uri(f))));
        assert!(body.contains(&format!(
            "<D:displayname>{}</D:displayname>",
            escape_str_pcdata(f)
        )));
    }
    Ok(())
}

#[rstest]
fn propfind_dir_depth0(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("depth", "0")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    assert!(body.contains("<D:displayname>dir1</D:displayname>"));
    assert_eq!(
        body.lines()
            .filter(|v| *v == "<D:status>HTTP/1.1 200 OK</D:status>")
            .count(),
        1
    );
    Ok(())
}

#[rstest]
fn propfind_dir_depth2(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("depth", "2")
        .send()?;
    assert_eq!(resp.status(), 400);
    let body = resp.text()?;
    assert_eq!(body, "Invalid depth: only 0 and 1 are allowed.");
    Ok(())
}

#[rstest]
fn propfind_dir_depth_infinity(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("depth", "infinity")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/xml; charset=utf-8")
    );
    let body = resp.text()?;
    assert!(body.contains("<D:propfind-finite-depth/>"));
    Ok(())
}

#[rstest]
fn propfind_404(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn propfind_double_slash(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", server.url()).send()?;
    assert_eq!(resp.status(), 207);
    Ok(())
}

#[rstest]
fn propfind_file(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    assert!(body.contains("<D:displayname>test.html</D:displayname>"));
    assert_eq!(
        body.lines()
            .filter(|v| *v == "<D:status>HTTP/1.1 200 OK</D:status>")
            .count(),
        1
    );
    Ok(())
}

#[rstest]
fn propfind_file_getetag(server: TestServer) -> Result<(), Error> {
    let etag = file_etag(&server, "test.html")?;
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("depth", "0")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains(&format!("<D:getetag>{etag}</D:getetag>")));
    Ok(())
}

#[rstest]
fn propfind_dir_getetag(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;

    for name in ["dir1/test.txt", "dir1/test.html", "dir1/index.html"] {
        let etag = file_etag(&server, name)?;
        assert!(
            body.contains(&format!("<D:getetag>{etag}</D:getetag>")),
            "missing getetag for {name}"
        );
    }
    Ok(())
}

#[rstest]
fn propfind_getetag_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}test.txt", server.url()))
        .header("depth", "0")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    let etag = body
        .split("<D:getetag>")
        .nth(1)
        .and_then(|v| v.split("</D:getetag>").next())
        .expect("PROPFIND response has no getetag");

    let resp = fetch!(b"PUT", format!("{}test.txt", server.url()))
        .header(IF_MATCH, etag)
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 204);

    let new_etag = file_etag(&server, "test.txt")?;
    assert_ne!(etag, new_etag.as_str());
    Ok(())
}

#[rstest]
fn proppatch_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    Ok(())
}

#[rstest]
fn proppatch_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1</D:href>"));
    Ok(())
}

#[rstest]
fn proppatch_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn proppatch_not_allow_upload(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        resp.headers().get("x-dufs-error-code").unwrap(),
        "upload-disabled"
    );
    Ok(())
}

#[rstest]
fn mkcol_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url())).send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("newdir").is_dir());
    Ok(())
}

#[rstest]
fn mkcol_not_allow_upload(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url())).send()?;
    assert_eq!(resp.status(), 403);
    assert!(!server.path().join("newdir").exists());
    Ok(())
}

#[rstest]
fn mkcol_already_exists(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 405);
    Ok(())
}

#[rstest]
fn copy_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    // RFC 4918 §9.8.5: overwriting an existing destination is 204.
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(format!("{}test.html", server.url()))?;
    assert_eq!(resp.text()?, "This is test.html");
    Ok(())
}

#[rstest]
fn copy_not_allow_upload(server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn copy_no_overwrite_without_delete(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let dest_url = format!("{}test.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    Ok(())
}

#[rstest]
fn copy_new_file_without_delete(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    Ok(())
}

#[rstest]
fn copy_overwrite_false(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}test.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    Ok(())
}

#[rstest]
fn copy_overwrite_false_lowercase(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}test.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "f")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    Ok(())
}

#[rstest]
fn copy_overwrite_true_lowercase(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}test.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "t")
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn copy_overwrite_invalid(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}test.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "false")
        .send()?;
    assert_eq!(resp.status(), 400);
    let resp = reqwest::blocking::get(dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    Ok(())
}

#[rstest]
fn copy_onto_itself(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let resp = fetch!(b"COPY", &url)
        .header("Destination", &url)
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn copy_onto_itself_overwrite_false(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let resp = fetch!(b"COPY", &url)
        .header("Destination", &url)
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn copy_onto_itself_invalid_overwrite(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let resp = fetch!(b"COPY", &url)
        .header("Destination", &url)
        .header("Overwrite", "false")
        .send()?;
    assert_eq!(resp.status(), 400);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn copy_onto_hardlink_alias(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let src = server.path().join("test.txt");
    let alias = server.path().join("alias.txt");
    std::fs::hard_link(&src, &alias)?;
    let url = format!("{}test.txt", server.url());
    let alias_url = format!("{}alias.txt", server.url());
    let resp = fetch!(b"COPY", &url)
        .header("Destination", &alias_url)
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(alias_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn copy_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}404", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 404);
    assert!(!server.path().join("test2.html").exists());
    Ok(())
}

#[rstest]
fn move_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    let resp = reqwest::blocking::get(origin_url)?;
    assert_eq!(resp.status(), 404);

    // RFC 4918 §9.9.4: overwriting an existing destination is 204.
    let resp = fetch!(b"MOVE", format!("{}index.html", server.url()))
        .header("Destination", &new_url)
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn move_not_allow_upload(#[with(&["--allow-delete"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(&origin_url)?;
    assert_eq!(resp.text()?, "This is test.html");
    assert!(!server.path().join("test2.html").exists());
    Ok(())
}

#[rstest]
fn move_not_allow_delete(#[with(&["--allow-upload"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(&origin_url)?;
    assert_eq!(resp.text()?, "This is test.html");
    assert!(!server.path().join("test2.html").exists());
    Ok(())
}

#[rstest]
fn move_overwrite_false(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}index.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("{}test.txt", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_overwrite_false_lowercase(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}index.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "f")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("{}test.txt", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_overwrite_invalid(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}index.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "false")
        .send()?;
    assert_eq!(resp.status(), 400);
    let resp = reqwest::blocking::get(&dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("{}test.txt", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_onto_itself(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let resp = fetch!(b"MOVE", &url)
        .header("Destination", &url)
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_onto_itself_overwrite_false(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let resp = fetch!(b"MOVE", &url)
        .header("Destination", &url)
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_onto_itself_invalid_overwrite(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let resp = fetch!(b"MOVE", &url)
        .header("Destination", &url)
        .header("Overwrite", "false")
        .send()?;
    assert_eq!(resp.status(), 400);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_onto_hardlink_alias(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let src = server.path().join("test.txt");
    let alias = server.path().join("alias.txt");
    std::fs::hard_link(&src, &alias)?;
    let url = format!("{}test.txt", server.url());
    let alias_url = format!("{}alias.txt", server.url());
    let resp = fetch!(b"MOVE", &url)
        .header("Destination", &alias_url)
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    let resp = reqwest::blocking::get(&alias_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_case_only_rename(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.txt", server.url());
    let new_url = format!("{}TEST.TXT", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .header("Overwrite", "T")
        .send()?;
    let expected = if utils::fs_folds_case(server.path()) {
        204
    } else {
        201
    };
    assert_eq!(resp.status(), expected);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    let names: Vec<String> = std::fs::read_dir(server.path())?
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|name| name == "TEST.TXT"));
    assert!(!names.iter().any(|name| name == "test.txt"));
    Ok(())
}

#[rstest]
fn move_case_only_rename_overwrite_false(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.txt", server.url());
    let new_url = format!("{}TEST.TXT", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .header("Overwrite", "F")
        .send()?;
    let expected = if utils::fs_folds_case(server.path()) {
        204
    } else {
        201
    };
    assert_eq!(resp.status(), expected);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    let names: Vec<String> = std::fs::read_dir(server.path())?
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|name| name == "TEST.TXT"));
    assert!(!names.iter().any(|name| name == "test.txt"));
    Ok(())
}

#[rstest]
fn move_overwrite_nonempty_directory(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let src = server.path().join("src-dir");
    let dest = server.path().join("dest-dir");
    std::fs::create_dir(&src)?;
    std::fs::write(src.join("src.txt"), b"source")?;
    std::fs::create_dir(&dest)?;
    std::fs::write(dest.join("dest.txt"), b"destination")?;

    let resp = fetch!(b"MOVE", format!("{}src-dir", server.url()))
        .header("Destination", format!("{}dest-dir", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(resp.headers().get("x-dufs-error-code").unwrap(), "conflict");
    assert_eq!(resp.text()?, "Conflict: destination directory is not empty");
    assert_eq!(std::fs::read(src.join("src.txt"))?, b"source");
    assert_eq!(std::fs::read(dest.join("dest.txt"))?, b"destination");
    Ok(())
}

#[rstest]
fn move_directory_case_only_rename(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    if !utils::fs_folds_case(server.path()) {
        return Ok(());
    }
    std::fs::create_dir_all(server.path().join("mydir"))?;
    std::fs::write(server.path().join("mydir/a.txt"), "DATA")?;
    let resp = fetch!(b"MOVE", format!("{}mydir", server.url()))
        .header("Destination", format!("{}MYDIR", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert_eq!(
        std::fs::read_to_string(server.path().join("MYDIR/a.txt"))?,
        "DATA"
    );
    let names: Vec<String> = std::fs::read_dir(server.path())?
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|name| name == "MYDIR"));
    assert!(!names.iter().any(|name| name == "mydir"));
    Ok(())
}

#[rstest]
fn move_overwrite_false_missing_destination(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    let resp = reqwest::blocking::get(format!("{}test.html", server.url()))?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn move_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}404", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 404);
    assert!(!server.path().join("test2.html").exists());
    Ok(())
}

#[rstest]
fn lock_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    Ok(())
}

#[rstest]
fn lock_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn unlock_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn unlock_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn put_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"PUT", &url)
        .header(IF_MATCH, "\"stale\"")
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 412);

    let resp = fetch!(b"PUT", &url)
        .header(IF_MATCH, etag.as_str())
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "changed");
    Ok(())
}

#[rstest]
fn put_if_none_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());

    let resp = fetch!(b"PUT", &url)
        .header(IF_NONE_MATCH, "*")
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "This is test.txt");

    let new_url = format!("{}new.txt", server.url());
    let resp = fetch!(b"PUT", &new_url)
        .header(IF_NONE_MATCH, "*")
        .body("new")
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.text()?, "new");
    Ok(())
}

#[rstest]
fn wildcard_preconditions_without_cache_validators(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let path = server.path().join("test.txt");
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(std::time::UNIX_EPOCH - std::time::Duration::from_secs(60 * 60 * 24))?;
    drop(file);

    // The pre-epoch mtime prevents ETag and Last-Modified from being produced.
    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get(ETAG).is_none());
    assert!(resp.headers().get(LAST_MODIFIED).is_none());

    let resp = fetch!(b"GET", &url).header(IF_NONE_MATCH, "*").send()?;
    assert_eq!(resp.status(), 304);
    let resp = fetch!(b"GET", &url).header(IF_MATCH, "*").send()?;
    assert_eq!(resp.status(), 200);

    let resp = fetch!(b"PUT", &url)
        .header(IF_NONE_MATCH, "*")
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "This is test.txt");

    let resp = fetch!(b"PUT", &url)
        .header(IF_MATCH, "*")
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "changed");
    Ok(())
}

#[rstest]
fn put_if_unmodified_since(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let last_modified = file_last_modified(&server, "test.txt")?;
    let modified_at = rfc2822::parse(&last_modified)?;
    let stale = modified_at
        .checked_sub(Span::new().days(1))?
        .strftime("%a, %d %b %Y %T GMT")
        .to_string();

    let resp = fetch!(b"PUT", &url)
        .header(IF_UNMODIFIED_SINCE, stale)
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "This is test.txt");

    let resp = fetch!(b"PUT", &url)
        .header(IF_UNMODIFIED_SINCE, last_modified)
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "changed");
    Ok(())
}

#[rstest]
fn delete_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"DELETE", &url)
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");

    let resp = fetch!(b"DELETE", &url)
        .header(IF_MATCH, etag.as_str())
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn copy_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let new_url = format!("{}test2.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"COPY", &url)
        .header("Destination", &new_url)
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"COPY", &url)
        .header("Destination", &new_url)
        .header(IF_MATCH, etag.as_str())
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let new_url = format!("{}test2.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"MOVE", &url)
        .header("Destination", &new_url)
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"MOVE", &url)
        .header("Destination", &new_url)
        .header(IF_MATCH, etag.as_str())
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.text()?, "This is test.txt");
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn mkcol_if_match_missing(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url()))
        .header(IF_MATCH, "*")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert!(!server.path().join("newdir").exists());
    Ok(())
}

#[rstest]
fn mkcol_if_none_match_missing(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url()))
        .header(IF_NONE_MATCH, "*")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("newdir").is_dir());
    Ok(())
}

#[rstest]
fn propfind_if_none_match(server: TestServer) -> Result<(), Error> {
    let etag = file_etag(&server, "test.html")?;
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header(IF_NONE_MATCH, etag.as_str())
        .send()?;
    assert_eq!(resp.status(), 412);
    Ok(())
}

#[rstest]
fn proppatch_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    Ok(())
}

#[rstest]
fn patch_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;
    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "bytes=0-")
        .header(IF_MATCH, "\"stale\"")
        .body("corrupted")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "This is test.txt");

    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "bytes=0-")
        .header(IF_MATCH, etag.as_str())
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "changed test.txt");
    Ok(())
}
