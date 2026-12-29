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

fn dav_error_code(resp: &reqwest::blocking::Response) -> Option<&str> {
    resp.headers()
        .get("x-dufs-error-code")
        .and_then(|v| v.to_str().ok())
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
    assert_eq!(body, "Invalid depth: expected 0, 1, or infinity.");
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
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .body(r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test"><D:set><D:prop><X:title>New</X:title></D:prop></D:set></D:propertyupdate>"#)
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    assert!(body.contains("title"));
    assert!(body.contains("403 Forbidden"));
    Ok(())
}

#[rstest]
fn proppatch_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}dir1", server.url()))
        .body(r#"<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><D:displayname/></D:prop></D:remove></D:propertyupdate>"#)
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1</D:href>"));
    assert!(body.contains("displayname"));
    assert!(body.contains("403 Forbidden"));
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
    assert_eq!(resp.status(), 204);
    assert_eq!(std::fs::read(dest.join("src.txt"))?, b"source");
    assert!(!dest.join("dest.txt").exists());
    assert!(!src.exists());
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
fn lock_not_supported(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 501);
    Ok(())
}

#[rstest]
fn unlock_not_supported(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"UNLOCK", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 501);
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

/// RFC 9110 §13.2.1: if the request without preconditions would fail with a
/// status other than 2xx/412, conditional headers (including `If`) are ignored.
#[rstest]
fn copy_move_ignore_preconditions_on_invalid_destination(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let src = format!("{}test.txt", server.url());
    let invalid_dest = format!("{}../outside.txt", server.url());
    let client = reqwest::blocking::Client::new();

    for method in [b"COPY".as_slice(), b"MOVE".as_slice()] {
        // Missing Destination + failing If-Match -> 400, not 412.
        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header(IF_MATCH, "\"stale\"")
            .send()?;
        assert_eq!(resp.status(), 400, "{method:?}");
        assert_eq!(dav_error_code(&resp), Some("invalid-destination"));

        // Invalid Destination + failing If-Match -> 400.
        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header("Destination", &invalid_dest)
            .header(IF_MATCH, "\"stale\"")
            .send()?;
        assert_eq!(resp.status(), 400, "{method:?}");
        assert_eq!(dav_error_code(&resp), Some("invalid-destination"));

        // Missing Destination + failing If -> 400.
        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header("If", "([\"stale\"])")
            .send()?;
        assert_eq!(resp.status(), 400, "{method:?}");
        assert_eq!(dav_error_code(&resp), Some("invalid-destination"));

        // Missing Destination + malformed If -> 400 (invalid destination).
        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header("If", "([\"")
            .header(IF_MATCH, "\"stale\"")
            .send()?;
        assert_eq!(resp.status(), 400, "{method:?}");
        assert_eq!(dav_error_code(&resp), Some("invalid-destination"));
    }

    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "This is test.txt"
    );
    Ok(())
}

#[rstest]
fn copy_move_ignore_preconditions_on_invalid_overwrite(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let src = format!("{}test.txt", server.url());
    let new_dest = format!("{}test2.txt", server.url());
    let existing_dest = format!("{}index.html", server.url());
    let client = reqwest::blocking::Client::new();

    for method in [b"COPY".as_slice(), b"MOVE".as_slice()] {
        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header("Destination", &new_dest)
            .header("Overwrite", "false")
            .header(IF_MATCH, "\"stale\"")
            .send()?;
        assert_eq!(resp.status(), 400, "{method:?}");
        assert_eq!(dav_error_code(&resp), Some("invalid-overwrite"));

        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header("Destination", &new_dest)
            .header("Overwrite", "false")
            .header("If", "([\"stale\"])")
            .send()?;
        assert_eq!(resp.status(), 400, "{method:?}");
        assert_eq!(dav_error_code(&resp), Some("invalid-overwrite"));

        // DestinationExists itself is a 412; its specific error takes
        // precedence over the conditional headers.
        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header("Destination", &existing_dest)
            .header("Overwrite", "F")
            .header(IF_MATCH, "\"stale\"")
            .send()?;
        assert_eq!(resp.status(), 412, "{method:?}");
        assert_eq!(dav_error_code(&resp), Some("destination-exists"));
    }

    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "This is test.txt"
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("index.html"))?,
        "This is index.html"
    );
    assert!(!server.path().join("test2.txt").exists());
    Ok(())
}

#[rstest]
fn copy_move_ignore_preconditions_on_forbidden_destination(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let client = reqwest::blocking::Client::new();

    for method in [b"COPY".as_slice(), b"MOVE".as_slice()] {
        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &url)
            .header("Destination", &url)
            .header("Overwrite", "T")
            .header(IF_MATCH, "\"stale\"")
            .send()?;
        assert_eq!(resp.status(), 403, "{method:?}");

        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &url)
            .header("Destination", &url)
            .header("Overwrite", "T")
            .header("If", "([\"stale\"])")
            .send()?;
        assert_eq!(resp.status(), 403, "{method:?}");
    }

    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "This is test.txt"
    );
    Ok(())
}

#[rstest]
fn copy_move_if_header_precedes_conditional_headers(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let src = format!("{}test.txt", server.url());
    let dest = format!("{}test2.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    // A failing `If` takes precedence over a passing If-Match.
    let client = reqwest::blocking::Client::new();
    for method in [b"COPY".as_slice(), b"MOVE".as_slice()] {
        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header("Destination", &dest)
            .header(IF_MATCH, etag.as_str())
            .header("If", "([\"stale\"])")
            .send()?;
        assert_eq!(resp.status(), 412, "{method:?}");
        assert_eq!(dav_error_code(&resp), Some("precondition-failed"));

        let resp = client
            .request(reqwest::Method::from_bytes(method)?, &src)
            .header("Destination", &dest)
            .header(IF_MATCH, "\"stale\"")
            .header("If", "([\"")
            .send()?;
        assert_eq!(resp.status(), 400, "{method:?}");
        assert!(!server.path().join("test2.txt").exists());
        assert_eq!(
            std::fs::read_to_string(server.path().join("test.txt"))?,
            "This is test.txt"
        );
    }

    let resp = fetch!(b"COPY", &src)
        .header("Destination", &dest)
        .header("If", format!("([{etag}])"))
        .send()?;
    assert_eq!(resp.status(), 201);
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
    let body = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test"><D:set><D:prop><X:title>New</X:title></D:prop></D:set></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .header(IF_MATCH, "\"stale\"")
        .body(body)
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

#[rstest]
fn propfind_named_properties_and_missing_propstat(server: TestServer) -> Result<(), Error> {
    let body = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/><D:getcontentlength/><D:missing/></D:prop></D:propfind>"#;
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 207);
    let text = resp.text()?;
    assert!(text.contains("<D:displayname>test.html</D:displayname>"));
    assert!(text.contains("<D:getcontentlength>"));
    assert!(text.contains("<D:missing/>"));
    assert!(text.contains("HTTP/1.1 404 Not Found"));
    assert!(!text.contains("getlastmodified"));
    Ok(())
}

#[rstest]
fn propfind_property_count_limit(server: TestServer) -> Result<(), Error> {
    let prop_body = |count: usize| {
        let mut body = String::from(r#"<D:propfind xmlns:D="DAV:"><D:prop>"#);
        for i in 0..count {
            body.push_str(&format!("<D:p{i}/>"));
        }
        body.push_str("</D:prop></D:propfind>");
        body
    };

    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .body(prop_body(32))
        .send()?;
    assert_eq!(resp.status(), 207);

    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .body(prop_body(33))
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(
        resp.text()?,
        "Too many properties in PROPFIND request (max 32)"
    );

    let mut include_body = String::from(r#"<D:propfind xmlns:D="DAV:"><D:allprop/><D:include>"#);
    for i in 0..33 {
        include_body.push_str(&format!("<D:p{i}/>"));
    }
    include_body.push_str("</D:include></D:propfind>");
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .body(include_body)
        .send()?;
    assert_eq!(resp.status(), 400);
    Ok(())
}

#[rstest]
fn proppatch_property_count_limit(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let proppatch_body = |set_count: usize, remove_count: usize| {
        let mut body = String::from(r#"<D:propertyupdate xmlns:D="DAV:">"#);
        if set_count > 0 {
            body.push_str("<D:set><D:prop>");
            for i in 0..set_count {
                body.push_str(&format!("<D:p{i}>value</D:p{i}>"));
            }
            body.push_str("</D:prop></D:set>");
        }
        if remove_count > 0 {
            body.push_str("<D:remove><D:prop>");
            for i in 0..remove_count {
                body.push_str(&format!("<D:p{i}/>"));
            }
            body.push_str("</D:prop></D:remove>");
        }
        body.push_str("</D:propertyupdate>");
        body
    };
    let url = format!("{}test.html", server.url());

    let resp = fetch!(b"PROPPATCH", &url)
        .body(proppatch_body(32, 0))
        .send()?;
    assert_eq!(resp.status(), 207);

    let resp = fetch!(b"PROPPATCH", &url)
        .body(proppatch_body(33, 0))
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(
        resp.text()?,
        "Too many properties in PROPPATCH request (max 32)"
    );

    let resp = fetch!(b"PROPPATCH", &url)
        .body(proppatch_body(0, 33))
        .send()?;
    assert_eq!(resp.status(), 400);

    let resp = fetch!(b"PROPPATCH", &url)
        .body(proppatch_body(16, 17))
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(
        resp.text()?,
        "Too many properties in PROPPATCH request (max 32)"
    );
    Ok(())
}

#[rstest]
fn propfind_propname_and_empty_body(server: TestServer) -> Result<(), Error> {
    let body = r#"<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>"#;
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 207);
    let text = resp.text()?;
    assert!(text.contains("<D:displayname/>"));
    assert!(text.contains("<D:getcontentlength/>"));
    assert!(!text.contains("<D:displayname>test.html</D:displayname>"));

    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .send()?;
    assert_eq!(resp.status(), 207);
    assert!(resp
        .text()?
        .contains("<D:displayname>test.html</D:displayname>"));
    Ok(())
}

#[rstest]
fn propfind_invalid_xml(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .body("<D:propfind")
        .send()?;
    assert_eq!(resp.status(), 400);
    Ok(())
}

#[rstest]
fn propfind_ignores_depth_on_file(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "2")
        .send()?;
    assert_eq!(resp.status(), 207);
    Ok(())
}

#[rstest]
fn propfind_missing_depth_dir_defaults_to_depth_one(server: TestServer) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("dir1/nested"))?;
    std::fs::write(server.path().join("dir1/nested/deep.txt"), "deep")?;

    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    assert!(body.contains("<D:href>/dir1/nested/</D:href>"));
    assert!(!body.contains("<D:href>/dir1/nested/deep.txt</D:href>"));
    Ok(())
}

#[rstest]
fn propfind_rejects_unknown_or_empty_xml_directives(server: TestServer) -> Result<(), Error> {
    for body in [
        r#"<D:propfind xmlns:D="DAV:"><E:expired-props xmlns:E="urn:test"/></D:propfind>"#,
        r#"<D:propfind xmlns:D="DAV:"/>"#,
        r#"<D:propfind xmlns:D="DAV:"><D:propname><D:displayname/></D:propname></D:propfind>"#,
        r#"<D:propfind xmlns:D="DAV:"><D:allprop/><D:prop><D:displayname/></D:prop></D:propfind>"#,
    ] {
        let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
            .header("Depth", "0")
            .body(body)
            .send()?;
        assert_eq!(resp.status(), 400, "body: {body}");
    }
    Ok(())
}

#[rstest]
fn webdav_methods_reject_unhandled_bodies(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}body-dir", server.url()))
        .body("ignored")
        .send()?;
    assert_eq!(resp.status(), 415);
    assert!(!server.path().join("body-dir").exists());

    let resp = fetch!(b"DELETE", format!("{}test.txt", server.url()))
        .body("ignored")
        .send()?;
    assert_eq!(resp.status(), 415);
    assert!(server.path().join("test.txt").exists());

    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}copied.txt", server.url()))
        .body("ignored")
        .send()?;
    assert_eq!(resp.status(), 415);
    assert!(!server.path().join("copied.txt").exists());

    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}moved.txt", server.url()))
        .body("ignored")
        .send()?;
    assert_eq!(resp.status(), 415);
    assert!(server.path().join("test.txt").exists());
    assert!(!server.path().join("moved.txt").exists());
    Ok(())
}

#[rstest]
fn preconditions_follow_normal_request_validation(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}missing.txt", server.url()))
        .header("If", "([\"stale\"])")
        .send()?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"DELETE", format!("{}missing.txt", server.url()))
        .header("If", "([\"stale\"])")
        .send()?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"PUT", format!("{}dir1/", server.url()))
        .header("If", "([\"stale\"])")
        .body("ignored")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(dav_error_code(&resp), Some("is-a-directory"));

    let resp = fetch!(b"PATCH", format!("{}test.txt", server.url()))
        .header("If", "([\"stale\"])")
        .body("ignored")
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(dav_error_code(&resp), Some("missing-upload-offset"));

    let resp = fetch!(b"DELETE", format!("{}test.txt", server.url()))
        .header("If", "([\"stale\"])")
        .body("ignored")
        .send()?;
    assert_eq!(resp.status(), 415);
    assert!(server.path().join("test.txt").exists());

    let resp = fetch!(b"MKCOL", format!("{}body-dir", server.url()))
        .header("If", "([\"stale\"])")
        .body("ignored")
        .send()?;
    assert_eq!(resp.status(), 415);
    assert!(!server.path().join("body-dir").exists());
    Ok(())
}

#[rstest]
fn propfind_proppatch_validate_before_preconditions(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("Depth", "2")
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(dav_error_code(&resp), Some("invalid-depth"));

    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("Depth", "infinity")
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 403);
    let body = resp.text()?;
    assert!(body.contains("<D:propfind-finite-depth/>"));

    for (name, depth) in [("dir1", "0"), ("test.html", "0")] {
        let resp = fetch!(b"PROPFIND", format!("{}{name}", server.url()))
            .header("Depth", depth)
            .header(IF_MATCH, "\"stale\"")
            .body("<D:propfind")
            .send()?;
        assert_eq!(resp.status(), 400);
    }

    for body in ["", "<D:propertyupdate"] {
        let resp = fetch!(b"PROPPATCH", format!("{}test.txt", server.url()))
            .header(IF_MATCH, "\"stale\"")
            .body(body)
            .send()?;
        assert_eq!(resp.status(), 400, "body: {body}");
    }

    // Valid requests still evaluate conditional headers and return 412.
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("Depth", "0")
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);

    let body = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test"><D:set><D:prop><X:title>New</X:title></D:prop></D:set></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", format!("{}test.txt", server.url()))
        .header(IF_MATCH, "\"stale\"")
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 412);
    Ok(())
}

#[rstest]
fn webdav_creates_missing_parents(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}missing/child", server.url())).send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("missing/child").is_dir());

    let resp = fetch!(b"MKCOL", format!("{}deep/level/child", server.url())).send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("deep/level/child").is_dir());

    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header(
            "Destination",
            format!("{}copy-missing/deep/copied.txt", server.url()),
        )
        .send()?;
    assert_eq!(resp.status(), 201);
    assert_eq!(
        std::fs::read_to_string(server.path().join("copy-missing/deep/copied.txt"))?,
        "This is test.txt"
    );

    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header(
            "Destination",
            format!("{}move-missing/deep/moved.txt", server.url()),
        )
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(!server.path().join("test.txt").exists());
    assert_eq!(
        std::fs::read_to_string(server.path().join("move-missing/deep/moved.txt"))?,
        "This is test.txt"
    );
    Ok(())
}

#[rstest]
fn copy_collection_recursively_and_depth0(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let src = server.path().join("src-coll");
    std::fs::create_dir_all(src.join("nested"))?;
    std::fs::write(src.join("a.txt"), "a")?;
    std::fs::write(src.join("nested/b.txt"), "b")?;

    let resp = fetch!(b"COPY", format!("{}src-coll", server.url()))
        .header("Destination", format!("{}copy-coll", server.url()))
        .send()?;
    assert_eq!(resp.status(), 201);
    assert_eq!(
        std::fs::read_to_string(server.path().join("copy-coll/a.txt"))?,
        "a"
    );
    assert_eq!(
        std::fs::read_to_string(server.path().join("copy-coll/nested/b.txt"))?,
        "b"
    );

    let resp = fetch!(b"COPY", format!("{}src-coll", server.url()))
        .header("Destination", format!("{}shell", server.url()))
        .header("Depth", "0")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("shell").is_dir());
    assert!(!server.path().join("shell/a.txt").exists());

    std::fs::write(server.path().join("copy-coll/old.txt"), "old")?;
    let resp = fetch!(b"COPY", format!("{}src-coll", server.url()))
        .header("Destination", format!("{}copy-coll", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!server.path().join("copy-coll/old.txt").exists());
    assert_eq!(
        std::fs::read_to_string(server.path().join("copy-coll/a.txt"))?,
        "a"
    );
    Ok(())
}

#[rstest]
fn proppatch_rejects_unexpected_xml_elements(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    for body in [
        r#"<D:propertyupdate xmlns:D="DAV:"><E:unknown xmlns:E="urn:test"/></D:propertyupdate>"#,
        r#"<D:propertyupdate xmlns:D="DAV:"><D:set><E:unknown xmlns:E="urn:test"/></D:set></D:propertyupdate>"#,
        r#"<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><E:unknown xmlns:E="urn:test"><X:nested/></E:unknown></D:prop></D:remove></D:propertyupdate>"#,
        r#"<D:propertyupdate xmlns:D="DAV:" xmlns:E="urn:test" xmlns:X="urn:test"><D:set/><D:set><D:prop><X:title>New</X:title></D:prop></D:set></D:propertyupdate>"#,
        r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test">garbage<D:set><D:prop><X:title>New</X:title></D:prop></D:set></D:propertyupdate>"#,
        r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test"><D:set><D:prop>garbage<X:title>New</X:title></D:prop></D:set></D:propertyupdate>"#,
    ] {
        let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
            .body(body)
            .send()?;
        assert_eq!(resp.status(), 400, "body: {body}");
    }
    Ok(())
}

#[rstest]
fn webdav_ignores_extension_elements_alongside_known_directives(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    // RFC 4918 §17 and Appendix A.4: unknown elements (and their children)
    // must be ignored when a recognized directive is also present.
    let body = r#"<D:propfind xmlns:D="DAV:" xmlns:E="urn:test"><D:propname/><E:leave-out>*boss*<E:nested>ignored</E:nested></E:leave-out></D:propfind>"#;
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 207);
    let text = resp.text()?;
    assert!(text.contains("<D:displayname/>"), "{text}");
    assert!(!text.contains("ignored"), "{text}");

    let body = r#"<D:propfind xmlns:D="DAV:" xmlns:E="urn:test"><E:expired-props><E:nested>ignored</E:nested></E:expired-props><D:allprop/></D:propfind>"#;
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("Depth", "0")
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 207);
    let text = resp.text()?;
    assert!(
        text.contains("<D:displayname>test.html</D:displayname>"),
        "{text}"
    );
    assert!(!text.contains("ignored"), "{text}");

    for body in [
        r#"<D:propfind xmlns:D="DAV:" xmlns:E="urn:test"><D:allprop><E:ext>ignored</E:ext></D:allprop></D:propfind>"#,
        r#"<D:propfind xmlns:D="DAV:" xmlns:E="urn:test"><D:propname><E:ext/></D:propname></D:propfind>"#,
    ] {
        let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
            .header("Depth", "0")
            .body(body)
            .send()?;
        assert_eq!(resp.status(), 207, "body: {body}");
        let text = resp.text()?;
        assert!(text.contains("test.html"), "{text}");
        assert!(!text.contains("ignored"), "{text}");
    }

    let body = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:E="urn:test" xmlns:X="urn:test"><D:set><E:ext><E:nested>ignored</E:nested></E:ext><D:prop><X:title>New</X:title></D:prop></D:set><E:unknown>ignored</E:unknown></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 207);
    let text = resp.text()?;
    assert!(text.contains("title"), "{text}");
    assert!(text.contains("HTTP/1.1 403 Forbidden"), "{text}");
    assert!(!text.contains("ignored"), "{text}");

    let body = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:E="urn:test" xmlns:X="urn:test"><D:set><D:prop><X:title>New</X:title></D:prop><E:after><E:nested>ignored</E:nested></E:after></D:set><D:remove><D:prop><D:displayname/></D:prop><E:tail><E:nested>ignored</E:nested></E:tail></D:remove></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 207);
    let text = resp.text()?;
    assert!(text.contains("title"), "{text}");
    assert!(text.contains("<D:displayname/>"), "{text}");
    assert!(text.contains("HTTP/1.1 403 Forbidden"), "{text}");
    assert!(!text.contains("ignored"), "{text}");
    Ok(())
}

#[rstest]
fn copy_collection_rejects_depth_one(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"COPY", format!("{}dir1", server.url()))
        .header("Destination", format!("{}copied", server.url()))
        .header("Depth", "1")
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(resp.text()?, "Invalid depth: expected 0 or infinity.");
    Ok(())
}

#[rstest]
fn proppatch_requires_xml_and_reports_requested_properties(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 400);
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .body("<not-xml")
        .send()?;
    assert_eq!(resp.status(), 400);

    let body = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test"><D:set><D:prop><X:title>New</X:title></D:prop></D:set><D:remove><D:prop><D:displayname/></D:prop></D:remove></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 207);
    let text = resp.text()?;
    assert!(text.contains("title"));
    assert!(text.contains("<D:displayname/>"));
    assert!(text.contains("HTTP/1.1 403 Forbidden"));
    Ok(())
}

#[rstest]
fn proppatch_escapes_href(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    std::fs::write(server.path().join("a&b.txt"), "data")?;
    let url = format!("{}a&b.txt", server.url());
    let body = r#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:displayname>x</D:displayname></D:prop></D:set></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", &url).body(body).send()?;
    assert_eq!(resp.status(), 207);
    let text = resp.text()?;
    assert!(text.contains("<D:href>/a&amp;b.txt</D:href>"));
    assert!(!text.contains("<D:href>/a&b.txt</D:href>"));
    Ok(())
}

#[rstest]
fn if_header_etags_and_state_tokens(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"PUT", &url)
        .header("If", format!("([{etag}])"))
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 204);

    let resp = fetch!(b"PUT", &url)
        .header("If", "([\"stale\"])")
        .body("bad")
        .send()?;
    assert_eq!(resp.status(), 412);

    let resp = fetch!(b"PUT", &url)
        .header("If", "(<opaquelocktoken:missing>)")
        .body("bad")
        .send()?;
    assert_eq!(resp.status(), 412);

    let resp = fetch!(b"PUT", &url)
        .header("If", "(Not <opaquelocktoken:missing>)")
        .body("allowed")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert_eq!(reqwest::blocking::get(&url)?.text()?, "allowed");

    let resp = fetch!(b"PUT", &url)
        .header("If", "(not <opaquelocktoken:missing>)")
        .body("allowed-lowercase")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert_eq!(reqwest::blocking::get(&url)?.text()?, "allowed-lowercase");

    let etag = file_etag(&server, "test.txt")?;
    let tagged = format!("<{url}> ([{etag}])");
    let resp = fetch!(b"PUT", &url)
        .header("If", tagged)
        .body("tagged")
        .send()?;
    assert_eq!(resp.status(), 204);

    let resp = fetch!(b"PUT", &url).header("If", "([").body("bad").send()?;
    assert_eq!(resp.status(), 400);

    // `]` is legal inside a quoted ETag opaque-tag; a valid but non-matching
    // condition must yield 412, not a 400 parse error.
    for condition in [r#"(["a]b"])"#, r#"([W/"a]b"])"#] {
        let resp = fetch!(b"PUT", &url)
            .header("If", condition)
            .body("bad")
            .send()?;
        assert_eq!(resp.status(), 412, "condition: {condition}");
    }
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn if_header_tagged_etag_cannot_probe_outside_root_symlinks(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let outside =
        std::env::temp_dir().join(format!("dufs-outside-{}-{unique}", std::process::id()));
    std::fs::write(&outside, "outside secret")?;
    std::os::unix::fs::symlink(&outside, server.path().join("outside-link"))?;

    let meta = std::fs::metadata(&outside)?;
    let timestamp = meta
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let etag = format!(
        r#""{timestamp}-{}-{:x}-{:x}""#,
        meta.len(),
        meta.dev(),
        meta.ino()
    );

    let resp = fetch!(b"GET", format!("{}outside-link", server.url())).send()?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"PUT", format!("{}test.txt", server.url()))
        .header("If", format!("</outside-link> ([{etag}])"))
        .body("bad")
        .send()?;
    assert_eq!(resp.status(), 412);
    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "This is test.txt"
    );

    let _ = std::fs::remove_file(outside);
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn if_header_directory_has_no_etag(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::metadata(server.path().join("dir1"))?;
    let timestamp = meta
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir_etag = format!(
        r#""{timestamp}-{}-{:x}-{:x}""#,
        meta.len(),
        meta.dev(),
        meta.ino()
    );
    let url = format!("{}test.txt", server.url());

    let resp = fetch!(b"PUT", &url)
        .header("If", format!("</dir1> ([{dir_etag}])"))
        .body("bad")
        .send()?;
    assert_eq!(resp.status(), 412);

    let resp = fetch!(b"PUT", &url)
        .header("If", format!("</dir1> (Not [{dir_etag}])"))
        .body("allowed")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "allowed"
    );

    let resp = fetch!(b"PUT", &url)
        .header("If", format!("([{dir_etag}])"))
        .body("bad-untagged")
        .send()?;
    assert_eq!(resp.status(), 412);

    let resp = fetch!(b"PUT", &url)
        .header("If", format!("(Not [{dir_etag}])"))
        .body("allowed-untagged")
        .send()?;
    assert_eq!(resp.status(), 204);
    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "allowed-untagged"
    );
    Ok(())
}

#[rstest]
fn propfind_and_proppatch_reject_property_values(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}test.html", server.url());
    for body in [
        r#"<D:propfind xmlns:D="DAV:"><D:prop><D:displayname>value</D:displayname></D:prop></D:propfind>"#,
        r#"<D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:displayname>value</D:displayname></D:include></D:propfind>"#,
    ] {
        let resp = fetch!(b"PROPFIND", &url)
            .header("Depth", "0")
            .body(body)
            .send()?;
        assert_eq!(resp.status(), 400, "body: {body}");
    }

    let body = r#"<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><D:displayname>value</D:displayname></D:prop></D:remove></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", &url).body(body).send()?;
    assert_eq!(resp.status(), 400);
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn options_symlink_dir_does_not_advertise_copy(server: TestServer) -> Result<(), Error> {
    std::fs::create_dir(server.path().join("real-dir"))?;
    std::os::unix::fs::symlink("real-dir", server.path().join("dirlink"))?;

    let resp = fetch!(b"OPTIONS", format!("{}dirlink", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let allow = resp.headers().get("allow").unwrap().to_str()?;
    assert!(!allow.split(',').any(|method| method == "COPY"), "{allow}");
    assert!(allow.split(',').any(|method| method == "PROPFIND"));
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn copy_collection_child_failure_returns_multistatus(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    let src = server.path().join("src-fail");
    std::fs::create_dir_all(src.join("nested"))?;
    std::fs::write(src.join("ok.txt"), "ok")?;
    let blocked = src.join("nested/secret.txt");
    std::fs::write(&blocked, "secret")?;
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000))?;
    if std::fs::File::open(&blocked).is_ok() {
        // Privileged test runners ignore chmod; skip the unreadable-file case.
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o644))?;
        return Ok(());
    }

    let resp = fetch!(b"COPY", format!("{}src-fail", server.url()))
        .header("Destination", format!("{}dest-fail", server.url()))
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(
        body.contains("<D:href>/dest-fail/nested/secret.txt</D:href>"),
        "{body}"
    );
    assert!(body.contains("HTTP/1.1 403 Forbidden"), "{body}");
    // Failed COPY does not clean up a partially-created destination.
    assert!(server.path().join("dest-fail").is_dir());
    assert_eq!(
        std::fs::read_to_string(server.path().join("dest-fail/ok.txt"))?,
        "ok"
    );
    assert!(!server.path().join("dest-fail/nested/secret.txt").exists());

    // Overwrite T removes the existing destination before copying and reports
    // the logical destination URL without creating cleanup side effects or
    // temporary siblings.
    let dest = server.path().join("dest-fail");
    std::fs::remove_dir_all(&dest)?;
    std::fs::create_dir(&dest)?;
    std::fs::write(dest.join("old.txt"), "old")?;
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000))?;
    let resp = fetch!(b"COPY", format!("{}src-fail", server.url()))
        .header("Destination", format!("{}dest-fail", server.url()))
        .header("Overwrite", "T")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(
        body.contains("<D:href>/dest-fail/nested/secret.txt</D:href>"),
        "{body}"
    );
    assert!(!body.contains(".dufs-tmp-"), "{body}");
    assert!(dest.is_dir());
    assert!(!dest.join("old.txt").exists());
    assert_eq!(std::fs::read_to_string(dest.join("ok.txt"))?, "ok");
    assert!(!std::fs::read_dir(server.path())?.any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".dufs-tmp-")));

    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}
