mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

#[rstest]
fn default_not_allow_upload(server: TestServer) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn default_not_allow_delete(server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.html", server.url());
    let resp = fetch!(b"DELETE", &url).send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn default_not_allow_archive(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?zip", server.url()))?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn default_not_exist_dir(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}404/", server.url()))?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn allow_upload_new_file_editor(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let path = server.path().join("fresh.txt");
    let url = format!("{}fresh.txt?edit&new", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    let json = utils::retrieve_json(&resp.text()?).unwrap();
    assert_eq!(json["kind"].as_str(), Some("New"));
    assert_eq!(json["editable"].as_bool(), Some(true));
    assert_eq!(json["allow_upload"].as_bool(), Some(true));
    assert_eq!(json["allow_delete"].as_bool(), Some(false));
    assert!(!path.exists());

    let url = format!("{}fresh.txt", server.url());
    let resp = fetch!(b"PUT", &url)
        .body(b"fresh content".to_vec())
        .send()?;
    assert_eq!(resp.status(), 201);
    assert_eq!(std::fs::read(&path)?, b"fresh content");
    Ok(())
}

#[rstest]
fn new_file_editor_requires_upload(server: TestServer) -> Result<(), Error> {
    let url = format!("{}fresh.txt?edit&new", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        resp.headers().get("x-dufs-error-code").unwrap(),
        "upload-disabled"
    );
    Ok(())
}

#[rstest]
fn new_file_editor_existing_file_keeps_overwrite_rules(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}test.txt?edit&new", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    let json = utils::retrieve_json(&resp.text()?).unwrap();
    assert_eq!(json["kind"].as_str(), Some("Edit"));
    assert_eq!(json["allow_delete"].as_bool(), Some(false));
    Ok(())
}

#[rstest]
fn new_file_editor_rejects_unusable_ancestor(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}test.txt/child?edit&new", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(resp.headers().get("x-dufs-error-code").unwrap(), "conflict");

    let url = format!("{}new-dir/child?edit&new", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    let json = utils::retrieve_json(&resp.text()?).unwrap();
    assert_eq!(json["kind"].as_str(), Some("New"));

    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 200);

    let url = format!("{}test.txt/child?edit&new", server.url());
    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 409);
    assert_eq!(resp.headers().get("x-dufs-error-code").unwrap(), "conflict");
    Ok(())
}

#[rstest]
fn allow_upload_not_exist_dir(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}404/", server.url()))?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn allow_upload_no_override(#[with(&["--allow-upload"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn allow_upload_rejects_existing_empty_file(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let path = server.path().join("empty.txt");
    std::fs::write(&path, b"")?;
    let url = format!("{}empty.txt", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(std::fs::read(&path)?, b"");
    Ok(())
}

#[rstest]
fn allow_delete_no_override(#[with(&["--allow-delete"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn allow_upload_delete_can_override(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    // RFC 9110 §9.3.4: overwriting an existing representation is 204, not 201.
    assert_eq!(resp.status(), 204);
    Ok(())
}

#[rstest]
fn allow_search(#[with(&["--allow-search"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?q={}", server.url(), "test.html"))?;
    assert_eq!(resp.status(), 200);
    let mut paths = utils::retrieve_index_paths(&resp.text()?);
    paths.sort();
    let expected = utils::expected_search_paths(server.path(), "test.html")?;
    assert!(!expected.is_empty());
    assert_eq!(paths, expected);
    Ok(())
}

#[rstest]
fn allow_archive(#[with(&["--allow-archive"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?zip", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/zip"
    );
    assert!(resp.headers().contains_key("content-disposition"));
    assert_eq!(
        utils::read_zip_entries(&resp.bytes()?)?,
        utils::collect_dir_entries(server.path())?
    );
    Ok(())
}
