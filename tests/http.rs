mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer, BIN_FILE, SPECIAL_CHARS_FILE};
use rstest::rstest;
use serde_json::Value;
use utils::retrieve_edit_file;

#[rstest]
fn get_dir(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(server.url())?;
    assert_resp_paths!(resp);
    Ok(())
}

#[rstest]
fn head_dir(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", server.url()).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn get_dir_404(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}404/", server.url()))?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn head_dir_404(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", format!("{}404/", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
#[case(server(&["--allow-archive"] as &[&str]))]
#[case(server(&["--allow-archive", "--compress", "none"]))]
#[case(server(&["--allow-archive", "--compress", "low"]))]
#[case(server(&["--allow-archive", "--compress", "medium"]))]
#[case(server(&["--allow-archive", "--compress", "high"]))]
fn get_dir_zip(#[case] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?zip", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/zip"
    );
    assert!(resp.headers().contains_key("content-disposition"));
    let entries = utils::read_zip_entries(&resp.bytes()?)?;
    let expected = utils::collect_dir_entries(server.path())?;
    assert_eq!(entries, expected);
    Ok(())
}

#[rstest]
fn get_dir_json(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?json", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/json"
    );
    let json: Value = serde_json::from_str(&resp.text().unwrap()).unwrap();
    assert_eq!(json["kind"], "Index");
    assert_eq!(json["href"], "/");
    assert_eq!(json["uri_prefix"], "/");
    assert_eq!(json["dir_exists"], true);
    assert_eq!(json["sort"], "name");
    assert_eq!(json["order"], "asc");
    assert_eq!(json["allow_upload"], true);
    assert_eq!(json["allow_delete"], true);
    assert_eq!(json["allow_search"], true);
    assert_eq!(json["allow_archive"], true);

    let items = json["paths"].as_array().unwrap();
    let mut actual: Vec<(String, String)> = items
        .iter()
        .map(|item| {
            (
                item["name"].as_str().unwrap().to_owned(),
                item["path_type"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    actual.sort();

    let mut expected: Vec<(String, String)> = utils::collect_dir_entries(server.path())?
        .into_keys()
        .filter(|path| !path.trim_end_matches('/').contains('/'))
        .map(|path| {
            if let Some(dir) = path.strip_suffix('/') {
                (dir.to_owned(), "Dir".to_owned())
            } else {
                (path, "File".to_owned())
            }
        })
        .collect();
    expected.sort();
    assert!(!expected.is_empty());
    assert_eq!(actual, expected);

    for item in items {
        let name = item["name"].as_str().unwrap();
        assert!(item["mtime"].as_u64().unwrap() > 0, "{name}");
        if item["path_type"] == "File" {
            let metadata = std::fs::metadata(server.path().join(name))?;
            assert_eq!(item["size"], metadata.len(), "{name}");
            assert!(
                item["etag"].as_str().is_some_and(|value| !value.is_empty()),
                "{name}"
            );
        } else {
            assert!(item["etag"].is_null(), "{name}");
            assert!(item["size"].is_number(), "{name}");
        }
    }
    Ok(())
}

#[rstest]
fn get_dir_simple(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dir = server.path().join("simple");
    std::fs::create_dir_all(dir.join("sub dir"))?;
    for (name, content) in [
        ("B.txt", "bee"),
        ("a.txt", "aye"),
        (".env", "env"),
        ("100%.txt", "percent"),
        ("c&d.txt", "ampersand"),
        ("中文.txt", "unicode"),
    ] {
        std::fs::write(dir.join(name), content)?;
    }

    let resp = reqwest::blocking::get(format!("{}simple/?simple", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let text = resp.text().unwrap();
    let mut actual: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut expected: Vec<String> = vec![
        "sub dir/".to_owned(),
        "B.txt".to_owned(),
        "a.txt".to_owned(),
        ".env".to_owned(),
        "100%.txt".to_owned(),
        "c&d.txt".to_owned(),
        "中文.txt".to_owned(),
    ];
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
    Ok(())
}

#[rstest]
fn get_dir_noscript(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dir = server.path().join("noscript");
    std::fs::create_dir_all(dir.join("sub dir"))?;
    for (name, content) in [
        (".env", "env"),
        ("100%.txt", "percent"),
        ("a&b.txt", "amp"),
        ("中文.txt", "unicode"),
        ("sub dir/child.txt", "child"),
    ] {
        let path = dir.join(name);
        std::fs::write(path, content)?;
    }

    let resp = reqwest::blocking::get(format!("{}noscript/?noscript", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    let text = resp.text().unwrap();
    let rows: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("    <tr><td><a href=\""))
        .collect();
    assert_eq!(
        rows.iter()
            .filter(|line| **line
                == r#"    <tr><td><a href="../?noscript">../</a></td><td></td><td></td></tr>"#)
            .count(),
        1
    );
    let mut actual = Vec::new();
    for line in rows {
        if line.contains(r#"href="../?noscript""#) {
            continue;
        }
        let rest = line.strip_prefix("    <tr><td><a href=\"").unwrap();
        let (href, rest) = rest.split_once("\">").unwrap();
        let (name, rest) = rest.split_once("</a></td><td>").unwrap();
        let (mtime, rest) = rest.split_once("</td><td>").unwrap();
        let (size, _) = rest.split_once("</td></tr>").unwrap();
        assert_eq!(mtime.len(), 24, "unexpected mtime `{mtime}`");
        assert!(mtime.ends_with('Z'), "unexpected mtime `{mtime}`");
        actual.push((href.to_owned(), name.to_owned(), size.to_owned()));
    }
    actual.sort();
    let mut expected = vec![
        (".env".to_owned(), ".env".to_owned(), "3.00 B".to_owned()),
        (
            "100%25.txt".to_owned(),
            "100%.txt".to_owned(),
            "7.00 B".to_owned(),
        ),
        (
            "a%26b.txt".to_owned(),
            "a&amp;b.txt".to_owned(),
            "3.00 B".to_owned(),
        ),
        (
            "%E4%B8%AD%E6%96%87.txt".to_owned(),
            "中文.txt".to_owned(),
            "7.00 B".to_owned(),
        ),
        (
            "sub%20dir/?noscript".to_owned(),
            "sub dir/".to_owned(),
            "1 item".to_owned(),
        ),
    ];
    expected.sort();
    assert_eq!(actual, expected);
    Ok(())
}

#[rstest]
fn head_dir_zip(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let get = reqwest::blocking::get(format!("{}?zip", server.url()))?;
    assert_eq!(get.status(), 200);
    let resp = fetch!(b"HEAD", format!("{}?zip", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        get.headers().get("content-type").unwrap()
    );
    assert_eq!(
        resp.headers().get("content-disposition").unwrap(),
        get.headers().get("content-disposition").unwrap()
    );
    assert!(resp.headers().contains_key("content-disposition"));
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn get_dir_zip_aborts_on_entry_error(
    #[with(&["-A", "--allow-archive"])] server: TestServer,
) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    let zip_dir = server.path().join("broken-zip");
    std::fs::create_dir_all(zip_dir.join("sub"))?;
    let unreadable = zip_dir.join("sub/unreadable.txt");
    std::fs::write(&unreadable, "SECRET")?;
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))?;
    if std::fs::File::open(&unreadable).is_ok() {
        // Privileged users bypass file permissions.
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600))?;
        return Ok(());
    }

    let resp = reqwest::blocking::get(format!("{}broken-zip/?zip", server.url()))?;
    assert_eq!(resp.status(), 200);
    let result = resp.bytes();
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600))?;
    result.expect_err("truncated ZIP response must not end successfully");

    // The failed transfer must not affect subsequent requests.
    let resp = reqwest::blocking::get(server.url())?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn get_dir_zip_keeps_directories(
    #[with(&["-A", "--external-symlinks"])] server: TestServer,
) -> Result<(), Error> {
    use std::os::unix::fs::{symlink, PermissionsExt};

    // A regular subdirectory with distinctive permissions.
    let dir = server.path().join("dir1");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750))?;

    // A symlinked directory whose target has different permissions.
    let target = server.path().join("link-target");
    std::fs::create_dir(&target)?;
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o710))?;
    symlink(&target, server.path().join("link-dir"))?;

    let resp = reqwest::blocking::get(format!("{}?zip", server.url()))?;
    assert_eq!(resp.status(), 200);
    let bytes = resp.bytes()?;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;

    {
        let entry = archive.by_name("dir1/")?;
        assert!(entry.is_dir(), "dir1/ should be a directory entry");
        assert_eq!(
            entry.unix_mode().unwrap() & 0o7777,
            0o750,
            "dir1/ should keep its permissions"
        );
        assert!(
            entry.last_modified().unwrap().year() >= 2020,
            "dir1/ should keep its modification time"
        );
    }
    {
        // A symlinked directory must record the metadata of its target.
        let entry = archive.by_name("link-dir/")?;
        assert!(entry.is_dir(), "link-dir/ should be a directory entry");
        assert_eq!(
            entry.unix_mode().unwrap() & 0o7777,
            0o710,
            "link-dir/ should keep the target's permissions"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn get_dir_zip_preserves_names(
    #[with(&["-A", "--allow-archive"])] server: TestServer,
) -> Result<(), Error> {
    let dir = server.path().join("names");
    std::fs::create_dir_all(dir.join(".config"))?;
    // Keep names that collide on case-insensitive or normalization-insensitive
    // filesystems in separate directories so each one exists as its own entry.
    let files = [
        (".gitignore", "gitignore"),
        (".hidden", "hidden"),
        ("100%", "percent"),
        ("trail.", "trailing-dot"),
        ("CON", "device"),
        ("case-lower/foo", "lower"),
        ("case-upper/FOO", "upper"),
        ("unicode-nfc/café", "nfc"),
        ("unicode-nfd/cafe\u{301}", "nfd"),
        ("line\nbreak", "control"),
        (".config/settings.json", "{}"),
    ];
    for (name, content) in files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, content)?;
    }

    let resp = reqwest::blocking::get(format!("{}names/?zip", server.url()))?;
    assert_eq!(resp.status(), 200);
    let entries = utils::read_zip_entries(&resp.bytes()?)?;
    let expected = utils::collect_dir_entries(&dir)?;
    assert_eq!(entries, expected);
    Ok(())
}

#[rstest]
#[case::allow_search(server(&["--allow-search"]), "test.html")]
#[case::allow_all(server(&["-A"]), "test.html")]
#[case::allow_all_bin_file(server(&["-A"]), BIN_FILE)]
#[case::allow_all_special_chars_file(server(&["-A"]), SPECIAL_CHARS_FILE)]
fn get_dir_search(#[case] server: TestServer, #[case] query: &str) -> Result<(), Error> {
    let resp =
        reqwest::blocking::get(format!("{}?q={}", server.url(), urlencoding::encode(query)))?;
    assert_eq!(resp.status(), 200);
    let mut paths = utils::retrieve_index_paths(&resp.text()?);
    paths.sort();
    let expected = utils::expected_search_paths(server.path(), query)?;
    assert!(!expected.is_empty());
    assert_eq!(paths, expected);
    Ok(())
}

#[rstest]
fn get_dir_search3(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?q={}&simple", server.url(), "test.html"))?;
    assert_eq!(resp.status(), 200);
    let text = resp.text().unwrap();
    let mut lines: Vec<String> = text
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    lines.sort();
    assert_eq!(
        lines,
        utils::expected_search_paths(server.path(), "test.html")?
    );
    Ok(())
}

#[rstest]
fn get_dir_search4(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}dir1?q=dir1&simple", server.url()))?;
    assert_eq!(resp.status(), 200);
    let text = resp.text().unwrap();
    assert!(text.is_empty());
    Ok(())
}

#[rstest]
fn head_dir_search(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", format!("{}?q={}", server.url(), "test.html")).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    assert!(resp.headers().get("x-dufs-search-truncated").is_none());
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn head_dynamic_dir_omits_content_length(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    for suffix in ["", "?simple", "?json", "?noscript", "?q=test.html"] {
        let url = format!("{}{}", server.url(), suffix);
        let get = fetch!(b"GET", &url).send()?;
        assert_eq!(get.status(), 200);
        assert!(
            get.headers().contains_key("content-length"),
            "GET {suffix} should have Content-Length"
        );
        let get_content_type = get.headers().get("content-type").cloned();

        // HEAD does not list/search the directory, so it cannot know the GET
        // body length and must not advertise a mismatched Content-Length.
        let head = fetch!(b"HEAD", &url).send()?;
        assert_eq!(head.status(), 200);
        assert!(
            !head.headers().contains_key("content-length"),
            "HEAD {suffix} should not have Content-Length"
        );
        assert_eq!(
            head.headers().get("content-type").cloned(),
            get_content_type
        );
        assert_eq!(head.text()?, "");
    }
    Ok(())
}

#[rstest]
fn empty_search(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?q=", server.url()))?;
    assert_resp_paths!(resp);
    Ok(())
}

#[rstest]
fn get_file(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}index.html", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=UTF-8"
    );
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.headers().get("content-length").unwrap(), "18");
    assert!(!resp.headers().get("etag").unwrap().is_empty());
    assert!(!resp.headers().get("last-modified").unwrap().is_empty());
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn get_file_json(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}index.html?json", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/json"
    );
    let json: Value = serde_json::from_str(&resp.text()?).unwrap();
    let metadata = std::fs::metadata(server.path().join("index.html"))?;
    let mtime = metadata
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let file = reqwest::blocking::get(format!("{}index.html", server.url()))?;
    let etag = file.headers().get("etag").unwrap().to_str()?;
    assert_eq!(json["name"], "index.html");
    assert_eq!(json["path_type"], "File");
    assert_eq!(json["size"], metadata.len());
    assert_eq!(json["mtime"], mtime);
    assert_eq!(json["etag"], etag);
    Ok(())
}

#[rstest]
fn head_file(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", format!("{}index.html", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=UTF-8"
    );
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert!(resp.headers().contains_key("content-disposition"));
    assert!(!resp.headers().get("etag").unwrap().is_empty());
    assert!(!resp.headers().get("last-modified").unwrap().is_empty());
    assert_eq!(resp.headers().get("content-length").unwrap(), "18");
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn hash_file(#[with(&["--allow-hash"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}index.html?hash", server.url()))?;
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.text()?,
        "c8dd395e3202674b9512f7b7f956e0d96a8ba8f572e785b0d5413ab83766dbc4"
    );
    Ok(())
}

#[rstest]
fn get_file_404(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}404", server.url()))?;
    assert_eq!(resp.status(), 404);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(resp.text()?, "Not Found");
    Ok(())
}

#[rstest]
fn get_file_content_disposition_non_ascii_and_reserved_chars(
    server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!(
        "{}{}",
        server.url(),
        utils::encode_uri(SPECIAL_CHARS_FILE)
    ))?;
    assert_eq!(resp.status(), 200);
    let disposition = resp.headers().get("content-disposition").unwrap();
    let expected = format!(
        "inline; filename=\"{}\"; filename*=UTF-8''{}",
        SPECIAL_CHARS_FILE,
        utils::encode_uri(SPECIAL_CHARS_FILE)
    );
    assert_eq!(disposition, expected.as_str());
    assert_eq!(resp.text()?, SPECIAL_CHARS_FILE);
    Ok(())
}

#[cfg(not(target_os = "windows"))]
#[rstest]
fn get_file_newline_path(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}file%0A1.txt", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-disposition").unwrap(),
        "inline; filename=\"file 1.txt\""
    );
    Ok(())
}

#[cfg(not(target_os = "windows"))]
#[rstest]
fn get_file_content_disposition_escapes_quotes(server: TestServer) -> Result<(), Error> {
    std::fs::write(server.path().join("a\"b.txt"), b"quote")?;
    std::fs::write(server.path().join("a\\b.txt"), b"backslash")?;

    let resp = reqwest::blocking::get(format!("{}a%22b.txt", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-disposition").unwrap(),
        "inline; filename=\"a\\\"b.txt\""
    );

    let resp = reqwest::blocking::get(format!("{}a%5Cb.txt", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-disposition").unwrap(),
        "inline; filename=\"a\\\\b.txt\""
    );
    Ok(())
}

#[rstest]
#[case(&[] as &[&str], "index.html", true)]
#[case(&[], BIN_FILE, false)]
#[case(&[], SPECIAL_CHARS_FILE, true)]
#[case(&["--set", "edit-max-size=10b"], "index.html", false)]
fn get_file_edit(
    #[case] args: &[&str],
    #[case] file: &str,
    #[case] editable: bool,
) -> Result<(), Error> {
    let server = server(args);
    let resp = fetch!(
        b"GET",
        format!("{}{}?edit", server.url(), utils::encode_uri(file))
    )
    .send()?;
    assert_eq!(resp.status(), 200);
    let body = resp.text()?;
    assert_eq!(retrieve_edit_file(&body), Some(editable));
    if file == BIN_FILE {
        let json = utils::retrieve_json(&body).unwrap();
        assert_eq!(json["kind"].as_str(), Some("Edit"));
    }
    Ok(())
}

#[rstest]
fn get_index_upload_concurrency(
    #[with(&["--set", "upload-concurrency=3"])] server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?json", server.url()))?;
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(json["upload_concurrency"], 3);
    Ok(())
}

#[rstest]
fn head_file_404(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
#[case::default(&[] as &[&str], "index.html", "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT")]
#[case::readwrite(&["-A"], "index.html", "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,PATCH,COPY,PROPPATCH,DELETE,MOVE")]
#[case::existing_dir(&["-A"], "dir1", "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,COPY,PROPPATCH,DELETE,MOVE")]
#[case::missing_path(&["-A"], "missing", "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,MKCOL")]
fn options(#[case] args: &[&str], #[case] path: &str, #[case] allow: &str) -> Result<(), Error> {
    let server = server(args);
    let resp = fetch!(b"OPTIONS", format!("{}{path}", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("allow").unwrap(), allow);
    if args.is_empty() {
        assert_eq!(resp.headers().get("dav").unwrap(), "1, 3");
    }
    Ok(())
}

#[rstest]
fn options_move_requires_upload(
    #[with(&["--allow-delete"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"OPTIONS", format!("{}test.txt", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let allow = resp.headers().get("allow").unwrap().to_str()?;
    assert!(!allow.split(',').any(|method| method == "MOVE"));
    assert!(allow.split(',').any(|method| method == "DELETE"));
    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header("Destination", format!("{}moved.txt", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn put_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "abc");

    // RFC 9110 §9.3.4 requires 201 only when creating a new resource; dufs
    // returns 204 when overwriting an existing representation.
    let resp = fetch!(b"PUT", &url).body(b"xyz".to_vec()).send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.text()?, "xyz");
    Ok(())
}

#[rstest]
#[case(&["-A"], "xyz/file1")]
#[case(&["--allow-upload"], "newdir/subdir/file1")]
fn put_file_create_dir(#[case] args: &[&str], #[case] path: &str) -> Result<(), Error> {
    let server = server(args);
    let url = format!("{}{path}", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "abc");
    Ok(())
}

#[rstest]
fn put_file_concurrent_create_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    // Keep parent scans busy so concurrent requests overlap while creating
    // the same new directory (#882).
    for index in 0..2000 {
        std::fs::create_dir(server.path().join(format!("pad-{index:04}")))?;
    }
    let client = reqwest::blocking::Client::new();
    let base_url = server.url();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|index| {
                let client = client.clone();
                let base_url = base_url.clone();
                scope.spawn(move || {
                    let url = format!("{}newdir/file{index}", base_url);
                    let resp = client.put(url).body("abc").send()?;
                    Ok::<_, reqwest::Error>(resp.status())
                })
            })
            .collect();
        for handle in handles {
            assert_eq!(handle.join().unwrap()?, 201);
        }
        Ok::<_, Error>(())
    })?;
    Ok(())
}

#[rstest]
fn patch_concurrent_eof_range_appends(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    use std::io::{BufReader, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    std::fs::write(server.path().join("append.txt"), "base")?;
    let body_len = 4096;
    let clients = 6;
    let mut streams = Vec::new();
    let mut readers = Vec::new();
    for index in 0..clients {
        let stream = TcpStream::connect(("127.0.0.1", server.port()))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_nodelay(true)?;
        let reader = BufReader::new(stream.try_clone()?);
        let range = if index % 2 == 0 {
            "bytes=4-".to_string()
        } else {
            "bytes=4-99999".to_string()
        };
        let head = format!(
            "PATCH /append.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nX-Update-Range: {}\r\n\r\n",
            server.port(),
            body_len,
            range
        );
        let mut stream = stream;
        stream.write_all(head.as_bytes())?;
        stream.flush()?;
        streams.push(stream);
        readers.push(reader);
    }
    std::thread::sleep(Duration::from_millis(100));
    for (index, stream) in streams.iter_mut().enumerate() {
        let byte = b'A' + index as u8;
        let body = vec![byte; body_len];
        stream.write_all(&body)?;
        stream.flush()?;
    }
    for reader in readers.iter_mut() {
        let (status, _) = utils::read_http_response_head(reader)?;
        assert_eq!(status, 204);
    }
    let content = std::fs::read(server.path().join("append.txt"))?;
    assert_eq!(content.len(), 4 + clients * body_len);
    assert_eq!(&content[..4], b"base");
    for index in 0..clients {
        let byte = b'A' + index as u8;
        assert_eq!(
            content.iter().filter(|value| **value == byte).count(),
            body_len
        );
    }
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn put_if_none_match_concurrent_dangling_symlink(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    use std::os::unix::fs::symlink;

    let client = reqwest::blocking::Client::new();
    let base_url = server.url();
    for round in 0..20 {
        let target = format!("dangling-target-{round}.txt");
        let link = format!("dangling-link-{round}");
        symlink(&target, server.path().join(&link))?;
        let url = format!("{base_url}{link}");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let statuses = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|index| {
                    let client = client.clone();
                    let url = url.clone();
                    let barrier = barrier.clone();
                    scope.spawn(move || {
                        let body = format!("writer-{index}");
                        barrier.wait();
                        let resp = client
                            .put(&url)
                            .header("If-None-Match", "*")
                            .body(body)
                            .send()?;
                        Ok::<_, reqwest::Error>((resp.status(), index))
                    })
                })
                .collect();
            let mut results = vec![];
            for handle in handles {
                results.push(handle.join().unwrap()?);
            }
            Ok::<_, Error>(results)
        })?;
        let created: Vec<_> = statuses
            .iter()
            .filter(|(status, _)| *status == 201)
            .collect();
        assert_eq!(created.len(), 1, "{statuses:?}");
        for (status, _) in &statuses {
            assert!(
                *status == 201 || *status == 412,
                "unexpected status {status}"
            );
        }
        let winner = created[0].1;
        let content = std::fs::read_to_string(server.path().join(&target))?;
        assert_eq!(content, format!("writer-{winner}"));
    }
    Ok(())
}

#[rstest]
fn put_if_none_match_concurrent_create(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let client = reqwest::blocking::Client::new();
    let base_url = server.url();
    for round in 0..20 {
        let url = format!("{base_url}conditional-{round}");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let statuses = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|index| {
                    let client = client.clone();
                    let url = url.clone();
                    let barrier = barrier.clone();
                    scope.spawn(move || {
                        let body = format!("writer-{index}");
                        barrier.wait();
                        let resp = client
                            .put(&url)
                            .header("If-None-Match", "*")
                            .body(body)
                            .send()?;
                        Ok::<_, reqwest::Error>((resp.status(), index))
                    })
                })
                .collect();
            let mut results = vec![];
            for handle in handles {
                results.push(handle.join().unwrap()?);
            }
            Ok::<_, Error>(results)
        })?;
        let created: Vec<_> = statuses
            .iter()
            .filter(|(status, _)| *status == 201)
            .collect();
        assert_eq!(created.len(), 1, "{statuses:?}");
        for (status, _) in &statuses {
            assert!(
                *status == 201 || *status == 412,
                "unexpected status {status}"
            );
        }
        let winner = created[0].1;
        let content = std::fs::read_to_string(server.path().join(format!("conditional-{round}")))?;
        assert_eq!(content, format!("writer-{winner}"));
    }
    Ok(())
}

#[rstest]
fn put_file_conflict_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}dir1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn delete_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.html", server.url());
    let resp = fetch!(b"DELETE", &url).send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn delete_file_concurrent(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let client = reqwest::blocking::Client::new();
    let base_url = server.url();
    for round in 0..20 {
        let name = format!("delete-race-{round}");
        std::fs::write(server.path().join(&name), "data")?;
        let url = format!("{base_url}{name}");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let statuses = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let client = client.clone();
                    let url = url.clone();
                    let barrier = barrier.clone();
                    scope.spawn(move || {
                        barrier.wait();
                        let resp = client.delete(&url).send()?;
                        Ok::<_, reqwest::Error>(resp.status())
                    })
                })
                .collect();
            let mut statuses = vec![];
            for handle in handles {
                statuses.push(handle.join().unwrap()?);
            }
            Ok::<_, Error>(statuses)
        })?;
        // Some filesystems allow more than one concurrent unlink of the same
        // name to report success, so require at least one 204 instead of
        // exactly one.
        assert!(statuses.iter().any(|status| *status == 204), "{statuses:?}");
        for status in &statuses {
            assert!(
                *status == 204 || *status == 404,
                "unexpected status {status} in {statuses:?}"
            );
        }
    }
    Ok(())
}

#[rstest]
fn delete_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"DELETE", format!("{}file1", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn get_file_content_type(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}content-types/bin.tar", server.url()))?;
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/x-tar"
    );
    let resp = reqwest::blocking::get(format!("{}content-types/bin", server.url()))?;
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/octet-stream"
    );
    let resp = reqwest::blocking::get(format!("{}content-types/file-utf8.txt", server.url()))?;
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/plain; charset=UTF-8"
    );
    let resp = reqwest::blocking::get(format!("{}content-types/file-gbk.txt", server.url()))?;
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/plain; charset=GBK"
    );
    let resp = reqwest::blocking::get(format!("{}content-types/file", server.url()))?;
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/plain; charset=UTF-8"
    );
    Ok(())
}

#[rstest]
fn resumable_upload(#[with(&["--allow-upload"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "append")
        .body(b"123".to_vec())
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().unwrap(), "abc123");
    Ok(())
}

#[rstest]
fn resumable_upload_empty_append(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = fetch!(b"HEAD", &url).send()?;
    let etag = resp.headers().get("etag").unwrap().to_str()?;
    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "append")
        .header("If-Match", etag)
        .body(Vec::new())
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().unwrap(), "abc");
    Ok(())
}

#[rstest]
fn resumable_upload_explicit_eof_offset(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "bytes=3-5")
        .body(b"123".to_vec())
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text().unwrap(), "abc123");

    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "bytes=6-")
        .body(b"456".to_vec())
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text().unwrap(), "abc123456");

    let url = format!("{}file2", server.url());
    let resp = fetch!(b"PUT", &url).body(Vec::new()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = fetch!(b"PATCH", &url)
        .header("X-Update-Range", "bytes=0-")
        .body(b"xyz".to_vec())
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text().unwrap(), "xyz");
    Ok(())
}

#[rstest]
fn resumable_upload_invalid_offset(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    for range in [
        "bytes=4-6",
        "bytes=3-2",
        "bytes=4-6, 0-",
        "bytes=0-1, 4-6",
        "bytes=0-1, -0",
    ] {
        let resp = fetch!(b"PATCH", &url)
            .header("X-Update-Range", range)
            .body(b"123".to_vec())
            .send()?;
        assert_eq!(resp.status(), 400);
        assert_eq!(utils::error_code(&resp).unwrap(), "invalid-upload-offset");
        let resp = reqwest::blocking::get(&url)?;
        assert_eq!(resp.text().unwrap(), "abc");
    }
    Ok(())
}

#[rstest]
fn get_large_file_and_range_after_content_sniff(server: TestServer) -> Result<(), Error> {
    let data: Vec<u8> = (0..200_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    std::fs::write(server.path().join("large.txt"), &data)?;
    let url = format!("{}large.txt", server.url());

    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/plain; charset=UTF-8"
    );
    assert_eq!(resp.headers().get("content-length").unwrap(), "200000");
    assert_eq!(resp.bytes()?.as_ref(), data.as_slice());

    let resp = fetch!(b"GET", &url)
        .header("range", "bytes=150000-199999")
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers().get("content-range").unwrap(),
        "bytes 150000-199999/200000"
    );
    assert_eq!(resp.bytes()?.as_ref(), &data[150_000..]);

    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-length").unwrap(), "200000");
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn patch_requires_upload(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PATCH", format!("{}test.txt", server.url()))
        .header("X-Update-Range", "append")
        .body("extra")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("upload-disabled"));
    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "This is test.txt"
    );
    Ok(())
}

#[rstest]
fn patch_overwrite_requires_delete(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"PATCH", format!("{}test.txt", server.url()))
        .header("X-Update-Range", "bytes=0-")
        .body("nope")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("delete-disabled"));
    assert_eq!(
        std::fs::read_to_string(server.path().join("test.txt"))?,
        "This is test.txt"
    );
    Ok(())
}
