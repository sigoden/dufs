mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer, BIN_FILE};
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
    assert!(json["paths"].as_array().is_some());
    Ok(())
}

#[rstest]
fn get_dir_simple(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?simple", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    let text = resp.text().unwrap();
    assert!(text.split('\n').any(|v| v == "index.html"));
    Ok(())
}

#[rstest]
fn get_dir_noscript(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?noscript", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    let text = resp.text().unwrap();
    assert!(text.contains(r#"<td><a href="index.html">index.html</a></td>"#));
    Ok(())
}

#[rstest]
fn head_dir_zip(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", format!("{}?zip", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/zip"
    );
    assert!(resp.headers().contains_key("content-disposition"));
    assert_eq!(resp.text()?, "");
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
    use std::collections::HashMap;
    use std::io::Read;

    fn collect_entries(
        path: &std::path::Path,
        root: &std::path::Path,
        entries: &mut HashMap<String, String>,
    ) -> Result<(), Error> {
        for entry in std::fs::read_dir(path)? {
            let path = entry?.path();
            let relative = path
                .strip_prefix(root)?
                .to_str()
                .unwrap()
                .replace(std::path::MAIN_SEPARATOR, "/");
            if path.is_dir() {
                entries.insert(format!("{relative}/"), String::new());
                collect_entries(&path, root, entries)?;
            } else {
                let content = std::fs::read_to_string(&path)?;
                entries.insert(relative, content);
            }
        }
        Ok(())
    }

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
    let bytes = resp.bytes()?;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
    let mut entries = HashMap::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.to_string();
        let mut content = String::new();
        entry.read_to_string(&mut content)?;
        assert!(
            entries.insert(name.clone(), content).is_none(),
            "duplicate `{name}`"
        );
    }

    let mut expected = HashMap::new();
    collect_entries(&dir, &dir, &mut expected)?;
    assert_eq!(entries, expected);
    Ok(())
}

#[rstest]
fn get_dir_search(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?q={}", server.url(), "test.html"))?;
    assert_eq!(resp.status(), 200);
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert!(!paths.is_empty());
    for p in paths {
        assert!(p.contains("test.html"));
    }
    Ok(())
}

#[rstest]
fn get_dir_search2(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?q={BIN_FILE}", server.url()))?;
    assert_eq!(resp.status(), 200);
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert!(!paths.is_empty());
    for p in paths {
        assert!(p.contains(BIN_FILE));
    }
    Ok(())
}

#[rstest]
fn get_dir_search3(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?q={}&simple", server.url(), "test.html"))?;
    assert_eq!(resp.status(), 200);
    let text = resp.text().unwrap();
    assert!(text.split('\n').any(|v| v == "test.html"));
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
    assert!(resp.headers().contains_key("etag"));
    assert!(resp.headers().contains_key("last-modified"));
    assert!(resp.headers().contains_key("content-length"));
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
    assert_eq!(json["name"], "index.html");
    assert_eq!(json["path_type"], "File");
    assert!(json["size"].as_u64().is_some());
    assert!(json["mtime"].as_u64().is_some());
    assert!(json["etag"].as_str().is_some());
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
    assert!(resp.headers().contains_key("etag"));
    assert!(resp.headers().contains_key("last-modified"));
    assert!(resp.headers().contains_key("content-length"));
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn hash_file(#[with(&["--allow-hash"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}index.html?hash", server.url()))?;
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.text()?,
        "c8dd395e3202674b9512f7b7f956e0d96a8ba8f572e785b0d5413ab83766dbc4"
    );
    Ok(())
}

#[rstest]
fn no_hash_file(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}index.html?hash", server.url()))?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn get_file_404(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}404", server.url()))?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn get_file_emoji_path(server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{BIN_FILE}", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-disposition").unwrap(),
        "inline; filename=\"😀.bin\"; filename*=UTF-8''%F0%9F%98%80.bin"
    );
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
fn get_file_edit(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html?edit", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let editable = retrieve_edit_file(&resp.text().unwrap()).unwrap();
    assert!(editable);
    Ok(())
}

#[rstest]
fn get_file_edit_bin(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}{BIN_FILE}?edit", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let body = resp.text()?;
    let editable = retrieve_edit_file(&body).unwrap();
    assert!(!editable);
    let json = utils::retrieve_json(&body).unwrap();
    assert_eq!(json["kind"].as_str(), Some("Edit"));
    Ok(())
}

#[rstest]
fn get_file_edit_max_size(
    #[with(&["--set", "edit-max-size=10b"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html?edit", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let editable = retrieve_edit_file(&resp.text().unwrap()).unwrap();
    assert!(!editable);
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
fn options_dir(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"OPTIONS", format!("{}index.html", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("allow").unwrap(),
        "GET,HEAD,PUT,OPTIONS,DELETE,PATCH,PROPFIND,COPY,MOVE,CHECKAUTH,LOGOUT"
    );
    assert_eq!(resp.headers().get("dav").unwrap(), "1, 2, 3");
    Ok(())
}

#[rstest]
fn put_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn put_file_create_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}xyz/file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn put_file_create_deep_dir(#[with(&["--allow-upload"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}newdir/subdir/file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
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
        assert_eq!(
            resp.headers().get("x-dufs-error-code").unwrap(),
            "invalid-upload-offset"
        );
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
