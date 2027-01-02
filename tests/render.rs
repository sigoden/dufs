mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer, DIR_NO_FOUND, DIR_NO_INDEX, FILES, SPECIAL_CHARS_FILE};
use rstest::rstest;

#[rstest]
#[case(&["--render-index"])]
#[case(&["--render-try-index"])]
#[case(&["--render-spa"])]
fn render_root_index(#[case] args: &[&str]) -> Result<(), Error> {
    let server = server(args);
    let resp = reqwest::blocking::get(server.url())?;
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn render_index2(#[with(&["--render-index"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{}", server.url(), DIR_NO_INDEX))?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn render_try_index2(#[with(&["--render-try-index"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{}", server.url(), DIR_NO_INDEX))?;
    let files: Vec<&str> = FILES
        .iter()
        .filter(|v| **v != "index.html")
        .cloned()
        .collect();
    assert_resp_paths!(resp, files);
    Ok(())
}

#[rstest]
fn head_render_try_index_fallback_omits_content_length(
    #[with(&["--render-try-index"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}{}", server.url(), DIR_NO_INDEX);
    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert!(!resp.headers().contains_key("content-length"));
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn render_try_index3(
    #[with(&["--render-try-index", "--allow-archive"])] server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{}?zip", server.url(), DIR_NO_INDEX))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/zip"
    );
    let entries = utils::read_zip_entries(&resp.bytes()?)?;
    let expected = utils::collect_dir_entries(&server.path().join(DIR_NO_INDEX))?;
    assert_eq!(entries, expected);
    Ok(())
}

#[rstest]
#[case(server(&["--render-try-index"] as &[&str]), false)]
#[case(server(&["--render-try-index", "--allow-search"] as &[&str]), true)]
fn render_try_index4(#[case] server: TestServer, #[case] searched: bool) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!(
        "{}{}?q={}",
        server.url(),
        DIR_NO_INDEX,
        urlencoding::encode(SPECIAL_CHARS_FILE)
    ))?;
    assert_eq!(resp.status(), 200);
    let mut paths = utils::retrieve_index_paths(&resp.text()?);
    paths.sort();
    if searched {
        assert_eq!(paths, vec![SPECIAL_CHARS_FILE.to_string()]);
    } else {
        let mut expected: Vec<String> = FILES
            .iter()
            .filter(|v| **v != "index.html")
            .map(|v| v.to_string())
            .collect();
        expected.sort();
        assert_eq!(paths, expected);
    }
    Ok(())
}

#[rstest]
fn render_spa2(#[with(&["--render-spa"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{}", server.url(), DIR_NO_FOUND))?;
    let text = resp.text()?;
    assert_eq!(text, "This is index.html");
    Ok(())
}

/// A dangling root index symlink resolves inside the root, but there is still
/// no file to serve, so SPA rendering must fall back to 404.
#[cfg(unix)]
#[rstest]
fn render_spa_dangling_index_falls_back_to_not_found(
    #[with(&["--render-spa"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::remove_file(server.path().join("index.html"))?;
    std::os::unix::fs::symlink("missing.html", server.path().join("index.html"))?;

    for path in ["", DIR_NO_FOUND] {
        let resp = reqwest::blocking::get(format!("{}{}", server.url(), path))?;
        assert_eq!(resp.status(), 404, "{path}");
    }
    Ok(())
}

#[rstest]
#[case("guest:pass@/dir1", false, &["--render-index"], 404)]
#[case("guest:pass@/dir1", false, &["--render-try-index"], 200)]
#[case("guest:pass@/dir1", false, &["--render-spa"], 404)]
#[case("@/dir1", true, &["--render-index"], 404)]
#[case("@/dir1", true, &["--render-try-index"], 200)]
#[case("@/dir1", true, &["--render-spa"], 404)]
fn render_index_scope(
    #[case] auth: &str,
    #[case] anonymous: bool,
    #[case] render_args: &[&str],
    #[case] root_status: u16,
) -> Result<(), Error> {
    let mut args = vec!["--auth", auth];
    args.extend_from_slice(render_args);
    let server = server(&args);
    let client = reqwest::blocking::Client::new();

    let send = |request: reqwest::blocking::RequestBuilder| -> Result<_, Error> {
        if anonymous {
            Ok(request.send()?)
        } else {
            Ok(request.basic_auth("guest", Some("pass")).send()?)
        }
    };

    // `dir1` is allowed, but the root index.html is not.
    let resp = send(client.get(server.url()))?;
    assert_eq!(resp.status(), root_status);
    let text = resp.text()?;
    assert!(!text.contains("This is index.html"));
    if root_status == 200 {
        assert!(utils::retrieve_index_paths(&text).contains(&"dir1/".to_string()));
    }

    // The index inside the allowed directory is still rendered.
    let resp = send(client.get(format!("{}dir1/", server.url())))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is dir1/index.html");
    Ok(())
}

#[rstest]
#[case("guest:pass@/dir1", false, 404)]
#[case("guest:pass@/", false, 200)]
#[case("guest:pass@/dir1,index.html", false, 200)]
#[case("@/dir1", true, 404)]
fn render_spa_scope(
    #[case] auth: &str,
    #[case] anonymous: bool,
    #[case] expected_status: u16,
) -> Result<(), Error> {
    let server = server(&["--auth", auth, "--render-spa"]);
    let url = format!("{}dir1/route", server.url());
    let request = reqwest::blocking::Client::new().get(&url);
    let resp = if anonymous {
        request.send()?
    } else {
        request.basic_auth("guest", Some("pass")).send()?
    };
    assert_eq!(resp.status(), expected_status);
    if expected_status == 200 {
        assert_eq!(resp.text()?, "This is index.html");
    } else {
        assert!(!resp.text()?.contains("This is index.html"));
    }
    Ok(())
}

#[rstest]
fn render_index_scope_nested(
    #[with(&["--auth", "guest:pass@/dir1/sub", "--render-index"])] server: TestServer,
) -> Result<(), Error> {
    let sub = server.path().join("dir1").join("sub");
    std::fs::create_dir_all(&sub)?;
    std::fs::write(sub.join("index.html"), "This is sub/index.html")?;
    let client = reqwest::blocking::Client::new();

    // Ancestor directories are traversable, but their index files are not.
    let resp = client
        .get(format!("{}dir1/", server.url()))
        .basic_auth("guest", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 404);
    assert!(!resp.text()?.contains("This is dir1/index.html"));

    let resp = client
        .get(format!("{}dir1/sub/", server.url()))
        .basic_auth("guest", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is sub/index.html");
    Ok(())
}

#[rstest]
fn render_index_explicit_grant(
    #[with(&["--auth", "guest:pass@/dir1,index.html", "--render-index"])] server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::Client::new()
        .get(server.url())
        .basic_auth("guest", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn render_spa_rejects_share_token_outside_route() -> Result<(), Error> {
    let server = server(&[
        "--auth",
        "guest:pass@/dir1:rw,/index.html:ro",
        "--render-spa",
    ]);
    let client = reqwest::blocking::Client::new();

    let token = client
        .get(format!("{}dir1/route?tokengen", server.url()))
        .basic_auth("guest", Some("pass"))
        .send()?
        .text()?;

    // The token's exact route is authorized, but it does not exist. SPA
    // fallback must not read the root index.html outside the token route.
    let resp = client
        .get(format!("{}dir1/route?token={token}", server.url()))
        .send()?;
    assert_eq!(resp.status(), 404);
    assert!(!resp.text()?.contains("This is index.html"));

    // Direct access to the fallback file remains rejected by the token scope.
    let resp = client
        .get(format!("{}index.html?token={token}", server.url()))
        .send()?;
    assert_eq!(resp.status(), 401);

    // An existing file on the token's exact route still works.
    let file_token = client
        .get(format!("{}dir1/test.txt?tokengen", server.url()))
        .basic_auth("guest", Some("pass"))
        .send()?
        .text()?;
    let resp = client
        .get(format!("{}dir1/test.txt?token={file_token}", server.url()))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is dir1/test.txt");
    Ok(())
}

#[rstest]
#[case(&["--render-spa"])]
#[case(&["--render-spa", "--render-try-index"])]
fn render_spa_propfind_missing_file(#[case] render_args: &[&str]) -> Result<(), Error> {
    let server = server(render_args);
    let url = format!("{}Makefile", server.url());

    // GET falls back to the SPA index, but PROPFIND reports the missing entry.
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");

    let resp = fetch!(b"PROPFIND", &url).header("Depth", "0").send()?;
    assert_eq!(resp.status(), 404);

    std::fs::write(server.path().join("Makefile"), "")?;
    let resp = fetch!(b"PROPFIND", &url).header("Depth", "0").send()?;
    assert_eq!(resp.status(), 207);
    Ok(())
}
