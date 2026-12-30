mod digest_auth_util;
mod fixtures;
mod utils;

use digest_auth_util::{digest_authorization, send_with_digest_auth};
use fixtures::{server, Error, TestServer};
use rstest::rstest;

#[rstest]
fn no_auth(#[with(&["--auth", "user:pass@/:rw", "-A"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(server.url())?;
    assert_eq!(resp.status(), 401);
    let values: Vec<&str> = resp
        .headers()
        .get_all("www-authenticate")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert!(values[0].starts_with("Digest"));
    assert_eq!(values[1], "Basic realm=\"DUFS\", charset=\"UTF-8\"");

    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 401);
    Ok(())
}

#[rstest]
#[case(server(&["--auth", "user:pass@/:rw", "-A"]), "user", "pass")]
#[case(server(&["--auth", "user:pa:ss@1@/:rw", "-A"]), "user", "pa:ss@1")]
fn auth(#[case] server: TestServer, #[case] user: &str, #[case] pass: &str) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 401);
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), user, pass)?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn auth_digest_shared_nonce_secret(
    #[with(&["--auth", "user:pass@/:rw", "--set", "nonce-secret=shared-nonce-secret"])]
    #[from(server)]
    server_a: TestServer,
    #[with(&["--auth", "user:pass@/:rw", "--set", "nonce-secret=shared-nonce-secret"])]
    #[from(server)]
    server_b: TestServer,
) -> Result<(), Error> {
    let url_a = server_a.url();
    let url_b = server_b.url();
    let challenge = fetch!(b"GET", url_a.clone()).send()?;
    assert_eq!(challenge.status(), 401);
    let authorization = digest_authorization(fetch!(b"GET", url_a), &challenge, "user", "pass")?;
    let resp = fetch!(b"GET", url_b)
        .header("Authorization", &authorization)
        .send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn auth_digest_replay_and_uri_binding(
    #[with(&["--auth", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let challenge = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(challenge.status(), 401);
    let authorization = digest_authorization(
        fetch!(b"PUT", &url).body(b"abc".to_vec()),
        &challenge,
        "user",
        "pass",
    )?;

    let resp = fetch!(b"PUT", &url)
        .body(b"abc".to_vec())
        .header("Authorization", &authorization)
        .send()?;
    assert_eq!(resp.status(), 201);

    // Replaying the header on another path must not authenticate.
    let other = format!("{}file2", server.url());
    let resp = fetch!(b"PUT", &other)
        .body(b"evil".to_vec())
        .header("Authorization", &authorization)
        .send()?;
    assert_eq!(resp.status(), 401);

    // Digest replay protection is intentionally not tracked, so the same
    // header remains accepted for the same target while the nonce is valid.
    let resp = fetch!(b"PUT", &url)
        .body(b"changed".to_vec())
        .header("Authorization", &authorization)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = send_with_digest_auth(fetch!(b"GET", &url), "user", "pass")?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "changed");
    Ok(())
}

#[rstest]
fn invalid_auth(
    #[with(&["-a", "user:pass@/:rw", "-a", "@/", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"GET", server.url())
        .basic_auth("user", Some("-"))
        .send()?;
    assert_eq!(resp.status(), 401);
    let resp = fetch!(b"GET", server.url())
        .basic_auth("-", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 401);
    let resp = fetch!(b"GET", server.url())
        .header("Authorization", "Basic Og==")
        .send()?;
    assert_eq!(resp.status(), 401);
    Ok(())
}

#[rstest]
#[case(server(&["--auth", "user:$6$gQxZwKyWn/ZmWEA2$4uV7KKMnSUnET2BtWTj/9T5.Jq3h/MdkOlnIl5hdlTxDZ4MZKmJ.kl6C.NL9xnNPqC4lVHC1vuI0E5cLpTJX81@/:rw", "-A"]), "user", "pass")]
#[case(server(&["--auth", "user:$6$YV1J6OHZAAgbzCbS$V55ZEgvJ6JFdz1nLO4AD696PRHAJYhfQf.Gy2HafrCz5itnbgNTtTgfUSqZrt4BJ7FcpRfSt/QZzAan68pido0@/:rw", "-A"]), "user", "pa:ss@1")]
fn auth_hashed_password(
    #[case] server: TestServer,
    #[case] user: &str,
    #[case] pass: &str,
) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 401);
    let challenges: Vec<&str> = resp
        .headers()
        .get_all("www-authenticate")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(challenges, vec!["Basic realm=\"DUFS\", charset=\"UTF-8\""]);
    if let Err(err) = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), user, pass)
    {
        assert_eq!(
            err.to_string(),
            r#"Missing "realm" in header: Basic realm="DUFS", charset="UTF-8""#
        );
    }
    let resp = fetch!(b"PUT", &url)
        .body(b"abc".to_vec())
        .basic_auth(user, Some(pass))
        .send()?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn auth_and_public(
    #[with(&["-a", "user:pass@/:rw", "-a", "@/", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 401);
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
    assert_eq!(resp.status(), 201);
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "abc");
    Ok(())
}

/// Missing names inherit their parent permission lexically; only existing
/// directory entries can be matched by filesystem identity.
#[rstest]
fn auth_missing_alias_name_does_not_escalate(
    #[with(&["--auth", "alice:alice@/:ro,/public:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("public"))?;
    for path in ["evil~", "%E7%A7%98%E5%AF%86"] {
        let resp = fetch!(b"PUT", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .body("hacked")
            .send()?;
        assert_eq!(resp.status(), 403, "{path}");
    }
    assert!(!server.path().join("evil~").exists());
    assert!(!server.path().join("秘密").exists());

    #[cfg(not(windows))]
    for path in ["public.", "public:stream"] {
        let resp = fetch!(b"PUT", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .body("hacked")
            .send()?;
        assert_eq!(resp.status(), 403, "{path}");
        assert!(!server.path().join(path).exists());
    }

    let resp = fetch!(b"PUT", format!("{}public/new~", server.url()))
        .basic_auth("alice", Some("alice"))
        .body("ok")
        .send()?;
    assert_eq!(resp.status(), 201);
    assert_eq!(
        std::fs::read_to_string(server.path().join("public/new~"))?,
        "ok"
    );
    Ok(())
}

/// A missing name that does not exactly match a rule follows the permission
/// inherited from its parent and cannot gain a sibling rule.
#[rstest]
fn auth_unmatched_name_does_not_gain_sibling_rule(
    #[with(&["--auth", "alice:alice@/:ro,/Café:rw,/Upload:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    for path in ["Cafe%CC%81/pwn", "upload/pwn"] {
        let resp = fetch!(b"PUT", format!("{}{}", server.url(), path))
            .basic_auth("alice", Some("alice"))
            .body("hacked")
            .send()?;
        assert_eq!(resp.status(), 403, "{path}");
    }
    assert!(!server.path().join("Café/pwn").exists());
    assert!(!server.path().join("Cafe\u{301}/pwn").exists());
    assert!(!server.path().join("Upload/pwn").exists());
    assert!(!server.path().join("upload/pwn").exists());
    Ok(())
}

/// Unrelated non-ASCII names must not be treated as aliases of another
/// configured child rule in a writable parent directory.
#[rstest]
#[case("alice:alice@/:rw,/secret:ro")]
#[case("alice:alice@/:rw,/a:ro,/b:rw")]
fn auth_new_non_ascii_name_in_writable_parent(#[case] rule: &str) -> Result<(), Error> {
    let server = server(&["--auth", rule, "-A"]);
    let resp = fetch!(
        b"PUT",
        format!("{}%E6%96%B0%E6%96%87%E4%BB%B6.txt", server.url())
    )
    .basic_auth("alice", Some("alice"))
    .body("ok")
    .send()?;
    assert_eq!(resp.status(), 201);
    assert_eq!(
        std::fs::read_to_string(server.path().join("新文件.txt"))?,
        "ok"
    );
    Ok(())
}

#[rstest]
fn auth_skip(#[with(&["--auth", "@/"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(server.url())?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn auth_skip_on_options_method(
    #[with(&["--auth", "user:pass@/:rw"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"OPTIONS", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("allow").unwrap(),
        "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT"
    );
    Ok(())
}

#[rstest]
#[case("user:pass@/:rw", true)]
#[case("@/:rw", false)]
fn auth_options_allow_reflects_permission(
    #[case] rule: &str,
    #[case] authenticated: bool,
) -> Result<(), Error> {
    let server = server(&["--auth", rule, "-A"]);
    let url = format!("{}index.html", server.url());
    let request = fetch!(b"OPTIONS", &url);
    let resp = if authenticated {
        request.basic_auth("user", Some("pass")).send()?
    } else {
        request.send()?
    };
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("allow").unwrap(),
        "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,PATCH,COPY,PROPPATCH,DELETE,MOVE"
    );
    Ok(())
}

#[rstest]
fn auth_anonymous_options_unmatched_path_still_allowed(
    #[with(&["--auth", "@/dir1:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"OPTIONS", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("allow").unwrap(),
        "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT"
    );
    Ok(())
}

#[rstest]
fn auth_skip_if_no_auth_user(server: TestServer) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"GET", &url)
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn auth_no_skip_if_anonymous(
    #[with(&["--auth", "@/:ro"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"GET", &url)
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 401);
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    let resp = fetch!(b"DELETE", &url)
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 401);
    Ok(())
}

#[rstest]
#[case(&["--auth", "user:pass@/:rw", "--auth", "user2:pass2@/"])]
#[case(&["--auth", "user:pass@/:rw|user2:pass2@/"])]
fn auth_check(#[case] auth_args: &[&str]) -> Result<(), Error> {
    let mut args = auth_args.to_vec();
    args.push("-A");
    let server = server(&args);
    let url = format!("{}", server.url());
    let resp = fetch!(b"CHECKAUTH", &url).send()?;
    assert_eq!(resp.status(), 401);
    let resp = send_with_digest_auth(fetch!(b"CHECKAUTH", &url), "user", "pass")?;
    assert_eq!(resp.status(), 200);
    let resp = send_with_digest_auth(fetch!(b"CHECKAUTH", &url), "user2", "pass2")?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn auth_check3(
    #[with(&["--auth", "user:pass@/:rw", "--auth", "@/dir1:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}dir1/", server.url());
    let resp = fetch!(b"CHECKAUTH", &url).send()?;
    assert_eq!(resp.status(), 200);
    let resp = fetch!(b"CHECKAUTH", format!("{url}?login")).send()?;
    assert_eq!(resp.status(), 401);
    Ok(())
}

#[rstest]
fn auth_logout(
    #[with(&["--auth", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"LOGOUT", &url).send()?;
    assert_eq!(resp.status(), 401);
    let resp = send_with_digest_auth(fetch!(b"LOGOUT", &url), "user", "pass")?;
    assert_eq!(resp.status(), 401);
    Ok(())
}

#[rstest]
fn auth_readonly(
    #[with(&["--auth", "user:pass@/:rw", "--auth", "user2:pass2@/", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 401);
    let resp = send_with_digest_auth(fetch!(b"GET", &url), "user2", "pass2")?;
    assert_eq!(resp.status(), 200);
    let url = format!("{}file1", server.url());
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user2", "pass2")?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn auth_nest(
    #[with(&["--auth", "user:pass@/:rw", "--auth", "user2:pass2@/", "--auth", "user3:pass3@/dir1:rw", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}dir1/file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 401);
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user3", "pass3")?;
    assert_eq!(resp.status(), 201);
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
    assert_eq!(resp.status(), 204);
    Ok(())
}

#[rstest]
fn auth_nest_share(
    #[with(&["--auth", "@/", "--auth", "user:pass@/:rw", "--auth", "user3:pass3@/dir1:rw", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn auth_basic(
    #[with(&["--auth", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let (user, pass) = ("user", "pass");

    let url = format!("{}file1", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 401);
    let resp = fetch!(b"PUT", &url)
        .body(b"abc".to_vec())
        .basic_auth(user, Some(pass))
        .send()?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn auth_scheme_case_insensitive_and_multi_space(
    #[with(&["--auth", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    for authorization in [
        "basic dXNlcjpwYXNz",
        "BASIC  dXNlcjpwYXNz",
        "bAsIc   dXNlcjpwYXNz",
    ] {
        let resp = fetch!(b"GET", &url)
            .header("Authorization", authorization)
            .send()?;
        assert_eq!(resp.status(), 200, "{authorization}");
    }
    for authorization in ["Basic dXNlcg==", "Basic", "Basic\tdXNlcjpwYXNz"] {
        let resp = fetch!(b"GET", &url)
            .header("Authorization", authorization)
            .send()?;
        assert_eq!(resp.status(), 401, "{authorization}");
    }

    let challenge = fetch!(b"GET", &url).send()?;
    assert_eq!(challenge.status(), 401);
    let authorization = digest_authorization(fetch!(b"GET", &url), &challenge, "user", "pass")?;
    let rest = authorization.strip_prefix("Digest ").unwrap();
    for header in [
        format!("digest {rest}"),
        format!("DIGEST   {rest}"),
        format!("dIgEsT  {rest}"),
    ] {
        let resp = fetch!(b"GET", &url)
            .header("Authorization", &header)
            .send()?;
        assert_eq!(resp.status(), 200, "{header}");
    }
    Ok(())
}

#[rstest]
#[case(b"MOVE")]
#[case(b"COPY")]
fn auth_webdav_denied(
    #[with(&["--auth", "user:pass@/:rw", "--auth", "user3:pass3@/dir1:rw", "-A"])]
    server: TestServer,
    #[case] method: &[u8],
) -> Result<(), Error> {
    let origin_url = format!("{}dir1/test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = send_with_digest_auth(
        fetch!(method, &origin_url).header("Destination", &new_url),
        "user3",
        "pass3",
    )?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn auth_webdav_digest_move_and_copy_allowed(
    #[with(&["--auth", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let origin_url = format!("{}dir1/test.html", server.url());
    let dest_url = format!("{}dir1/moved.html", server.url());
    let resp = send_with_digest_auth(
        fetch!(b"MOVE", &origin_url).header("Destination", &dest_url),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("dir1/moved.html").exists());

    let origin_url = format!("{}test.html", server.url());
    let dest_url = format!("{}test-copy.html", server.url());
    let resp = send_with_digest_auth(
        fetch!(b"COPY", &origin_url).header("Destination", &dest_url),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("test-copy.html").exists());
    Ok(())
}

#[rstest]
fn auth_path_prefix(
    #[with(&["--auth", "user:pass@/:rw", "--path-prefix", "xyz", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}xyz/index.html", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 401);
    let resp = send_with_digest_auth(fetch!(b"GET", &url), "user", "pass")?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn auth_partial_index(
    #[with(&["--auth", "user:pass@/dir1:rw,/dir2:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = send_with_digest_auth(fetch!(b"GET", server.url()), "user", "pass")?;
    assert_eq!(resp.status(), 200);
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert_eq!(paths, vec!["dir1/", "dir2/"]);
    let resp = send_with_digest_auth(
        fetch!(b"GET", format!("{}?q={}", server.url(), "test.html")),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 200);
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert_eq!(paths, vec!["dir1/test.html", "dir2/test.html"]);
    Ok(())
}

#[rstest]
fn index_only_regular_file_is_not_readable(
    #[with(&["--auth", "user:pass@/test.txt/child:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    for (method, path, expected) in [
        ("GET", "test.txt", 403),
        ("HEAD", "test.txt", 403),
        ("GET", "test.txt?json", 403),
        ("GET", "test.txt?hash", 403),
        ("PROPFIND", "test.txt", 403),
    ] {
        let url = format!("{}{path}", server.url());
        let request = reqwest::blocking::Client::new()
            .request(reqwest::Method::from_bytes(method.as_bytes())?, &url);
        let resp = send_with_digest_auth(request, "user", "pass")?;
        assert_eq!(resp.status(), expected, "{method} {path}");
    }

    // The index-only regular file must also stay hidden from listings and
    // WebDAV discovery, including its metadata.
    let json = get_json(&server, "?json")?;
    let names: Vec<&str> = json["paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert!(!names.contains(&"test.txt"), "{names:?}");

    let resp = send_with_digest_auth(fetch!(b"PROPFIND", server.url()), "user", "pass")?;
    assert_eq!(resp.status(), 207);
    assert!(!resp.text()?.contains("test.txt"));
    Ok(())
}

#[rstest]
fn no_auth_propfind_dir(
    #[with(&["--auth", "admin:admin@/:rw", "--auth", "@/dir-assets", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", server.url()).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir-assets/</D:href>"));
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    Ok(())
}

#[rstest]
fn auth_propfind_dir(
    #[with(&["--auth", "admin:admin@/:rw", "--auth", "user:pass@/dir-assets", "-A"])]
    server: TestServer,
) -> Result<(), Error> {
    let resp = send_with_digest_auth(fetch!(b"PROPFIND", server.url()), "user", "pass")?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir-assets/</D:href>"));
    assert!(!body.contains("<D:href>/dir1/</D:href>"));
    Ok(())
}

#[rstest]
fn auth_data(
    #[with(&["-a", "user:pass@/:rw", "-a", "@/", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(server.url())?;
    let content = resp.text()?;
    let json = utils::retrieve_json(&content).unwrap();
    assert_eq!(json["allow_delete"], serde_json::Value::Bool(false));
    assert_eq!(json["allow_upload"], serde_json::Value::Bool(false));
    let resp = fetch!(b"GET", server.url())
        .basic_auth("user", Some("pass"))
        .send()?;
    let content = resp.text()?;
    let json = utils::retrieve_json(&content).unwrap();
    assert_eq!(json["allow_delete"], serde_json::Value::Bool(true));
    assert_eq!(json["allow_upload"], serde_json::Value::Bool(true));
    Ok(())
}

fn path_item<'a>(json: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    json["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("missing path item `{name}`: {json}"))
}

fn assert_item_access(
    item: &serde_json::Value,
    allow_upload: bool,
    allow_delete: bool,
    readonly_descendant: bool,
) {
    assert_eq!(
        item["allow_upload"].as_bool(),
        Some(allow_upload),
        "unexpected allow_upload for {item}"
    );
    assert_eq!(
        item["allow_delete"].as_bool(),
        Some(allow_delete),
        "unexpected allow_delete for {item}"
    );
    assert_eq!(
        item["readonly_descendant"].as_bool(),
        Some(readonly_descendant),
        "unexpected readonly_descendant for {item}"
    );
}

fn get_json(server: &TestServer, path: &str) -> Result<serde_json::Value, Error> {
    let resp = send_with_digest_auth(
        fetch!(b"GET", format!("{}{path}", server.url())),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 200);
    Ok(serde_json::from_str(&resp.text()?)?)
}

#[rstest]
fn auth_pathitem_permissions(
    #[with(&["--auth", "user:pass@/:rw,/dir1:ro,/dir2/sub:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let json = get_json(&server, "?json")?;
    // Explicitly read-only.
    assert_item_access(path_item(&json, "dir1"), false, false, false);
    // Writable, but a read-only descendant prevents recursive delete/move.
    assert_item_access(path_item(&json, "dir2"), true, false, true);
    // Fully writable.
    assert_item_access(path_item(&json, "dir3"), true, true, false);
    assert_item_access(path_item(&json, "test.txt"), true, true, false);

    // Children of a read-only directory inherit its read-only permission.
    let json = get_json(&server, "dir1/?json")?;
    assert_item_access(path_item(&json, "test.txt"), false, false, false);

    // Search results use their nested path to resolve the same rules.
    let json = get_json(&server, "?q=test.html&json")?;
    assert_item_access(path_item(&json, "dir1/test.html"), false, false, false);
    assert_item_access(path_item(&json, "dir2/test.html"), true, true, false);
    assert_item_access(path_item(&json, "dir3/test.html"), true, true, false);
    Ok(())
}

#[rstest]
fn auth_pathitem_permissions_under_readonly_parent(
    #[with(&["--auth", "user:pass@/dir1:ro,/dir1/sub:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("dir1/sub"))?;
    std::fs::write(server.path().join("dir1/sub/keep.txt"), "keep")?;

    let json = get_json(&server, "dir1/?json")?;
    // The writable child rule overrides the read-only parent.
    assert_item_access(path_item(&json, "sub"), true, true, false);
    assert_item_access(path_item(&json, "test.txt"), false, false, false);

    // The index-only root still exposes dir1, which itself is read-only.
    let json = get_json(&server, "?json")?;
    assert_item_access(path_item(&json, "dir1"), false, false, false);

    // Nested search results resolve the writable rule below the read-only one.
    let json = get_json(&server, "?q=keep&json")?;
    assert_item_access(path_item(&json, "dir1/sub/keep.txt"), true, true, false);
    Ok(())
}

#[rstest]
fn auth_file_permissions(
    #[with(&["--auth", "user:pass@/:rw,/dir1/test.txt:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let json = get_json(&server, "dir1/test.txt?json")?;
    assert_item_access(&json, false, false, false);

    let json = get_json(&server, "dir1/test.html?json")?;
    assert_item_access(&json, true, true, false);

    let resp = send_with_digest_auth(
        fetch!(b"GET", format!("{}dir1/test.txt?edit", server.url())),
        "user",
        "pass",
    )?;
    let json = utils::retrieve_json(&resp.text()?).unwrap();
    assert_eq!(json["allow_upload"].as_bool(), Some(false));
    assert_eq!(json["allow_delete"].as_bool(), Some(false));
    Ok(())
}

#[rstest]
fn auth_new_file_editor_respects_acl(
    #[with(&["--auth", "user:pass@/:rw,/dir1:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = send_with_digest_auth(
        fetch!(b"GET", format!("{}dir1/new.txt?edit&new", server.url())),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 403);

    let resp = send_with_digest_auth(
        fetch!(b"GET", format!("{}new.txt?edit&new", server.url())),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 200);
    let json = utils::retrieve_json(&resp.text()?).unwrap();
    assert_eq!(json["kind"].as_str(), Some("New"));
    Ok(())
}

#[rstest]
fn auth_pathitem_respects_global_flags(
    #[with(&["--auth", "user:pass@/:rw"])] server: TestServer,
) -> Result<(), Error> {
    let json = get_json(&server, "dir1/?json")?;
    assert_item_access(path_item(&json, "test.txt"), false, false, false);
    Ok(())
}

#[rstest]
fn auth_precedence(
    #[with(&["--auth", "user:pass@/dir1:rw,/dir1/test.txt", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}dir1/test.txt", server.url());
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
    assert_eq!(resp.status(), 403);

    Ok(())
}

#[rstest]
fn auth_alias_case_file(
    #[with(&["--auth", "user:pass@/dir1:rw,/dir1/test.txt:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    if !utils::fs_folds_case(server.path()) {
        return Ok(());
    }

    let url = format!("{}dir1/test.txt", server.url());
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
    assert_eq!(resp.status(), 403);

    let url = format!("{}dir1/TEST.TXT", server.url());
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
    assert_eq!(resp.status(), 403);

    let url = format!("{}dir1/test.txt", server.url());
    let resp = fetch!(b"GET", &url)
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 200);

    let url = format!("{}dir1/other.txt", server.url());
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
    assert_eq!(resp.status(), 201);

    Ok(())
}

#[rstest]
fn auth_alias_case_directory(
    #[with(&["--auth", "user:pass@/:rw,/Protected:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("Protected"))?;
    std::fs::write(server.path().join("Protected/file.txt"), "TOP SECRET")?;

    let url = format!("{}Protected/new.txt", server.url());
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
    assert_eq!(resp.status(), 403);

    if !utils::fs_folds_case(server.path()) {
        return Ok(());
    }
    for alias in [
        "protected/new.txt",
        "PROTECTED/new.txt",
        "pRoTeCtEd/new.txt",
    ] {
        let url = format!("{}{alias}", server.url());
        let resp =
            send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
        assert_eq!(resp.status(), 403, "alias `{alias}` was not guarded");
    }
    let url = format!("{}PROTECTED/file.txt", server.url());
    let resp = send_with_digest_auth(fetch!(b"DELETE", &url), "user", "pass")?;
    assert_eq!(resp.status(), 403);

    Ok(())
}

#[rstest]
fn auth_alias_webdav_destination(
    #[with(&["--auth", "user:pass@/:rw,/Protected:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    if !utils::fs_folds_case(server.path()) {
        return Ok(());
    }
    std::fs::create_dir_all(server.path().join("Protected"))?;

    let origin_url = format!("{}test.txt", server.url());
    let dest_url = format!("{}protected/moved.txt", server.url());

    let resp = send_with_digest_auth(
        fetch!(b"MOVE", &origin_url).header("Destination", &dest_url),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 403);

    let resp = send_with_digest_auth(
        fetch!(b"COPY", &origin_url).header("Destination", &dest_url),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 403);

    Ok(())
}

/// On Windows NTFS alternate data stream spellings address streams of an
/// entry (`file:stream`, `file::$DATA`, ...). dufs does not support ADS paths
/// and must reject them before authorization instead of letting them inherit
/// the parent directory's write permission.
#[cfg(windows)]
#[rstest]
fn auth_alias_windows_stream(
    #[with(&[
        "--auth",
        "user:pass@/dir1:rw,/dir1/test.txt:ro",
        "-A",
        "--allow-upload",
        "--allow-delete"
    ])]
    server: TestServer,
) -> Result<(), Error> {
    let base = server.path().join("dir1/test.txt");
    std::fs::write(&base, b"ORIGINAL-CONTENT")?;
    // Pre-plant a named stream as the data owner would out of band.
    let seeded = server.path().join("dir1/test.txt:seedstream");
    std::fs::write(&seeded, b"SEED-NOTE-BYTES")?;

    for alias in [
        "dir1/test.txt::$DATA",
        "dir1/TEST.TXT::$DATA",
        "dir1/test.txt:seedstream",
        "dir1/test.txt:notestream",
        "dir1/test.txt%3Aseedstream",
    ] {
        let url = format!("{}{alias}", server.url());

        let resp = send_with_digest_auth(fetch!(b"GET", &url), "user", "pass")?;
        assert_eq!(resp.status(), 400, "GET alias `{alias}` was not rejected");
        assert_eq!(utils::error_code(&resp), Some("invalid-path"));

        let resp =
            send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
        assert_eq!(resp.status(), 400, "PUT alias `{alias}` was not rejected");
        assert_eq!(utils::error_code(&resp), Some("invalid-path"));

        let resp = send_with_digest_auth(fetch!(b"DELETE", &url), "user", "pass")?;
        assert_eq!(
            resp.status(),
            400,
            "DELETE alias `{alias}` was not rejected"
        );
        assert_eq!(utils::error_code(&resp), Some("invalid-path"));
    }

    assert_eq!(std::fs::read(&base)?, b"ORIGINAL-CONTENT");
    assert_eq!(std::fs::read(&seeded)?, b"SEED-NOTE-BYTES");

    let resp = fetch!(b"GET", format!("{}dir1/test.txt", server.url()))
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 200);
    let resp = send_with_digest_auth(
        fetch!(b"PUT", format!("{}dir1/test.txt", server.url())).body(b"abc".to_vec()),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

/// A WebDAV destination using NTFS stream syntax must be rejected rather than
/// inherit the destination directory's permission.
#[cfg(windows)]
#[rstest]
fn auth_alias_windows_stream_destination(
    #[with(&["--auth", "user:pass@/:rw,/Protected:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("Protected"))?;
    std::fs::write(server.path().join("test.txt"), b"origin")?;
    let dest = format!("{}Protected/file.txt:stream", server.url());
    let origin = format!("{}test.txt", server.url());

    let resp = send_with_digest_auth(
        fetch!(b"MOVE", &origin).header("Destination", &dest),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("invalid-destination"));

    let resp = send_with_digest_auth(
        fetch!(b"COPY", &origin).header("Destination", &dest),
        "user",
        "pass",
    )?;
    assert_eq!(resp.status(), 400);
    assert_eq!(utils::error_code(&resp), Some("invalid-destination"));
    Ok(())
}

/// Outside Windows a colon is a valid file name character and must keep work.
#[cfg(not(windows))]
#[rstest]
fn colon_is_allowed_in_unix_file_names(server: TestServer) -> Result<(), Error> {
    let path = server.path().join("colon:name.txt");
    std::fs::write(&path, b"colon-ok")?;
    let url = format!("{}colon:name.txt", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes()?.as_ref(), b"colon-ok");
    Ok(())
}

/// A real Windows file name containing `~` is not a short-name alias and must
/// remain accessible, including newly uploaded names.
#[cfg(windows)]
#[rstest]
fn windows_tilde_file_names_are_allowed(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let path = server.path().join("backup~1.txt");
    std::fs::write(&path, b"tilde-ok")?;
    let url = format!("{}backup~1.txt", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes()?.as_ref(), b"tilde-ok");

    let url = format!("{}new~file.txt", server.url());
    let resp = fetch!(b"PUT", &url).body(&b"new-tilde"[..]).send()?;
    assert_eq!(resp.status(), 201);
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes()?.as_ref(), b"new-tilde");
    Ok(())
}

#[rstest]
fn auth_anonymous_no_precedence(
    #[with(&["--auth", "user:pass@/:rw", "-a", "@/dir1", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}dir1/test.txt", server.url());
    let resp = fetch!(b"PUT", &url).body(b"abc".to_vec()).send()?;
    assert_eq!(resp.status(), 401);

    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body(b"abc".to_vec()), "user", "pass")?;
    assert_eq!(resp.status(), 204);

    Ok(())
}

fn generate_token(server: &TestServer) -> Result<String, Error> {
    let url = format!("{}index.html?tokengen", server.url());
    Ok(fetch!(b"GET", &url)
        .basic_auth("user", Some("pass"))
        .send()?
        .text()?)
}

#[rstest]
fn token_auth(#[with(&["-a", "user:pass@/"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 401);
    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 401);
    let token = generate_token(&server)?;
    let url = format!("{}index.html?token={token}", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    let content_length = resp.headers().get("content-length").cloned();
    assert!(content_length.is_some());
    assert_eq!(resp.text()?, "This is index.html");
    let head = fetch!(b"HEAD", &url).send()?;
    assert_eq!(head.status(), 200);
    assert_eq!(
        head.headers().get("content-length"),
        content_length.as_ref()
    );
    Ok(())
}

#[rstest]
fn token_auth_zip_dir(
    #[with(&["-A", "-a", "user:pass@/"])] server: TestServer,
) -> Result<(), Error> {
    let url = server.url();
    let token = fetch!(b"GET", &format!("{url}?tokengen"))
        .basic_auth("user", Some("pass"))
        .send()?
        .text()?;
    let resp = fetch!(b"GET", &format!("{url}?token={token}&zip")).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/zip"
    );
    let entries = utils::read_zip_entries(&resp.bytes()?)?;
    assert_eq!(
        entries.get("index.html").map(Vec::as_slice),
        Some(b"This is index.html".as_slice())
    );
    assert!(entries.contains_key("test.txt"));
    Ok(())
}

#[rstest]
fn token_auth_ignores_webdav_if_header(
    #[with(&["-a", "user:pass@/"])] server: TestServer,
) -> Result<(), Error> {
    let token = generate_token(&server)?;
    let url = format!("{}index.html?token={token}", server.url());

    let resp = fetch!(b"GET", &url).header("If", "([\"stale\"])").send()?;
    assert_eq!(resp.status(), 200);

    // Tagged conditions must not probe resources outside the token's scope.
    let resp = fetch!(b"GET", &url)
        .header("If", "</test.html> ([\"stale\"])")
        .send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn token_auth_with_configured_secret(
    #[with(&["-a", "user:pass@/", "--set", "tokengen-secret=test-secret"])] server: TestServer,
) -> Result<(), Error> {
    let token = generate_token(&server)?;
    let url = format!("{}index.html?token={token}", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn token_auth_expiration(
    #[with(&["-a", "user:pass@/", "--set", "token-expiration=1ms"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html?tokengen", server.url());
    let token = fetch!(b"GET", &url)
        .basic_auth("user", Some("pass"))
        .send()?
        .text()?;
    std::thread::sleep(std::time::Duration::from_millis(20));
    let url = format!("{}index.html?token={token}", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 401);
    Ok(())
}

#[rstest]
fn token_auth_cannot_renew(
    #[with(&["-a", "user:pass@/"])] server: TestServer,
) -> Result<(), Error> {
    // A share token must not be able to mint another token, otherwise a
    // short-lived link could be renewed forever.
    let token = generate_token(&server)?;

    // The token is still accepted for a normal request.
    let url = format!("{}index.html?token={token}", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 200);

    // But it must not be able to renew itself.
    let url = format!("{}index.html?token={token}&tokengen", server.url());
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 401);

    Ok(())
}

#[rstest]
fn token_auth_only_generates_for_get_and_head(
    #[with(&["-a", "user:pass@/:rw"])] server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html?tokengen", server.url());

    let resp = fetch!(b"OPTIONS", &url)
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 401);

    let resp = fetch!(b"POST", &url)
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 401);

    let resp = fetch!(b"GET", &url)
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert!(!resp.text()?.is_empty());
    Ok(())
}

#[rstest]
fn auth_digest_malformed_header(
    #[with(&["--auth", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    for authorization in [
        "Digest a=\"",
        "Digest a==,",
        "Digest a=",
        "Digest =,\"",
        "Digest a=\"b\",",
        "Digest a=\"b\" , c",
    ] {
        let resp = fetch!(b"GET", server.url())
            .header("Authorization", authorization)
            .send()?;
        assert_eq!(resp.status(), 401);
    }

    let url = format!("{}index.html", server.url());
    let resp = fetch!(b"GET", &url)
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn auth_digest_malformed_header_without_auth(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", server.url())
        .header("Authorization", "Digest a=\"")
        .send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn token_auth_rejects(#[with(&["-a", "user:pass@/"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}index.html?tokengen", server.url());

    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 401);

    let resp = fetch!(b"GET", &url)
        .basic_auth("user", Some("wrong"))
        .send()?;
    assert_eq!(resp.status(), 401);

    let resp = fetch!(b"OPTIONS", &url).send()?;
    assert_eq!(resp.status(), 401);

    let resp = fetch!(b"OPTIONS", &url)
        .basic_auth("user", Some("wrong"))
        .send()?;
    assert_eq!(resp.status(), 401);

    let resp = fetch!(b"OPTIONS", &url)
        .basic_auth("no-such-user", Some("wrong"))
        .send()?;
    assert_eq!(resp.status(), 401);

    Ok(())
}

/// Deleting an ancestor recursively must not remove a `:ro` child that a
/// direct request to that child is forbidden to touch.
#[rstest]
#[case("user:pass@/:rw,/dir1:ro", "dir1/test.txt", "", false)]
#[case("user:pass@/:rw,/dir1/sub:ro", "dir1/sub/keep.txt", "dir1", true)]
fn delete_ancestor_denied_with_restricted_descendant(
    #[case] rule: &str,
    #[case] restricted_file: &str,
    #[case] ancestor: &str,
    #[case] nested: bool,
) -> Result<(), Error> {
    let server = server(&["--auth", rule, "-A"]);
    if nested {
        std::fs::create_dir_all(server.path().join("dir1/sub"))?;
        std::fs::write(server.path().join("dir1/sub/keep.txt"), "keep")?;
    }

    let resp = fetch!(b"DELETE", format!("{}{restricted_file}", server.url()))
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("forbidden"));

    let resp = fetch!(b"DELETE", format!("{}{ancestor}", server.url()))
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("readonly-descendant"));
    assert!(server.path().join(restricted_file).exists());
    assert!(server.path().join("test.txt").exists());
    Ok(())
}

#[rstest]
#[case("user:pass@/:rw,/dir1:ro", "", false)]
#[case("user:pass@/:rw,/dir1/sub:ro", "dir1", true)]
fn move_ancestor_denied_with_restricted_descendant(
    #[case] rule: &str,
    #[case] ancestor: &str,
    #[case] nested: bool,
) -> Result<(), Error> {
    let server = server(&["--auth", rule, "-A"]);
    if nested {
        std::fs::create_dir_all(server.path().join("dir1/sub"))?;
        std::fs::write(server.path().join("dir1/sub/keep.txt"), "keep")?;
    }

    let resp = fetch!(b"MOVE", format!("{}{ancestor}", server.url()))
        .basic_auth("user", Some("pass"))
        .header("Destination", format!("{}moved", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("readonly-descendant"));
    let preserved = if nested {
        "dir1/sub/keep.txt"
    } else {
        "dir1/test.txt"
    };
    assert!(server.path().join(preserved).exists());
    Ok(())
}

/// Copying a collection that contains a `:ro` descendant must be refused.
#[rstest]
#[case("user:pass@/:rw,/dir1/test.txt:ro", false)]
#[case("user:pass@/:rw,/dir1/dir2:ro", true)]
fn copy_collection_denied_with_restricted_descendant(
    #[case] rule: &str,
    #[case] nested: bool,
) -> Result<(), Error> {
    let server = server(&["--auth", rule, "-A"]);
    if nested {
        std::fs::create_dir_all(server.path().join("dir1/dir2"))?;
        std::fs::write(server.path().join("dir1/dir2/keep.txt"), "keep")?;
    }
    let resp = fetch!(b"COPY", format!("{}dir1/", server.url()))
        .basic_auth("user", Some("pass"))
        .header("Destination", format!("{}copied", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("forbidden"));
    assert!(!server.path().join("copied").exists());
    Ok(())
}

/// A `MOVE` destination whose subtree contains a `:ro` rule must be refused,
/// whether or not the destination directory already exists and is empty.
#[rstest]
#[case(false, "team")]
#[case(true, "team/shared")]
fn move_destination_denied_with_restricted_descendant(
    #[case] parent_exists: bool,
    #[case] absent_path: &str,
) -> Result<(), Error> {
    let server = server(&["--auth", "user:pass@/:rw,/team/shared:ro", "-A"]);
    std::fs::create_dir_all(server.path().join("stage/shared"))?;
    std::fs::write(server.path().join("stage/shared/planted.txt"), "planted")?;
    if parent_exists {
        std::fs::create_dir_all(server.path().join("team"))?;
    }

    let resp = fetch!(b"MOVE", format!("{}stage", server.url()))
        .basic_auth("user", Some("pass"))
        .header("Destination", format!("{}team", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(utils::error_code(&resp), Some("readonly-descendant"));
    assert!(server.path().join("stage/shared/planted.txt").exists());
    assert!(!server.path().join(absent_path).exists());
    Ok(())
}

/// Moving to a sibling path outside the restricted subtree remains allowed.
#[rstest]
fn move_destination_allowed_without_restricted_descendant(
    #[with(&["--auth", "user:pass@/:rw,/team/shared:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    std::fs::create_dir_all(server.path().join("stage/shared"))?;
    std::fs::write(server.path().join("stage/shared/file.txt"), "ok")?;
    std::fs::create_dir_all(server.path().join("team"))?;

    let resp = fetch!(b"MOVE", format!("{}stage", server.url()))
        .basic_auth("user", Some("pass"))
        .header("Destination", format!("{}team/other", server.url()))
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(server.path().join("team/other/shared/file.txt").exists());
    Ok(())
}

/// Recursive operations stay available when the subtree has no restricted
/// descendant rule.
#[rstest]
fn recursive_ops_allowed_without_restricted_descendant(
    #[with(&["--auth", "user:pass@/:rw,/dir1:ro", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"DELETE", format!("{}dir2", server.url()))
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 204);
    assert!(!server.path().join("dir2").exists());

    let resp = fetch!(b"MOVE", format!("{}dir3", server.url()))
        .basic_auth("user", Some("pass"))
        .header("Destination", format!("{}dir3-moved", server.url()))
        .send()?;
    assert_eq!(resp.status(), 201);
    assert!(!server.path().join("dir3").exists());
    assert!(server.path().join("dir3-moved").exists());
    assert!(server.path().join("dir1/test.txt").exists());
    Ok(())
}
