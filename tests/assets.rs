mod fixtures;
mod utils;

use assert_fs::fixture::TempDir;
use fixtures::{
    port, server, tmpdir, wait_for_port, CommandSpawn, Error, Port, TestServer, DIR_ASSETS,
};
use rstest::rstest;
use std::process::{Command, Stdio};

fn spawn_with_assets(
    tmpdir: &TempDir,
    port: &Port,
    extra_args: &[&str],
    cwd: Option<&std::path::Path>,
) -> Result<std::process::Child, Error> {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!());
    command
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .arg("--assets")
        .arg(tmpdir.join(DIR_ASSETS))
        .args(extra_args)
        .stdout(Stdio::piped());
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let child = command.spawn_locked()?;
    wait_for_port(port);
    Ok(child)
}

#[rstest]
#[case("")]
#[case("xyz/")]
fn assets(#[case] prefix: &str) -> Result<(), Error> {
    let args: &[&str] = if prefix.is_empty() {
        &[]
    } else {
        &["--path-prefix", "xyz"]
    };
    let server = server(args);
    let ver = env!("CARGO_PKG_VERSION");
    let resp = reqwest::blocking::get(format!("{}{prefix}", server.url()))?;
    let index_js = format!("/{prefix}__dufs_v{ver}__/index.js");
    let index_css = format!("/{prefix}__dufs_v{ver}__/index.css");
    let favicon_ico = format!("/{prefix}__dufs_v{ver}__/favicon.ico");
    let text = resp.text()?;
    assert!(text.contains(&format!(r#"href="{index_css}""#)));
    assert!(text.contains(&format!(r#"href="{favicon_ico}""#)));
    assert!(text.contains(&format!(r#"src="{index_js}""#)));
    Ok(())
}

#[rstest]
#[case("", "index.js", "application/javascript; charset=UTF-8")]
#[case("", "index.css", "text/css; charset=UTF-8")]
#[case("", "favicon.ico", "image/x-icon")]
#[case("xyz/", "index.js", "application/javascript; charset=UTF-8")]
fn asset(
    #[case] prefix: &str,
    #[case] name: &str,
    #[case] content_type: &str,
) -> Result<(), Error> {
    let args: &[&str] = if prefix.is_empty() {
        &[]
    } else {
        &["--path-prefix", "xyz"]
    };
    let server = server(args);
    let url = format!(
        "{}{prefix}__dufs_v{}__/{name}",
        server.url(),
        env!("CARGO_PKG_VERSION")
    );
    let resp = reqwest::blocking::get(url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-type").unwrap(), content_type);
    Ok(())
}

#[rstest]
#[case("index.js", "application/javascript; charset=UTF-8")]
#[case("index.css", "text/css; charset=UTF-8")]
#[case("favicon.ico", "image/x-icon")]
fn head_asset(#[case] name: &str, #[case] content_type: &str) -> Result<(), Error> {
    let server = server(&[] as &[&str]);
    let url = format!(
        "{}__dufs_v{}__/{name}",
        server.url(),
        env!("CARGO_PKG_VERSION")
    );
    let len = reqwest::blocking::get(&url)?.bytes()?.len();
    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-type").unwrap(), content_type);
    assert_eq!(
        resp.headers()
            .get("content-length")
            .unwrap()
            .to_str()?
            .parse::<usize>()?,
        len
    );
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn head_asset_missing(server: TestServer) -> Result<(), Error> {
    let url = format!(
        "{}__dufs_v{}__/not-found.js",
        server.url(),
        env!("CARGO_PKG_VERSION")
    );
    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn head_asset_override(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    std::fs::write(
        tmpdir.join(format!("{}index.js", DIR_ASSETS)),
        "console.log(1)",
    )?;

    let mut child = spawn_with_assets(&tmpdir, &port, &[], None)?;

    let url = format!(
        "http://localhost:{port}/__dufs_v{}__/index.js",
        env!("CARGO_PKG_VERSION")
    );
    let resp = fetch!(b"HEAD", &url).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-length").unwrap(), "14");
    assert_eq!(resp.text()?, "");

    child.kill()?;
    Ok(())
}

#[rstest]
fn assets_override(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = spawn_with_assets(&tmpdir, &port, &[], None)?;

    let url = format!("http://localhost:{port}");
    let resp = reqwest::blocking::get(&url)?;
    assert!(resp.text()?.starts_with(&format!(
        "/__dufs_v{}__/index.js;<template id=\"index-data\">",
        env!("CARGO_PKG_VERSION")
    )));
    let resp = reqwest::blocking::get(&url)?;
    assert_resp_paths!(resp);

    child.kill()?;
    Ok(())
}

#[rstest]
fn assets_override_not_found_page(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let not_found_html = "<html><body>custom 404 page</body></html>";
    std::fs::write(
        tmpdir.join(format!("{}404.html", DIR_ASSETS)),
        not_found_html,
    )?;

    let mut child = spawn_with_assets(&tmpdir, &port, &[], None)?;

    let url = format!("http://localhost:{port}/missing-path");
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.text()?, not_found_html);

    let url = format!("http://localhost:{port}/missing-path?noscript");
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.text()?, "Not Found");

    child.kill()?;
    Ok(())
}

#[rstest]
fn assets_override_not_found_page_with_prefix(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let ver = env!("CARGO_PKG_VERSION");
    std::fs::write(
        tmpdir.join(format!("{}404.html", DIR_ASSETS)),
        r#"<link href="__ASSETS_PREFIX__logo.svg"><a href="__PATH_PREFIX__">home</a>"#,
    )?;

    let mut child = spawn_with_assets(&tmpdir, &port, &["--path-prefix", "xyz"], None)?;

    let url = format!("http://localhost:{port}/xyz/missing-path");
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 404);
    assert_eq!(
        resp.text()?,
        format!(r#"<link href="/xyz/__dufs_v{ver}__/logo.svg"><a href="/xyz/">home</a>"#)
    );

    child.kill()?;
    Ok(())
}

#[cfg(windows)]
#[rstest]
fn asset_drive_relative_path_is_not_served(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    use std::path::Component;

    let ver = env!("CARGO_PKG_VERSION");

    // Run the server from a directory whose drive-relative form resolves to a
    // canary that is outside both the assets directory and the served root.
    let cwd = assert_fs::TempDir::new()?;
    std::fs::write(cwd.join("canary.txt"), "canary-secret")?;

    let mut child = spawn_with_assets(&tmpdir, &port, &[], Some(cwd.path()))?;

    let drive = match cwd.path().components().next() {
        Some(Component::Prefix(prefix)) => prefix.as_os_str().to_string_lossy().into_owned(),
        // No Prefix component (for example a relative path); the drive-relative
        // form does not apply.
        _ => {
            child.kill()?;
            return Ok(());
        }
    };

    let url = format!("http://localhost:{port}/__dufs_v{ver}__/{drive}canary.txt");
    let resp = reqwest::blocking::get(&url)?;
    // Rejected as invalid path syntax, and never the canary that lives outside
    // the assets directory.
    assert_eq!(resp.status(), 400);
    assert_ne!(resp.text()?, "canary-secret");

    child.kill()?;
    Ok(())
}

#[rstest]
fn assets_override_template_placeholders_and_dynamic_data(
    tmpdir: TempDir,
    port: Port,
) -> Result<(), Error> {
    let ver = env!("CARGO_PKG_VERSION");
    let index = concat!(
        "<link href=\"__ASSETS_PREFIX__a.css\">",
        "<a href=\"__PATH_PREFIX__\">__PATH_PREFIX__</a>",
        "<template id=\"index-data\">__INDEX_DATA__</template>",
        "<img src=\"__ASSETS_PREFIX__b.png\">"
    );
    std::fs::write(tmpdir.join(format!("{}index.html", DIR_ASSETS)), index)?;
    let mut child = spawn_with_assets(&tmpdir, &port, &["--path-prefix", "xyz"], None)?;

    let base = format!("http://localhost:{port}/xyz");
    let prefix = format!("/xyz/__dufs_v{ver}__/");
    let resp = reqwest::blocking::get(format!("{base}/"))?;
    assert_eq!(resp.status(), 200);
    let root_text = resp.text()?;
    assert!(root_text.starts_with(&format!(
        "<link href=\"{prefix}a.css\"><a href=\"/xyz/\">/xyz/</a><template id=\"index-data\">"
    )));
    assert!(root_text.ends_with(&format!("</template><img src=\"{prefix}b.png\">")));
    let root_json = utils::retrieve_json(&root_text).unwrap();
    assert_eq!(root_json["href"], "/");
    assert!(root_json["paths"].as_array().is_some());

    let resp = reqwest::blocking::get(format!("{base}/dir1/"))?;
    assert_eq!(resp.status(), 200);
    let dir_text = resp.text()?;
    let dir_json = utils::retrieve_json(&dir_text).unwrap();
    assert_eq!(dir_json["href"], "/dir1");
    assert_ne!(root_json, dir_json);

    child.kill()?;
    Ok(())
}
