//! Run file server with different args

mod fixtures;
mod utils;

use assert_fs::fixture::TempDir;
use fixtures::{port, tmpdir, wait_for_port, CommandSpawn, Error, Port};
use rstest::rstest;
use std::process::{Command, Stdio};

#[rstest]
#[case("index.html")]
fn single_file(tmpdir: TempDir, port: Port, #[case] file: &str) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path().join(file))
        .arg("-p")
        .arg(port.to_string())
        .stdout(Stdio::piped())
        .spawn_locked()?;

    wait_for_port(&port);

    let resp = reqwest::blocking::get(format!("http://localhost:{port}"))?;
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("http://localhost:{port}/"))?;
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("http://localhost:{port}/index.html"))?;
    assert_eq!(resp.text()?, "This is index.html");

    child.kill()?;
    Ok(())
}

#[rstest]
fn single_file_requires_file_permission(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path().join("index.html"))
        .arg("-p")
        .arg(port.to_string())
        .arg("--auth")
        .arg("user:pass@/other:ro")
        .stdout(Stdio::piped())
        .spawn_locked()?;

    wait_for_port(&port);

    let client = reqwest::blocking::Client::new();
    let resp = client
        .get(format!("http://localhost:{port}/"))
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = client
        .get(format!("http://localhost:{port}/index.html"))
        .basic_auth("user", Some("pass"))
        .send()?;
    assert_eq!(resp.status(), 403);

    child.kill()?;
    Ok(())
}

#[rstest]
fn single_file_rejects_index_only_file_rule(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path().join("index.html"))
        .arg("-p")
        .arg(port.to_string())
        .arg("--auth")
        .arg("user:pass@/index.html/child:ro")
        .stdout(Stdio::piped())
        .spawn_locked()?;

    wait_for_port(&port);

    let client = reqwest::blocking::Client::new();
    for path in ["/", "/index.html"] {
        let resp = client
            .get(format!("http://localhost:{port}{path}"))
            .basic_auth("user", Some("pass"))
            .send()?;
        assert_eq!(resp.status(), 403, "GET {path}");
    }

    child.kill()?;
    Ok(())
}

#[rstest]
#[case("index.html")]
fn path_prefix_single_file(tmpdir: TempDir, port: Port, #[case] file: &str) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path().join(file))
        .arg("-p")
        .arg(port.to_string())
        .arg("--path-prefix")
        .arg("xyz")
        .stdout(Stdio::piped())
        .spawn_locked()?;

    wait_for_port(&port);

    let resp = reqwest::blocking::get(format!("http://localhost:{port}/xyz"))?;
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("http://localhost:{port}/xyz/"))?;
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("http://localhost:{port}/xyz/index.html"))?;
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("http://localhost:{port}"))?;
    assert_eq!(resp.status(), 400);

    child.kill()?;
    Ok(())
}
