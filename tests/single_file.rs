//! Run file server with different args

mod fixtures;

use assert_fs::fixture::TempDir;
use fixtures::{port, tmpdir, wait_for_port, CommandSpawn, Error, Port};
use rstest::rstest;
use std::process::{Child, Command, Stdio};

fn spawn_single_file(
    tmpdir: &TempDir,
    port: &Port,
    file: &str,
    args: &[&str],
) -> Result<Child, Error> {
    let child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path().join(file))
        .arg("-p")
        .arg(port.to_string())
        .args(args)
        .stdout(Stdio::piped())
        .spawn_locked()?;
    wait_for_port(port);
    Ok(child)
}

#[rstest]
fn single_file(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = spawn_single_file(&tmpdir, &port, "index.html", &[])?;

    for path in ["", "/", "/index.html"] {
        let resp = reqwest::blocking::get(format!("http://localhost:{port}{path}"))?;
        assert_eq!(resp.text()?, "This is index.html");
    }

    child.kill()?;
    Ok(())
}

#[rstest]
#[case("user:pass@/other:ro")]
#[case("user:pass@/index.html/child:ro")]
fn single_file_denied_by_auth_rule(
    tmpdir: TempDir,
    port: Port,
    #[case] rule: &str,
) -> Result<(), Error> {
    let mut child = spawn_single_file(&tmpdir, &port, "index.html", &["--auth", rule])?;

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
fn path_prefix_single_file(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = spawn_single_file(&tmpdir, &port, "index.html", &["--path-prefix", "xyz"])?;

    for path in ["/xyz", "/xyz/", "/xyz/index.html"] {
        let resp = reqwest::blocking::get(format!("http://localhost:{port}{path}"))?;
        assert_eq!(resp.text()?, "This is index.html");
    }
    let resp = reqwest::blocking::get(format!("http://localhost:{port}"))?;
    assert_eq!(resp.status(), 400);

    child.kill()?;
    Ok(())
}
