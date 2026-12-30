mod digest_auth_util;
mod fixtures;
mod utils;

use assert_fs::prelude::*;
use assert_fs::TempDir;
use digest_auth_util::send_with_digest_auth;
use fixtures::{port, tmpdir, wait_for_port, CommandSpawn, Error, Port};
use rstest::rstest;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[rstest]
fn use_config_file(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let config_path = get_config_path().display().to_string();
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args(["--config", &config_path])
        .stdout(Stdio::piped())
        .spawn_locked()?;

    wait_for_port(&port);

    let url = format!("http://localhost:{port}/dufs/index.html");
    let resp = fetch!(b"GET", &url).send()?;
    assert_eq!(resp.status(), 401);

    let url = format!("http://localhost:{port}/dufs/index.html");
    let resp = send_with_digest_auth(fetch!(b"GET", &url), "user", "pass")?;
    assert_eq!(resp.text()?, "This is index.html");

    let url = format!("http://localhost:{port}/dufs?simple");
    let resp = send_with_digest_auth(fetch!(b"GET", &url), "user", "pass")?;
    let text: String = resp.text().unwrap();
    assert!(text.split('\n').any(|c| c == "dir1/"));
    assert!(!text.split('\n').any(|c| c == "dir3/"));
    assert!(!text.split('\n').any(|c| c == "test.txt"));

    let url = format!("http://localhost:{port}/dufs/dir1/upload.txt");
    let resp = send_with_digest_auth(fetch!(b"PUT", &url).body("Hello"), "user", "pass")?;
    assert_eq!(resp.status(), 201);

    child.kill()?;
    Ok(())
}

#[rstest]
fn config_log_format_and_set(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let log_path = tmpdir.child("access.log").path().display().to_string();
    let config_path = tmpdir.child("config.yaml");
    config_path.write_str(&format!(
        "log-format: \"$request_method|$status|$msec\"\nlog-file: '{log_path}'\nset:\n  sort: size\n  order: desc\n"
    ))?;

    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args(["--config", &config_path.to_string_lossy()])
        .stdout(Stdio::null())
        .spawn_locked()?;
    wait_for_port(&port);

    let resp = fetch!(b"GET", &format!("http://localhost:{port}/test.txt")).send()?;
    assert_eq!(resp.status(), 200);

    let log = std::fs::read_to_string(&log_path)?;
    let line = log.lines().next().unwrap_or_default();
    let parts: Vec<&str> = line.split('|').collect();
    assert_eq!(parts.len(), 3, "unexpected log line: {line}");
    assert_eq!(parts[0], "GET");
    assert_eq!(parts[1], "200");
    assert!(regex::Regex::new(r"^\d+\.\d{3}$")?.is_match(parts[2]));

    child.kill()?;
    Ok(())
}

fn get_config_path() -> PathBuf {
    let mut path = std::env::current_dir().expect("Failed to get current directory");
    path.push("tests");
    path.push("data");
    path.push("config.yaml");
    path
}
