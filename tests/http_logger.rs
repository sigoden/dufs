mod digest_auth_util;
mod fixtures;
mod utils;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use digest_auth_util::send_with_digest_auth;
use fixtures::{port, tmpdir, wait_for_port, CommandSpawn, Error, Port};

use assert_fs::fixture::{PathChild, TempDir};
use rstest::rstest;
use std::io::Read;
use std::process::{Command, Stdio};

#[rstest]
#[case(&["-a", "user:pass@/:rw", "--log-format", "$remote_user"], false)]
#[case(&["-a", "user:pass@/:rw", "--log-format", "$remote_user"], true)]
fn log_remote_user(
    tmpdir: TempDir,
    port: Port,
    #[case] args: &[&str],
    #[case] is_basic: bool,
) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args(args)
        .stdout(Stdio::piped())
        .spawn_locked()?;

    wait_for_port(&port);

    let stdout = child.stdout.as_mut().expect("Failed to get stdout");

    let req_builder = fetch!(b"GET", &format!("http://localhost:{port}"));

    let resp = if is_basic {
        req_builder.basic_auth("user", Some("pass")).send()?
    } else {
        send_with_digest_auth(req_builder, "user", "pass")?
    };

    assert_eq!(resp.status(), 200);

    let mut buf = [0; 2048];
    let buf_len = stdout.read(&mut buf)?;
    let output = std::str::from_utf8(&buf[0..buf_len])?;

    assert!(output.lines().last().unwrap().ends_with("user"));

    child.kill()?;
    Ok(())
}

#[rstest]
fn log_remote_user_escapes_control_chars(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args(["-a", "user:pass@/:rw", "--log-format", "$remote_user"])
        .stdout(Stdio::piped())
        .spawn_locked()?;

    wait_for_port(&port);

    let stdout = child.stdout.as_mut().expect("Failed to get stdout");

    let username = "nobody\n10.13.37.1 admin \"DELETE /private/secret.txt\" 204\nx";
    let credentials = STANDARD.encode(format!("{username}:pw"));
    let resp = fetch!(b"GET", &format!("http://localhost:{port}"))
        .header("Authorization", format!("Basic {credentials}"))
        .send()?;
    assert_eq!(resp.status(), 401);

    let mut buf = [0; 2048];
    let buf_len = stdout.read(&mut buf)?;
    let output = std::str::from_utf8(&buf[0..buf_len])?;

    assert!(output
        .lines()
        .last()
        .unwrap()
        .ends_with(r#"nobody\x0a10.13.37.1 admin \"DELETE /private/secret.txt\" 204\x0ax"#));

    child.kill()?;
    Ok(())
}

#[rstest]
#[case(&["--log-format", ""])]
fn no_log(tmpdir: TempDir, port: Port, #[case] args: &[&str]) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args(args)
        .stdout(Stdio::piped())
        .spawn_locked()?;

    wait_for_port(&port);

    let stdout = child.stdout.as_mut().expect("Failed to get stdout");

    let resp = fetch!(b"GET", &format!("http://localhost:{port}")).send()?;
    assert_eq!(resp.status(), 200);

    let mut buf = [0; 2048];
    let buf_len = stdout.read(&mut buf)?;
    let output = std::str::from_utf8(&buf[0..buf_len])?;

    assert_eq!(output.lines().last().unwrap(), "");

    child.kill()?;
    Ok(())
}

#[rstest]
fn log_all_supported_variables_and_lazy_fields(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args([
            "-a",
            "user:pass@/:rw",
            "--log-format",
            "$request_method|$request_uri|$http_user_agent|$remote_user|$log_level",
        ])
        .stdout(Stdio::piped())
        .spawn_locked()?;
    wait_for_port(&port);
    let stdout = child.stdout.as_mut().expect("Failed to get stdout");

    let resp = fetch!(
        b"GET",
        &format!("http://localhost:{port}/dir1/?x=hello%20world")
    )
    .basic_auth("user", Some("pass"))
    .header("User-Agent", "agent/1")
    .send()?;
    assert_eq!(resp.status(), 200);

    let mut buf = [0; 2048];
    let buf_len = stdout.read(&mut buf)?;
    let output = std::str::from_utf8(&buf[0..buf_len])?;
    assert_eq!(
        output.lines().last().unwrap(),
        "GET|/dir1/?x=hello world|agent/1|user|INFO"
    );

    child.kill()?;
    Ok(())
}

#[rstest]
#[case(&[], "")]
#[case(&["--path-prefix", "xyz"], "xyz/")]
fn skip_internal_log(
    tmpdir: TempDir,
    port: Port,
    #[case] extra_args: &[&str],
    #[case] prefix: &str,
) -> Result<(), Error> {
    let log_path = tmpdir.child("access.log").path().display().to_string();
    std::fs::write(tmpdir.child("__dufs_notes.txt").path(), "hello")?;

    let mut args = vec![
        "--log-format",
        "$request_method|$request_uri|$status",
        "--log-file",
        &log_path,
        "--set",
        "skip-internal-log=true",
    ];
    args.extend_from_slice(extra_args);

    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args(&args)
        .spawn_locked()?;

    wait_for_port(&port);

    let base = format!("http://localhost:{port}/{prefix}");
    let version = env!("CARGO_PKG_VERSION");

    assert_eq!(
        fetch!(b"GET", &format!("{base}__dufs__/health"))
            .send()?
            .status(),
        200
    );
    assert_eq!(
        fetch!(b"HEAD", &format!("{base}__dufs__/health"))
            .send()?
            .status(),
        200
    );
    assert_eq!(
        fetch!(b"GET", &format!("{base}__dufs_v{version}__/index.css"))
            .send()?
            .status(),
        200
    );
    assert_eq!(
        fetch!(b"GET", &format!("{base}__dufs_notes.txt"))
            .send()?
            .status(),
        200
    );
    assert_eq!(fetch!(b"GET", &base).send()?.status(), 200);

    let resp = fetch!(b"POST", &format!("{base}__dufs__/health")).send()?;
    assert!(!resp.status().is_success());

    let content = std::fs::read_to_string(&log_path)?;
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 3, "unexpected log lines: {content}");
    assert!(lines.contains(&format!("GET|/{prefix}__dufs_notes.txt|200").as_str()));
    assert!(lines.contains(&format!("GET|/{prefix}|200").as_str()));
    assert!(lines
        .iter()
        .any(|line| line.starts_with(&format!("POST|/{prefix}__dufs__/health|"))));

    child.kill()?;
    Ok(())
}

#[rstest]
fn default_logs_internal_requests(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let log_path = tmpdir.child("access.log").path().display().to_string();

    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args([
            "--log-format",
            "$request_method|$request_uri|$status",
            "--log-file",
            &log_path,
        ])
        .spawn_locked()?;

    wait_for_port(&port);

    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        fetch!(b"GET", &format!("http://localhost:{port}/__dufs__/health"))
            .send()?
            .status(),
        200
    );
    assert_eq!(
        fetch!(
            b"GET",
            &format!("http://localhost:{port}/__dufs_v{version}__/index.css")
        )
        .send()?
        .status(),
        200
    );

    let content = std::fs::read_to_string(&log_path)?;
    assert!(content
        .lines()
        .any(|line| line == "GET|/__dufs__/health|200"));
    assert!(content
        .lines()
        .any(|line| line == format!("GET|/__dufs_v{version}__/index.css|200")));

    child.kill()?;
    Ok(())
}
