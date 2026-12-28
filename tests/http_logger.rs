mod digest_auth_util;
mod fixtures;
mod utils;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use digest_auth_util::send_with_digest_auth;
use fixtures::{port, tmpdir, wait_for_port, CommandSpawn, Error, Port};

use assert_fs::fixture::TempDir;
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
