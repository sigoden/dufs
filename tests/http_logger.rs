mod digest_auth_util;
mod fixtures;
mod utils;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use digest_auth_util::send_with_digest_auth;
use fixtures::{port, tmpdir, wait_for_port, CommandSpawn, Error, Port};

use assert_fs::fixture::{PathChild, TempDir};
use rstest::rstest;
use std::io::{Read, Write as _};
use std::process::{Child, Command, Stdio};

fn spawn_with_stdout(
    tmpdir: &TempDir,
    port: &Port,
    args: &[&str],
    stdout: Stdio,
) -> Result<Child, Error> {
    let child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args(args)
        .stdout(stdout)
        .spawn_locked()?;
    wait_for_port(port);
    Ok(child)
}

/// Server whose logs are read from stdout; only use when the test actually
/// drains stdout, otherwise an unread pipe could fill up and hang the server.
fn spawn_server_with_stdout(tmpdir: &TempDir, port: &Port, args: &[&str]) -> Result<Child, Error> {
    spawn_with_stdout(tmpdir, port, args, Stdio::piped())
}

/// Server used with `--log-file` or when stdout is not inspected.
fn spawn_server(tmpdir: &TempDir, port: &Port, args: &[&str]) -> Result<Child, Error> {
    spawn_with_stdout(tmpdir, port, args, Stdio::null())
}

fn last_stdout_line(child: &mut Child) -> Result<String, Error> {
    let stdout = child.stdout.as_mut().expect("Failed to get stdout");
    let mut buf = [0; 2048];
    let buf_len = stdout.read(&mut buf)?;
    let output = std::str::from_utf8(&buf[0..buf_len])?;
    Ok(output.lines().last().unwrap().to_owned())
}

#[rstest]
#[case(false)]
#[case(true)]
fn log_remote_user(tmpdir: TempDir, port: Port, #[case] is_basic: bool) -> Result<(), Error> {
    let mut child = spawn_server_with_stdout(
        &tmpdir,
        &port,
        &["-a", "user:pass@/:rw", "--log-format", "$remote_user"],
    )?;

    let req_builder = fetch!(b"GET", &format!("http://localhost:{port}"));

    let resp = if is_basic {
        req_builder.basic_auth("user", Some("pass")).send()?
    } else {
        send_with_digest_auth(req_builder, "user", "pass")?
    };

    assert_eq!(resp.status(), 200);
    assert!(last_stdout_line(&mut child)?.ends_with("user"));

    child.kill()?;
    Ok(())
}

#[rstest]
fn log_remote_user_escapes_control_chars(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = spawn_server_with_stdout(
        &tmpdir,
        &port,
        &["-a", "user:pass@/:rw", "--log-format", "$remote_user"],
    )?;

    let username = "nobody\n10.13.37.1 admin \"DELETE /private/secret.txt\" 204\nx";
    let credentials = STANDARD.encode(format!("{username}:pw"));
    let resp = fetch!(b"GET", &format!("http://localhost:{port}"))
        .header("Authorization", format!("Basic {credentials}"))
        .send()?;
    assert_eq!(resp.status(), 401);

    assert!(last_stdout_line(&mut child)?
        .ends_with(r#"nobody\x0a10.13.37.1 admin \"DELETE /private/secret.txt\" 204\x0ax"#));

    child.kill()?;
    Ok(())
}

#[rstest]
fn no_log(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = spawn_server_with_stdout(&tmpdir, &port, &["--log-format", ""])?;

    let resp = fetch!(b"GET", &format!("http://localhost:{port}")).send()?;
    assert_eq!(resp.status(), 200);

    assert_eq!(last_stdout_line(&mut child)?, "");

    child.kill()?;
    Ok(())
}

#[rstest]
fn log_all_supported_variables_and_lazy_fields(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = spawn_server_with_stdout(
        &tmpdir,
        &port,
        &[
            "-a",
            "user:pass@/:rw",
            "--log-format",
            "$request_method|$request_uri|$http_user_agent|$remote_user|$log_level",
        ],
    )?;

    let resp = fetch!(
        b"GET",
        &format!("http://localhost:{port}/dir1/?x=hello%20world")
    )
    .basic_auth("user", Some("pass"))
    .header("User-Agent", "agent/1")
    .send()?;
    assert_eq!(resp.status(), 200);

    assert_eq!(
        last_stdout_line(&mut child)?,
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

    let mut child = spawn_server(&tmpdir, &port, &args)?;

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

    let mut child = spawn_server(
        &tmpdir,
        &port,
        &[
            "--log-format",
            "$request_method|$request_uri|$status",
            "--log-file",
            &log_path,
        ],
    )?;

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

#[rstest]
fn log_level_error_and_time_variables(tmpdir: TempDir, port: Port) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args([
            "-A",
            "--log-format",
            "$log_level|$request_method|$status|$msec|$time_iso8601",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_locked()?;
    wait_for_port(&port);

    assert_eq!(
        fetch!(b"GET", &format!("http://localhost:{port}/test.txt"))
            .send()?
            .status(),
        200
    );

    // PUT to a path whose parent is a file triggers a 500 with an error log.
    let mut stream = std::net::TcpStream::connect(format!("127.0.0.1:{port}"))?;
    stream.write_all(
        format!(
            "PUT /test.txt/denied.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 1\r\n\r\nx"
        )
        .as_bytes(),
    )?;
    let (status, _) = utils::read_http_response_head(&mut std::io::BufReader::new(stream))?;
    assert_eq!(status, 500);

    child.kill()?;
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    let info = stdout
        .lines()
        .find(|line| line.starts_with("INFO|GET|200|"))
        .expect("missing INFO log on stdout");
    let error = stderr
        .lines()
        .find(|line| line.starts_with("ERROR|PUT|500|"))
        .expect("missing ERROR log on stderr");

    let msec = regex::Regex::new(r"^\d+\.\d{3}$")?;
    let iso8601 = regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$")?;
    for line in [info, error] {
        let parts: Vec<&str> = line.split('|').collect();
        assert_eq!(parts.len(), 5, "unexpected log line: {line}");
        assert!(msec.is_match(parts[3]), "bad $msec: {line}");
        let timestamp = parts[4].split_whitespace().next().unwrap_or_default();
        assert!(iso8601.is_match(timestamp), "bad $time_iso8601: {line}");
    }
    Ok(())
}
