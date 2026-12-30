mod fixtures;
mod utils;

use fixtures::{port, server, with_spawn_lock, Error, TestServer};
use predicates::str::contains;
use reqwest::blocking::ClientBuilder;
use rstest::rstest;
use std::io::Read;
use std::time::Duration;

/// Can start the server with TLS and receive encrypted responses.
#[rstest]
#[case(server(&[
        "--tls-cert", "tests/data/cert.pem",
        "--tls-key", "tests/data/key_pkcs8.pem",
]))]
#[case(server(&[
        "--tls-cert", "tests/data/cert.pem",
        "--tls-key", "tests/data/key_pkcs1.pem",
]))]
#[case(server(&[
        "--tls-cert", "tests/data/cert_ecdsa.pem",
        "--tls-key", "tests/data/key_ecdsa.pem",
]))]
fn tls_works(#[case] server: TestServer) -> Result<(), Error> {
    let client = ClientBuilder::new()
        .tls_danger_accept_invalid_certs(true)
        .build()?;
    let resp = client.get(server.url()).send()?.error_for_status()?;
    assert_resp_paths!(resp);
    Ok(())
}

/// Stalled TLS handshakes are closed by the configured timeout.
#[rstest]
fn tls_handshake_timeout(
    #[with(&[
        "--tls-cert",
        "tests/data/cert.pem",
        "--tls-key",
        "tests/data/key_pkcs8.pem",
        "--set",
        "tls-handshake-timeout=100ms",
    ])]
    server: TestServer,
) -> Result<(), Error> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", server.port()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = [0u8; 1];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
            ) => {}
        other => panic!("expected server to close stalled TLS handshake, got {other:?}"),
    }
    Ok(())
}

/// Wrong paths for cert/key throw errors.
#[rstest]
#[case("wrong", "tests/data/key.pem", "Failed to load cert file at `wrong`")]
#[case("tests/data/cert.pem", "wrong", "Failed to load key file at `wrong`")]
fn wrong_tls_path(
    #[case] cert: &str,
    #[case] key: &str,
    #[case] expected: &str,
) -> Result<(), Error> {
    // Hold the port reservation until the child process has run: dufs binds
    // before it loads the cert, so the port must not be handed to another test.
    let port = port();
    with_spawn_lock(|| {
        assert_cmd::cargo::cargo_bin_cmd!()
            .args([
                "--tls-cert",
                cert,
                "--tls-key",
                key,
                "--port",
                &port.to_string(),
            ])
            .assert()
            .failure()
            .stderr(contains(expected));
    });

    Ok(())
}
