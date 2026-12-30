//! Run cli with different args, not starting a server

use assert_cmd::prelude::*;
use assert_fs::prelude::*;
use clap::ValueEnum;
use clap_complete::Shell;
use std::process::Command;

type Error = Box<dyn std::error::Error>;

#[test]
/// Show help and exit.
fn help_shows() -> Result<(), Error> {
    Command::new(assert_cmd::cargo::cargo_bin!())
        .arg("-h")
        .assert()
        .success();

    Ok(())
}

#[test]
/// Print completions and exit.
fn print_completions() -> Result<(), Error> {
    for shell in Shell::value_variants() {
        Command::new(assert_cmd::cargo::cargo_bin!())
            .arg("--completions")
            .arg(shell.to_string())
            .assert()
            .success();
    }

    Ok(())
}

#[test]
/// Print advanced settings and exit.
fn print_settings_help() -> Result<(), Error> {
    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!())
        .args(["--set", "help"])
        .output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    for key in [
        "sort",
        "order",
        "token-expiration",
        "digest-auth-timeout",
        "upload-concurrency",
        "edit-max-size",
        "resumable-upload-min-size",
        "search-max-results",
        "search-max-entries",
        "search-timeout",
        "max-connections",
        "header-read-timeout",
        "tls-handshake-timeout",
        "skip-internal-log",
    ] {
        assert!(text.contains(key), "missing setting `{key}` in help");
    }
    Ok(())
}

#[test]
/// DUFS_SET is accepted as the environment form of --set.
fn print_settings_help_from_env() -> Result<(), Error> {
    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!())
        .env("DUFS_SET", "help")
        .output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("token-expiration"));
    Ok(())
}

#[test]
fn startup_errors_are_reported() -> Result<(), Error> {
    let tmpdir = assert_fs::TempDir::new()?;
    let bad_config = tmpdir.child("bad.yaml");
    bad_config.write_str("bind: [unclosed\n")?;
    let no_index = tmpdir.child("assets");
    no_index.create_dir_all()?;
    let missing_path = tmpdir.child("does-not-exist");
    let missing_log = tmpdir.child("no-such-dir").child("access.log");

    for (args, expected) in [
        (
            vec!["-c", &missing_path.to_string_lossy()],
            "Failed to read config at",
        ),
        (
            vec!["-c", &bad_config.to_string_lossy()],
            "Failed to load config at",
        ),
        (vec![&missing_path.to_string_lossy()], "doesn't exist"),
        (
            vec![
                &tmpdir.to_string_lossy(),
                "--assets",
                &no_index.to_string_lossy(),
            ],
            "doesn't contains index.html",
        ),
        (vec!["--tls-cert", "tests/data/cert.pem"], "No tls-key set"),
        (
            vec!["--tls-key", "tests/data/key_pkcs8.pem"],
            "No tls-cert set",
        ),
        (
            vec![
                "--tls-cert",
                "tests/data/cert.pem",
                "--tls-key",
                "tests/data/key_ecdsa.pem",
            ],
            "",
        ),
        (
            vec!["--log-file", &missing_log.to_string_lossy()],
            "Failed to init logger, Failed to open the log file at",
        ),
    ] {
        let output = Command::new(assert_cmd::cargo::cargo_bin!())
            .args(&args)
            .output()?;
        assert!(!output.status.success(), "expected failure for {args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !expected.is_empty() {
            assert!(
                stderr.contains(expected),
                "expected `{expected}` in stderr for {args:?}, got: {stderr}"
            );
        }
    }
    Ok(())
}
