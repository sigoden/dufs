//! Run cli with different args, not starting a server

mod fixtures;

use assert_cmd::prelude::*;
use clap::ValueEnum;
use clap_complete::Shell;
use fixtures::Error;
use std::process::Command;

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
    // let shell_enums = EnumValueParser::<Shell>::new();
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
