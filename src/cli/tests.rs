use super::*;

use assert_fs::prelude::*;

#[test]
fn test_default() {
    let cli = build_cli();
    let matches = cli.try_get_matches_from(vec![""]).unwrap();
    let args = Args::parse(matches).unwrap();
    let cwd = Args::sanitize_path(std::env::current_dir().unwrap()).unwrap();
    assert_eq!(args.serve_path, cwd);
    assert_eq!(args.port, default_port());
    assert_eq!(args.addrs, default_addrs());
    assert_eq!(args.set.search_max_results, 0);
    assert_eq!(args.set.search_max_entries, 0);
    assert_eq!(args.set.search_timeout, Duration::ZERO);
    assert_eq!(args.set.max_connections, DEFAULT_MAX_CONNECTIONS);
    assert_eq!(args.set.header_read_timeout, DEFAULT_HEADER_READ_TIMEOUT);
    assert_eq!(
        args.set.tls_handshake_timeout,
        DEFAULT_TLS_HANDSHAKE_TIMEOUT
    );
}

#[test]
fn test_args_from_cli1() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec![
            "",
            "--hidden",
            "tmp,*.log,*.lock",
            &tmpdir.to_string_lossy(),
        ])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.serve_path, Args::sanitize_path(&tmpdir).unwrap());
    assert_eq!(args.hidden, ["tmp", "*.log", "*.lock"]);
}

#[test]
fn test_args_from_cli2() {
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec![
            "", "--hidden", "tmp", "--hidden", "*.log", "--hidden", "*.lock",
        ])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.hidden, ["tmp", "*.log", "*.lock"]);
}

#[test]
fn test_args_from_empty_config_file() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file.write_str("").unwrap();

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    let cwd = Args::sanitize_path(std::env::current_dir().unwrap()).unwrap();
    assert_eq!(args.serve_path, cwd);
    assert_eq!(args.port, default_port());
    assert_eq!(args.addrs, default_addrs());
}

#[test]
fn test_args_from_config_file1() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    let contents = format!(
        r#"
serve-path: {}
bind: 0.0.0.0
port: 3000
allow-upload: true
hidden: tmp,*.log,*.lock
"#,
        tmpdir.display()
    );
    config_file.write_str(&contents).unwrap();

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.serve_path, Args::sanitize_path(&tmpdir).unwrap());
    assert_eq!(
        args.addrs,
        vec![BindAddr::IpAddr("0.0.0.0".parse().unwrap())]
    );
    assert_eq!(args.hidden, ["tmp", "*.log", "*.lock"]);
    assert_eq!(args.port, 3000);
    assert!(args.allow_upload);
}

#[test]
fn test_args_from_config_file2() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    let contents = r#"
bind:
  - 127.0.0.1
  - 192.168.8.10
hidden:
  - tmp
  - '*.log'
  - '*.lock'
"#;
    config_file.write_str(contents).unwrap();

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(
        args.addrs,
        vec![
            BindAddr::IpAddr("127.0.0.1".parse().unwrap()),
            BindAddr::IpAddr("192.168.8.10".parse().unwrap())
        ]
    );
    assert_eq!(args.hidden, ["tmp", "*.log", "*.lock"]);
}

#[test]
fn test_args_from_config_file_escaped_strings() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    let contents = r#"
bind:
  - "127\x2E0.0.1"
auth:
  - 'admin:it''s@/:rw'
  - "user:a\\b@/"
"#;
    config_file.write_str(contents).unwrap();

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(
        args.addrs,
        vec![BindAddr::IpAddr("127.0.0.1".parse().unwrap())]
    );
    assert!(args.auth.has_users());
}

#[test]
fn test_advanced_settings_from_cli() {
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec![
            "",
            "--set",
            "sort=mtime",
            "--set",
            "order=desc",
            "--set",
            "token-expiration=1d12h",
            "--set",
            "digest-auth-timeout=45m",
            "--set",
            "upload-concurrency=4",
            "--set",
            "edit-max-size=8m",
            "--set",
            "resumable-upload-min-size=1g",
            "--set",
            "search-max-results=1000",
            "--set",
            "search-max-entries=100000",
            "--set",
            "search-timeout=30s",
            "--set",
            "max-connections=2048",
            "--set",
            "header-read-timeout=45s",
            "--set",
            "tls-handshake-timeout=5s",
        ])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.sort, SortBy::Mtime);
    assert_eq!(args.set.order, SortOrder::Desc);
    assert_eq!(args.set.token_expiration, Duration::from_secs(36 * 60 * 60));
    assert_eq!(args.set.digest_auth_timeout, Duration::from_secs(45 * 60));
    assert_eq!(args.set.upload_concurrency, 4);
    assert_eq!(args.set.edit_max_size, 8 * 1024 * 1024);
    assert_eq!(args.set.resumable_upload_min_size, 1024 * 1024 * 1024);
    assert_eq!(args.set.search_max_results, 1000);
    assert_eq!(args.set.search_max_entries, 100000);
    assert_eq!(args.set.search_timeout, Duration::from_secs(30));
    assert_eq!(args.set.max_connections, 2048);
    assert_eq!(args.set.header_read_timeout, Duration::from_secs(45));
    assert_eq!(args.set.tls_handshake_timeout, Duration::from_secs(5));
}

#[test]
fn test_advanced_settings_comma_and_last_wins() {
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec![
            "",
            "--set",
            "sort=size,order=desc",
            "--set",
            "sort=name",
        ])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.sort, SortBy::Name);
    assert_eq!(args.set.order, SortOrder::Desc);
}

#[test]
fn test_advanced_settings_from_config_file() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file
        .write_str(
            r#"
set:
  sort: mtime
  order: desc
  token-expiration: 5m30s
  digest-auth-timeout: 30m
  upload-concurrency: 3
  edit-max-size: 2m
  resumable-upload-min-size: 1024
  search-max-results: 1500
  search-max-entries: 50000
  search-timeout: 10s
  max-connections: 300
  header-read-timeout: 20s
  tls-handshake-timeout: 3s
"#,
        )
        .unwrap();

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.sort, SortBy::Mtime);
    assert_eq!(args.set.order, SortOrder::Desc);
    assert_eq!(args.set.token_expiration, Duration::from_secs(330));
    assert_eq!(args.set.digest_auth_timeout, Duration::from_secs(30 * 60));
    assert_eq!(args.set.upload_concurrency, 3);
    assert_eq!(args.set.edit_max_size, 2 * 1024 * 1024);
    assert_eq!(args.set.resumable_upload_min_size, 1024);
    assert_eq!(args.set.search_max_results, 1500);
    assert_eq!(args.set.search_max_entries, 50000);
    assert_eq!(args.set.search_timeout, Duration::from_secs(10));
    assert_eq!(args.set.max_connections, 300);
    assert_eq!(args.set.header_read_timeout, Duration::from_secs(20));
    assert_eq!(args.set.tls_handshake_timeout, Duration::from_secs(3));
}

#[test]
fn test_advanced_settings_override_config_file() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file
        .write_str(
            r#"
set:
  sort: mtime
  upload-concurrency: 3
  search-max-results: 100
  search-timeout: 5s
  max-connections: 10
  header-read-timeout: 5s
  tls-handshake-timeout: 2s
"#,
        )
        .unwrap();

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec![
            "",
            "-c",
            &config_file.to_string_lossy(),
            "--set",
            "sort=size",
            "--set",
            "upload-concurrency=5",
            "--set",
            "search-max-results=0",
            "--set",
            "search-timeout=0",
            "--set",
            "max-connections=0",
            "--set",
            "header-read-timeout=0",
            "--set",
            "tls-handshake-timeout=0",
        ])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.sort, SortBy::Size);
    assert_eq!(args.set.upload_concurrency, 5);
    assert_eq!(args.set.search_max_results, 0);
    assert_eq!(args.set.search_timeout, Duration::ZERO);
    assert_eq!(args.set.max_connections, 0);
    assert_eq!(args.set.header_read_timeout, Duration::ZERO);
    assert_eq!(args.set.tls_handshake_timeout, Duration::ZERO);
}

#[test]
fn test_advanced_settings_legacy_top_level_keys_rejected() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file
        .write_str(
            r#"
sort: mtime
token-expiration: 1h
tokengen-secret: top-level-secret
nonce-secret: top-level-secret
search-max-results: 100
max-connections: 10
header-read-timeout: 10s
tls-handshake-timeout: 5s
"#,
        )
        .unwrap();
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let err = Args::parse(matches).unwrap_err();
    let message = format!("{err:#}");
    assert!(message.contains("`set:`"), "{message}");
    assert!(message.contains("sort"), "{message}");
    assert!(message.contains("token-expiration"), "{message}");
    assert!(message.contains("tokengen-secret"), "{message}");
    assert!(message.contains("nonce-secret"), "{message}");
    assert!(message.contains("search-max-results"), "{message}");
    assert!(message.contains("max-connections"), "{message}");
    assert!(message.contains("header-read-timeout"), "{message}");
    assert!(message.contains("tls-handshake-timeout"), "{message}");
}

#[test]
fn test_advanced_settings_unknown_key_in_config_rejected() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file
        .write_str(
            r#"
set:
  unknown: 1
"#,
        )
        .unwrap();
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    assert!(Args::parse(matches).is_err());
}

#[test]
fn test_external_symlinks_option() {
    let cli = build_cli();
    let matches = cli.try_get_matches_from(vec!["", "-A"]).unwrap();
    let args = Args::parse(matches).unwrap();
    assert!(!args.external_symlinks);

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "--external-symlinks"])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert!(args.external_symlinks);
}

#[test]
fn test_external_symlinks_config() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file.write_str("external-symlinks: true\n").unwrap();
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert!(args.external_symlinks);

    config_file.write_str("allow-symlink: true\n").unwrap();
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let err = Args::parse(matches).unwrap_err();
    let message = format!("{err:#}");
    assert!(message.contains("external-symlinks"), "{message}");
}

#[test]
fn test_tokengen_secret_from_set() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file
        .write_str("set:\n  tokengen-secret: config-secret\n")
        .unwrap();

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.tokengen_secret.as_deref(), Some("config-secret"));

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec![
            "",
            "-c",
            &config_file.to_string_lossy(),
            "--set",
            "tokengen-secret=cli-secret",
        ])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.tokengen_secret.as_deref(), Some("cli-secret"));

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "--set", "tokengen-secret=cli-secret"])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.tokengen_secret.as_deref(), Some("cli-secret"));

    let cli = build_cli();
    let matches = cli.try_get_matches_from(vec![""]).unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.tokengen_secret, None);
}

#[test]
fn test_tokengen_secret_empty_rejected() {
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "--set", "tokengen-secret="])
        .unwrap();
    assert!(Args::parse(matches).is_err());

    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file
        .write_str("set:\n  tokengen-secret: \"\"\n")
        .unwrap();
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    assert!(Args::parse(matches).is_err());
}

#[test]
fn test_nonce_secret_from_set() {
    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file
        .write_str("set:\n  nonce-secret: config-secret\n")
        .unwrap();

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.nonce_secret.as_deref(), Some("config-secret"));

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec![
            "",
            "-c",
            &config_file.to_string_lossy(),
            "--set",
            "nonce-secret=cli-secret",
        ])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.nonce_secret.as_deref(), Some("cli-secret"));

    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "--set", "nonce-secret=cli-secret"])
        .unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.nonce_secret.as_deref(), Some("cli-secret"));

    let cli = build_cli();
    let matches = cli.try_get_matches_from(vec![""]).unwrap();
    let args = Args::parse(matches).unwrap();
    assert_eq!(args.set.nonce_secret, None);
}

#[test]
fn test_nonce_secret_empty_rejected() {
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "--set", "nonce-secret="])
        .unwrap();
    assert!(Args::parse(matches).is_err());

    let tmpdir = assert_fs::TempDir::new().unwrap();
    let config_file = tmpdir.child("config.yaml");
    config_file
        .write_str("set:\n  nonce-secret: \"\"\n")
        .unwrap();
    let cli = build_cli();
    let matches = cli
        .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
        .unwrap();
    assert!(Args::parse(matches).is_err());
}

#[test]
fn test_advanced_settings_invalid() {
    for setting in [
        "sort=invalid",
        "order=invalid",
        "token-expiration=3",
        "token-expiration=0s",
        "token-expiration=3x",
        "digest-auth-timeout=bad",
        "upload-concurrency=0",
        "edit-max-size=4x",
        "resumable-upload-min-size=-1m",
        "search-max-results=-1",
        "search-max-results=abc",
        "search-max-entries=abc",
        "search-timeout=3",
        "search-timeout=bad",
        "max-connections=abc",
        "max-connections=-1",
        "header-read-timeout=3",
        "header-read-timeout=bad",
        "tls-handshake-timeout=3",
        "tls-handshake-timeout=bad",
        "unknown=value",
        "without-equals",
    ] {
        let cli = build_cli();
        let matches = cli
            .try_get_matches_from(vec!["", "--set", setting])
            .unwrap();
        assert!(
            Args::parse(matches).is_err(),
            "expected `{setting}` to be rejected"
        );
    }
}
