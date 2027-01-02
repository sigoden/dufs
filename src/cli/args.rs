use super::*;

#[derive(Debug, Deserialize, SmartDefault, PartialEq)]
#[serde(default)]
#[serde(rename_all = "kebab-case")]
pub struct Args {
    #[serde(default = "default_serve_path")]
    #[default(default_serve_path())]
    pub serve_path: PathBuf,
    #[serde(deserialize_with = "deserialize_bind_addrs")]
    #[serde(rename = "bind")]
    #[serde(default = "default_addrs")]
    #[default(default_addrs())]
    pub addrs: Vec<BindAddr>,
    #[serde(default = "default_port")]
    #[default(default_port())]
    pub port: u16,
    #[serde(skip)]
    pub path_is_file: bool,
    pub path_prefix: String,
    #[serde(skip)]
    pub uri_prefix: String,
    #[serde(deserialize_with = "deserialize_string_or_vec")]
    pub hidden: Vec<String>,
    #[serde(deserialize_with = "deserialize_access_control")]
    pub auth: AccessControl,
    pub allow_all: bool,
    pub allow_upload: bool,
    pub allow_delete: bool,
    pub allow_search: bool,
    pub external_symlinks: bool,
    pub allow_archive: bool,
    pub allow_hash: bool,
    pub render_index: bool,
    pub render_spa: bool,
    pub render_try_index: bool,
    pub enable_cors: bool,
    pub assets: Option<PathBuf>,
    pub error_page: Option<PathBuf>,
    #[serde(deserialize_with = "deserialize_log_http")]
    #[serde(rename = "log-format")]
    pub http_logger: HttpLogger,
    pub log_file: Option<PathBuf>,
    pub compress: Compress,
    #[serde(default)]
    pub set: AdvancedSettings,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

impl Args {
    /// Parse command-line arguments from already-matched CLI values.
    ///
    /// Returns an error for invalid configuration or validation failures; the
    /// caller is responsible for reporting it. CLI syntax errors are handled by
    /// `get_matches`, which exits before this function is called.
    pub fn parse(matches: ArgMatches) -> Result<Args> {
        let mut args = Self::load_config(&matches)?;
        args.apply_cli(&matches)?;
        args.finalize()?;
        Ok(args)
    }

    fn load_config(matches: &ArgMatches) -> Result<Args> {
        let Some(config_path) = matches.get_one::<PathBuf>("config") else {
            return Ok(Self::default());
        };
        let contents = std::fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config at {}", config_path.display()))?;
        let load_context = || format!("Failed to load config at {}", config_path.display());
        let args = serde_saphyr::from_str(&contents).with_context(load_context)?;
        check_legacy_advanced_keys(&contents).with_context(load_context)?;
        check_removed_keys(&contents).with_context(load_context)?;
        Ok(args)
    }

    fn apply_cli(&mut self, matches: &ArgMatches) -> Result<()> {
        if let Some(path) = matches.get_one::<PathBuf>("serve-path") {
            self.serve_path.clone_from(path);
        }
        self.serve_path = Self::sanitize_path(&self.serve_path)?;

        if let Some(port) = matches.get_one::<u16>("port") {
            self.port = *port;
        }

        if let Some(addrs) = matches.get_many::<String>("bind") {
            let addrs: Vec<_> = addrs.map(String::as_str).collect();
            self.addrs = BindAddr::parse_addrs(&addrs)?;
        }

        if let Some(path_prefix) = matches.get_one::<String>("path-prefix") {
            self.path_prefix.clone_from(path_prefix);
        }
        self.path_prefix = self.path_prefix.trim_matches('/').to_string();

        if let Some(hidden) = matches.get_many::<String>("hidden") {
            self.hidden = hidden.cloned().collect();
        } else if !self.hidden.is_empty() {
            let hidden = std::mem::take(&mut self.hidden);
            self.hidden = hidden
                .iter()
                .flat_map(|value| value.split(','))
                .map(str::to_string)
                .collect();
        }

        self.enable_cors |= matches.get_flag("enable-cors");

        if let Some(rules) = matches.get_many::<String>("auth") {
            let rules: Vec<_> = rules.map(String::as_str).collect();
            self.auth = AccessControl::new(&rules)?;
        }

        self.allow_all |= matches.get_flag("allow-all");
        let allow_all = self.allow_all;

        self.allow_upload |= allow_all || matches.get_flag("allow-upload");
        self.allow_delete |= allow_all || matches.get_flag("allow-delete");
        self.allow_search |= allow_all || matches.get_flag("allow-search");
        self.external_symlinks |= matches.get_flag("external-symlinks");
        self.allow_hash |= allow_all || matches.get_flag("allow-hash");
        self.allow_archive |= allow_all || matches.get_flag("allow-archive");
        self.render_index |= matches.get_flag("render-index");
        self.render_try_index |= matches.get_flag("render-try-index");
        self.render_spa |= matches.get_flag("render-spa");

        if let Some(assets_path) = matches.get_one::<PathBuf>("assets") {
            self.assets = Some(assets_path.clone());
        }

        if let Some(assets_path) = self.assets.take() {
            self.assets = Some(Self::sanitize_assets_path(&assets_path)?);
        }

        if let Some(assets_path) = &self.assets {
            let p = assets_path.join("404.html");
            if p.exists() {
                self.error_page = Some(p);
            }
        }

        if let Some(log_format) = matches.get_one::<String>("log-format") {
            self.http_logger = log_format.parse()?;
        }

        if let Some(log_file) = matches.get_one::<PathBuf>("log-file") {
            self.log_file = Some(log_file.clone());
        }

        if let Some(compress) = matches.get_one::<Compress>("compress") {
            self.compress = *compress;
        }

        #[cfg(feature = "tls")]
        {
            if let Some(tls_cert) = matches.get_one::<PathBuf>("tls-cert") {
                self.tls_cert = Some(tls_cert.clone())
            }

            if let Some(tls_key) = matches.get_one::<PathBuf>("tls-key") {
                self.tls_key = Some(tls_key.clone())
            }

            match (&self.tls_cert, &self.tls_key) {
                (Some(_), Some(_)) => {}
                (Some(_), _) => bail!("No tls-key set"),
                (_, Some(_)) => bail!("No tls-cert set"),
                (None, None) => {}
            }
        }
        #[cfg(not(feature = "tls"))]
        {
            self.tls_cert = None;
            self.tls_key = None;
        }

        if let Some(settings) = matches.get_many::<String>("set") {
            for setting in settings {
                apply_setting(self, setting)?;
            }
        }

        Ok(())
    }

    fn finalize(&mut self) -> Result<()> {
        self.path_is_file = self.serve_path.metadata()?.is_file();
        self.uri_prefix = if self.path_prefix.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}/", encode_uri(&self.path_prefix))
        };

        if self.set.upload_concurrency == 0 {
            bail!("Invalid upload-concurrency `0`, expected a positive integer");
        }
        if let Some(secret) = self.set.tokengen_secret.as_deref() {
            self.auth.set_tokengen_secret(secret)?;
        }
        if let Some(secret) = self.set.nonce_secret.as_deref() {
            self.auth.set_nonce_secret(secret)?;
        }

        Ok(())
    }

    pub(crate) fn sanitize_path(path: &Path) -> Result<PathBuf> {
        if !path.exists() {
            bail!("Path `{}` doesn't exist", path.display());
        }

        env::current_dir()
            .and_then(|mut p| {
                p.push(path); // If path is absolute, it replaces the current path.
                std::fs::canonicalize(p)
            })
            .with_context(|| format!("Failed to access path `{}`", path.display()))
    }

    pub(crate) fn sanitize_assets_path(path: &Path) -> Result<PathBuf> {
        let path = Self::sanitize_path(path)?;
        if !path.join("index.html").exists() {
            bail!("Path `{}` doesn't contains index.html", path.display());
        }
        Ok(path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum BindAddr {
    IpAddr(IpAddr),
    #[cfg(unix)]
    SocketPath(String),
}

impl BindAddr {
    pub(crate) fn parse_addrs(addrs: &[&str]) -> Result<Vec<Self>> {
        let mut bind_addrs = vec![];
        #[cfg(not(unix))]
        let mut invalid_addrs = vec![];
        for addr in addrs {
            match addr.parse::<IpAddr>() {
                Ok(v) => {
                    bind_addrs.push(BindAddr::IpAddr(v));
                }
                Err(_) => {
                    #[cfg(unix)]
                    bind_addrs.push(BindAddr::SocketPath(addr.to_string()));
                    #[cfg(not(unix))]
                    invalid_addrs.push(*addr);
                }
            }
        }
        #[cfg(not(unix))]
        if !invalid_addrs.is_empty() {
            bail!("Invalid bind address `{}`", invalid_addrs.join(","));
        }
        Ok(bind_addrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::prelude::*;

    #[test]
    fn test_default() {
        let cli = build_cli();
        let matches = cli.try_get_matches_from(vec![""]).unwrap();
        let args = Args::parse(matches).unwrap();
        let cwd = Args::sanitize_path(&std::env::current_dir().unwrap()).unwrap();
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
        assert!(!args.set.skip_internal_log);
    }

    #[test]
    fn test_skip_internal_log_setting() {
        let matches = build_cli()
            .try_get_matches_from(vec!["", "--set", "skip-internal-log=true"])
            .unwrap();
        let args = Args::parse(matches).unwrap();
        assert!(args.set.skip_internal_log);

        let matches = build_cli()
            .try_get_matches_from(vec!["", "--set", "skip-internal-log=maybe"])
            .unwrap();
        assert!(Args::parse(matches).is_err());

        let tmpdir = assert_fs::TempDir::new().unwrap();
        let config_file = tmpdir.child("config.yaml");
        config_file
            .write_str("set:\n  skip-internal-log: true\n")
            .unwrap();
        let matches = build_cli()
            .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
            .unwrap();
        let args = Args::parse(matches).unwrap();
        assert!(args.set.skip_internal_log);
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
        assert_eq!(args.serve_path, Args::sanitize_path(tmpdir.path()).unwrap());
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
        let cwd = Args::sanitize_path(&std::env::current_dir().unwrap()).unwrap();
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
        assert_eq!(args.serve_path, Args::sanitize_path(tmpdir.path()).unwrap());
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
    fn test_cli_config_and_path_errors() {
        let tmpdir = assert_fs::TempDir::new().unwrap();
        let missing = tmpdir.child("missing.yaml");
        let bad = tmpdir.child("bad.yaml");
        bad.write_str("bind: [unclosed\n").unwrap();
        let no_index = tmpdir.child("assets");
        no_index.create_dir_all().unwrap();
        let missing_path = tmpdir.child("no-such-path");

        for (args, expected) in [
            (
                vec!["", "-c", &missing.to_string_lossy()],
                "Failed to read config at",
            ),
            (
                vec!["", "-c", &bad.to_string_lossy()],
                "Failed to load config at",
            ),
            (vec!["", &missing_path.to_string_lossy()], "doesn't exist"),
            (
                vec![
                    "",
                    &tmpdir.to_string_lossy(),
                    "--assets",
                    &no_index.to_string_lossy(),
                ],
                "doesn't contains index.html",
            ),
        ] {
            let matches = build_cli().try_get_matches_from(&args).unwrap();
            let err = Args::parse(matches).unwrap_err().to_string();
            assert!(err.contains(expected), "expected `{expected}` in `{err}`");
        }
    }

    #[test]
    fn test_tls_arg_pairing_and_yaml_upload_concurrency_zero() {
        #[cfg(feature = "tls")]
        for (args, expected) in [
            (
                vec!["", "--tls-cert", "tests/data/cert.pem"],
                "No tls-key set",
            ),
            (
                vec!["", "--tls-key", "tests/data/key_pkcs8.pem"],
                "No tls-cert set",
            ),
        ] {
            let matches = build_cli().try_get_matches_from(&args).unwrap();
            let err = Args::parse(matches).unwrap_err().to_string();
            assert!(err.contains(expected), "expected `{expected}` in `{err}`");
        }

        let tmpdir = assert_fs::TempDir::new().unwrap();
        let config_file = tmpdir.child("config.yaml");
        config_file
            .write_str("set:\n  upload-concurrency: 0\n")
            .unwrap();
        let matches = build_cli()
            .try_get_matches_from(vec!["", "-c", &config_file.to_string_lossy()])
            .unwrap();
        let err = Args::parse(matches).unwrap_err().to_string();
        assert!(err.contains("Invalid upload-concurrency `0`"), "{err}");
    }

    #[test]
    fn test_uri_prefix_encoding() {
        let matches = build_cli().try_get_matches_from(vec![""]).unwrap();
        assert_eq!(Args::parse(matches).unwrap().uri_prefix, "/");

        let matches = build_cli()
            .try_get_matches_from(vec!["", "--path-prefix", " 中文/a b "])
            .unwrap();
        assert_eq!(
            Args::parse(matches).unwrap().uri_prefix,
            "/%20%E4%B8%AD%E6%96%87/a%20b%20/"
        );
    }
}
