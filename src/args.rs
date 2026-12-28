use anyhow::{anyhow, bail, Context, Result};
use async_deflate_zip::CompressionLevel;
use clap::builder::{PossibleValue, PossibleValuesParser};
use clap::{value_parser, Arg, ArgAction, ArgMatches, Command, ValueEnum};
use clap_complete::{generate, Generator, Shell};
use serde::{Deserialize, Deserializer, Serialize};
use smart_default::SmartDefault;
use std::env;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::auth::AccessControl;
use crate::http_logger::HttpLogger;
use crate::utils::{encode_uri, is_ipv6_available};

pub fn build_cli() -> Command {
    let app = Command::new(env!("CARGO_CRATE_NAME"))
        .version(env!("CARGO_PKG_VERSION"))
        .author(env!("CARGO_PKG_AUTHORS"))
        .about(concat!(
            env!("CARGO_PKG_DESCRIPTION"),
            " - ",
            env!("CARGO_PKG_REPOSITORY")
        ))
        .arg(
            Arg::new("serve-path")
                .env("DUFS_SERVE_PATH")
				.hide_env(true)
                .value_parser(value_parser!(PathBuf))
                .help("Specific path to serve [default: .]"),
        )
        .arg(
            Arg::new("config")
                .env("DUFS_CONFIG")
				.hide_env(true)
                .short('c')
                .long("config")
                .value_parser(value_parser!(PathBuf))
                .help("Specify configuration file")
                .value_name("file"),
        )
        .arg(
            Arg::new("bind")
                .env("DUFS_BIND")
				.hide_env(true)
                .short('b')
                .long("bind")
                .help("Specify bind address or unix socket")
                .action(ArgAction::Append)
                .value_delimiter(',')
                .value_name("addrs"),
        )
        .arg(
            Arg::new("port")
                .env("DUFS_PORT")
				.hide_env(true)
                .short('p')
                .long("port")
                .value_parser(value_parser!(u16))
                .help("Specify port to listen on [default: 5000]")
                .value_name("port"),
        )
        .arg(
            Arg::new("path-prefix")
                .env("DUFS_PATH_PREFIX")
				.hide_env(true)
                .long("path-prefix")
                .value_name("path")
                .help("Specify a path prefix"),
        )
        .arg(
            Arg::new("hidden")
                .env("DUFS_HIDDEN")
				.hide_env(true)
                .long("hidden")
                .action(ArgAction::Append)
                .value_delimiter(',')
                .help("Hide paths from directory listings, e.g. tmp,*.log,*.lock")
                .value_name("value"),
        )
        .arg(
            Arg::new("auth")
                .env("DUFS_AUTH")
				.hide_env(true)
                .short('a')
                .long("auth")
                .help("Add auth roles, e.g. user:pass@/dir1:rw,/dir2")
                .action(ArgAction::Append)
                .value_name("rules"),
        )
        .arg(
            Arg::new("auth-method")
                .hide(true)
                .env("DUFS_AUTH_METHOD")
				.hide_env(true)
                .long("auth-method")
                .help("Select auth method")
                .value_parser(PossibleValuesParser::new(["basic", "digest"]))
                .default_value("digest")
                .value_name("value"),
        )
        .arg(
            Arg::new("allow-all")
                .env("DUFS_ALLOW_ALL")
				.hide_env(true)
                .short('A')
                .long("allow-all")
                .action(ArgAction::SetTrue)
                .help("Allow all operations"),
        )
        .arg(
            Arg::new("allow-upload")
                .env("DUFS_ALLOW_UPLOAD")
				.hide_env(true)
                .long("allow-upload")
                .action(ArgAction::SetTrue)
                .help("Allow upload files/folders"),
        )
        .arg(
            Arg::new("allow-delete")
                .env("DUFS_ALLOW_DELETE")
				.hide_env(true)
                .long("allow-delete")
                .action(ArgAction::SetTrue)
                .help("Allow delete files/folders"),
        )
        .arg(
            Arg::new("allow-search")
                .env("DUFS_ALLOW_SEARCH")
				.hide_env(true)
                .long("allow-search")
                .action(ArgAction::SetTrue)
                .help("Allow search files/folders"),
        )
        .arg(
            Arg::new("allow-archive")
                .env("DUFS_ALLOW_ARCHIVE")
				.hide_env(true)
                .long("allow-archive")
                .action(ArgAction::SetTrue)
                .help("Allow download folders as archive file"),
        )
        .arg(
            Arg::new("allow-hash")
                .env("DUFS_ALLOW_HASH")
                .hide_env(true)
                .long("allow-hash")
                .action(ArgAction::SetTrue)
                .help("Allow ?hash query to get file sha256 hash"),
        )
        .arg(
            Arg::new("external-symlinks")
                .env("DUFS_EXTERNAL_SYMLINKS")
				.hide_env(true)
                .long("external-symlinks")
                .action(ArgAction::SetTrue)
                .help("Follow symlinks to targets outside the serve root"),
        )
        .arg(
            Arg::new("enable-cors")
                .env("DUFS_ENABLE_CORS")
				.hide_env(true)
                .long("enable-cors")
                .action(ArgAction::SetTrue)
                .help("Enable CORS, sets `Access-Control-Allow-Origin: *`"),
        )
        .arg(
            Arg::new("render-index")
                .env("DUFS_RENDER_INDEX")
				.hide_env(true)
                .long("render-index")
                .action(ArgAction::SetTrue)
                .help("Serve index.html when requesting a directory, returns 404 if not found index.html"),
        )
        .arg(
            Arg::new("render-try-index")
                .env("DUFS_RENDER_TRY_INDEX")
				.hide_env(true)
                .long("render-try-index")
                .action(ArgAction::SetTrue)
                .help("Serve index.html when requesting a directory, returns directory listing if not found index.html"),
        )
        .arg(
            Arg::new("render-spa")
                .env("DUFS_RENDER_SPA")
				.hide_env(true)
                .long("render-spa")
                .action(ArgAction::SetTrue)
                .help("Serve SPA(Single Page Application)"),
        )
        .arg(
            Arg::new("assets")
                .env("DUFS_ASSETS")
				.hide_env(true)
                .long("assets")
                .help("Set the path to the assets directory for overriding the built-in assets")
                .value_parser(value_parser!(PathBuf))
                .value_name("path")
        )
        .arg(
            Arg::new("log-format")
                .env("DUFS_LOG_FORMAT")
                .hide_env(true)
                .long("log-format")
                .value_name("format")
                .help("Customize http log format"),
        )
        .arg(
            Arg::new("log-file")
                .env("DUFS_LOG_FILE")
                .hide_env(true)
                .long("log-file")
                .value_name("file")
                .value_parser(value_parser!(PathBuf))
                .help("Specify the file to save logs to, other than stdout/stderr"),
        )
        .arg(
            Arg::new("compress")
                .env("DUFS_COMPRESS")
                .hide_env(true)
                .value_parser(clap::builder::EnumValueParser::<Compress>::new())
                .long("compress")
                .value_name("level")
                .help("Set zip compress level [default: low]")
        )
        .arg(
            Arg::new("set")
                .env("DUFS_SET")
                .hide_env(true)
                .long("set")
                .value_name("key=value")
                .action(ArgAction::Append)
                .value_delimiter(',')
                .help("Set advanced options, e.g. --set sort=mtime --set order=desc (`--set help` to list)"),
        )
        .arg(
            Arg::new("completions")
                .long("completions")
                .value_name("shell")
                .value_parser(value_parser!(Shell))
                .help("Print shell completion script for <shell>"),
        );

    #[cfg(feature = "tls")]
    let app = app
        .arg(
            Arg::new("tls-cert")
                .env("DUFS_TLS_CERT")
                .hide_env(true)
                .long("tls-cert")
                .value_name("path")
                .value_parser(value_parser!(PathBuf))
                .help("Path to an SSL/TLS certificate to serve with HTTPS"),
        )
        .arg(
            Arg::new("tls-key")
                .env("DUFS_TLS_KEY")
                .hide_env(true)
                .long("tls-key")
                .value_name("path")
                .value_parser(value_parser!(PathBuf))
                .help("Path to the SSL/TLS certificate's private key"),
        );

    app
}

pub fn print_completions<G: Generator>(gen: G, cmd: &mut Command) {
    generate(gen, cmd, cmd.get_name().to_string(), &mut std::io::stdout());
}

pub const DEFAULT_TOKEN_EXPIRATION: Duration = Duration::from_secs(60 * 60 * 24 * 3);
pub const DEFAULT_DIGEST_AUTH_TIMEOUT: Duration = Duration::from_secs(60 * 60);
pub const DEFAULT_UPLOAD_CONCURRENCY: usize = 1;
pub const DEFAULT_EDIT_MAX_SIZE: u64 = 4 * 1024 * 1024;
pub const DEFAULT_RESUMABLE_UPLOAD_MIN_SIZE: u64 = 20 * 1024 * 1024;
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SortBy {
    #[default]
    Name,
    Mtime,
    Size,
}

impl std::str::FromStr for SortBy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "name" => Ok(Self::Name),
            "mtime" => Ok(Self::Mtime),
            "size" => Ok(Self::Size),
            _ => bail!("Invalid sort `{s}`, expected one of: name, mtime, size"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

impl std::str::FromStr for SortOrder {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "asc" => Ok(Self::Asc),
            "desc" => Ok(Self::Desc),
            _ => bail!("Invalid order `{s}`, expected one of: asc, desc"),
        }
    }
}

#[derive(Debug, Deserialize, SmartDefault, PartialEq)]
#[serde(default, deny_unknown_fields)]
#[serde(rename_all = "kebab-case")]
pub struct AdvancedSettings {
    pub sort: SortBy,
    pub order: SortOrder,
    pub tokengen_secret: Option<String>,
    pub nonce_secret: Option<String>,
    #[serde(
        default = "default_token_expiration",
        deserialize_with = "deserialize_duration"
    )]
    #[default(default_token_expiration())]
    pub token_expiration: Duration,
    #[serde(
        default = "default_digest_auth_timeout",
        deserialize_with = "deserialize_duration"
    )]
    #[default(default_digest_auth_timeout())]
    pub digest_auth_timeout: Duration,
    #[serde(default = "default_upload_concurrency")]
    #[default(default_upload_concurrency())]
    pub upload_concurrency: usize,
    #[serde(
        default = "default_edit_max_size",
        deserialize_with = "deserialize_size"
    )]
    #[default(default_edit_max_size())]
    pub edit_max_size: u64,
    #[serde(
        default = "default_resumable_upload_min_size",
        deserialize_with = "deserialize_size"
    )]
    #[default(default_resumable_upload_min_size())]
    pub resumable_upload_min_size: u64,
    #[serde(default)]
    pub search_max_results: usize,
    #[serde(default)]
    pub search_max_entries: usize,
    #[serde(
        default = "default_search_timeout",
        deserialize_with = "deserialize_duration_allow_zero"
    )]
    #[default(default_search_timeout())]
    pub search_timeout: Duration,
    #[serde(default = "default_max_connections")]
    #[default(default_max_connections())]
    pub max_connections: usize,
    #[serde(
        default = "default_header_read_timeout",
        deserialize_with = "deserialize_duration_allow_zero"
    )]
    #[default(default_header_read_timeout())]
    pub header_read_timeout: Duration,
    #[serde(
        default = "default_tls_handshake_timeout",
        deserialize_with = "deserialize_duration_allow_zero"
    )]
    #[default(default_tls_handshake_timeout())]
    pub tls_handshake_timeout: Duration,
}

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
    /// Parse command-line arguments.
    ///
    /// If a parsing error occurred, exit the process and print out informative
    /// error message to user.
    pub fn parse(matches: ArgMatches) -> Result<Args> {
        let mut args = Self::default();

        if let Some(config_path) = matches.get_one::<PathBuf>("config") {
            let contents = std::fs::read_to_string(config_path)
                .with_context(|| format!("Failed to read config at {}", config_path.display()))?;
            args = serde_saphyr::from_str(&contents)
                .with_context(|| format!("Failed to load config at {}", config_path.display()))?;
            check_legacy_advanced_keys(&contents)
                .with_context(|| format!("Failed to load config at {}", config_path.display()))?;
            check_removed_keys(&contents)
                .with_context(|| format!("Failed to load config at {}", config_path.display()))?;
        }

        if let Some(path) = matches.get_one::<PathBuf>("serve-path") {
            args.serve_path.clone_from(path)
        }

        args.serve_path = Self::sanitize_path(args.serve_path)?;

        if let Some(port) = matches.get_one::<u16>("port") {
            args.port = *port
        }

        if let Some(addrs) = matches.get_many::<String>("bind") {
            let addrs: Vec<_> = addrs.map(|v| v.as_str()).collect();
            args.addrs = BindAddr::parse_addrs(&addrs)?;
        }

        args.path_is_file = args.serve_path.metadata()?.is_file();
        if let Some(path_prefix) = matches.get_one::<String>("path-prefix") {
            args.path_prefix.clone_from(path_prefix)
        }
        args.path_prefix = args.path_prefix.trim_matches('/').to_string();

        args.uri_prefix = if args.path_prefix.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}/", encode_uri(&args.path_prefix))
        };

        if let Some(hidden) = matches.get_many::<String>("hidden") {
            args.hidden = hidden.cloned().collect();
        } else {
            let mut hidden = vec![];
            std::mem::swap(&mut args.hidden, &mut hidden);
            args.hidden = hidden
                .into_iter()
                .flat_map(|v| v.split(',').map(|v| v.to_string()).collect::<Vec<String>>())
                .collect();
        }

        if !args.enable_cors {
            args.enable_cors = matches.get_flag("enable-cors");
        }

        if let Some(rules) = matches.get_many::<String>("auth") {
            let rules: Vec<_> = rules.map(|v| v.as_str()).collect();
            args.auth = AccessControl::new(&rules)?;
        }

        if !args.allow_all {
            args.allow_all = matches.get_flag("allow-all");
        }

        let allow_all = args.allow_all;

        if !args.allow_upload {
            args.allow_upload = allow_all || matches.get_flag("allow-upload");
        }
        if !args.allow_delete {
            args.allow_delete = allow_all || matches.get_flag("allow-delete");
        }
        if !args.allow_search {
            args.allow_search = allow_all || matches.get_flag("allow-search");
        }
        if !args.external_symlinks {
            args.external_symlinks = matches.get_flag("external-symlinks");
        }
        if !args.allow_hash {
            args.allow_hash = allow_all || matches.get_flag("allow-hash");
        }
        if !args.allow_archive {
            args.allow_archive = allow_all || matches.get_flag("allow-archive");
        }
        if !args.render_index {
            args.render_index = matches.get_flag("render-index");
        }

        if !args.render_try_index {
            args.render_try_index = matches.get_flag("render-try-index");
        }

        if !args.render_spa {
            args.render_spa = matches.get_flag("render-spa");
        }

        if let Some(assets_path) = matches.get_one::<PathBuf>("assets") {
            args.assets = Some(assets_path.clone());
        }

        if let Some(assets_path) = &args.assets {
            args.assets = Some(Args::sanitize_assets_path(assets_path)?);
        }

        if let Some(assets_path) = &args.assets {
            let p = assets_path.join("404.html");
            if p.exists() {
                args.error_page = Some(p);
            }
        }

        if let Some(log_format) = matches.get_one::<String>("log-format") {
            args.http_logger = log_format.parse()?;
        }

        if let Some(log_file) = matches.get_one::<PathBuf>("log-file") {
            args.log_file = Some(log_file.clone());
        }

        if let Some(compress) = matches.get_one::<Compress>("compress") {
            args.compress = *compress;
        }

        #[cfg(feature = "tls")]
        {
            if let Some(tls_cert) = matches.get_one::<PathBuf>("tls-cert") {
                args.tls_cert = Some(tls_cert.clone())
            }

            if let Some(tls_key) = matches.get_one::<PathBuf>("tls-key") {
                args.tls_key = Some(tls_key.clone())
            }

            match (&args.tls_cert, &args.tls_key) {
                (Some(_), Some(_)) => {}
                (Some(_), _) => bail!("No tls-key set"),
                (_, Some(_)) => bail!("No tls-cert set"),
                (None, None) => {}
            }
        }
        #[cfg(not(feature = "tls"))]
        {
            args.tls_cert = None;
            args.tls_key = None;
        }

        if let Some(settings) = matches.get_many::<String>("set") {
            for setting in settings {
                apply_setting(&mut args, setting)?;
            }
        }

        if args.set.upload_concurrency == 0 {
            bail!("Invalid upload-concurrency `0`, expected a positive integer");
        }
        if let Some(secret) = args.set.tokengen_secret.as_deref() {
            args.auth.set_tokengen_secret(secret)?;
        }
        if let Some(secret) = args.set.nonce_secret.as_deref() {
            args.auth.set_nonce_secret(secret)?;
        }

        Ok(args)
    }

    fn sanitize_path<P: AsRef<Path>>(path: P) -> Result<PathBuf> {
        let path = path.as_ref();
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

    fn sanitize_assets_path<P: AsRef<Path>>(path: P) -> Result<PathBuf> {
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
    fn parse_addrs(addrs: &[&str]) -> Result<Vec<Self>> {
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

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Compress {
    None,
    #[default]
    Low,
    Medium,
    High,
}

impl ValueEnum for Compress {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::None, Self::Low, Self::Medium, Self::High]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Compress::None => PossibleValue::new("none"),
            Compress::Low => PossibleValue::new("low"),
            Compress::Medium => PossibleValue::new("medium"),
            Compress::High => PossibleValue::new("high"),
        })
    }
}

impl Compress {
    pub fn to_compression(self) -> CompressionLevel {
        match self {
            Compress::None => CompressionLevel::none(),
            Compress::Low => CompressionLevel::fast(),
            Compress::Medium => CompressionLevel::default(),
            Compress::High => CompressionLevel::best(),
        }
    }
}

pub fn print_settings_help() {
    println!(
        "\
Advanced settings can be set with `--set key=value` (repeatable or comma-separated),
`DUFS_SET=key=value,key2=value2`, or under the `set:` block in config.yaml.

Available settings:
  sort=<name|mtime|size>              Default directory listing sort [default: name]
  order=<asc|desc>                    Default directory listing order [default: asc]
  token-expiration=<duration>         Share token expiration [default: 3d]
  digest-auth-timeout=<duration>      Digest auth nonce timeout [default: 1h]
  tokengen-secret=<secret>            Share token signing secret; random per start if omitted
  nonce-secret=<secret>               Digest auth nonce signing secret; random per start if omitted
  upload-concurrency=<n>              Max concurrent browser uploads [default: 1]
  edit-max-size=<size>                Max editable text file size [default: 4m]
  resumable-upload-min-size=<size>    Min size to retain failed uploads for resuming [default: 20m]
  search-max-results=<n>              Max search results returned; 0 for unlimited [default: 0]
  search-max-entries=<n>              Max directory entries visited by a search; 0 for unlimited [default: 0]
  search-timeout=<duration>           Max duration of a search; 0 for unlimited [default: 0]
  max-connections=<n>                 Max simultaneous connections across all listeners; 0 for unlimited [default: 1024]
  header-read-timeout=<duration>      Max duration to detect protocol and read HTTP/1 request headers; 0 to disable [default: 30s]
  tls-handshake-timeout=<duration>    Max duration of TLS handshake; 0 to disable [default: 10s]

Durations use units ms/s/m/h/d and may be combined, e.g. 3d, 8h, 5m30s.
Sizes use units b/k/m/g/t (1024-based), e.g. 4m, 20m, 1g.
Set max-connections, header-read-timeout, tls-handshake-timeout, search-max-results, search-max-entries, or search-timeout to 0 to disable that limit.
When a configured search limit is reached, the search stops immediately and may return incomplete results."
    );
}

fn apply_setting(args: &mut Args, setting: &str) -> Result<()> {
    let setting = setting.trim();
    let (key, value) = setting
        .split_once('=')
        .ok_or_else(|| anyhow!("Invalid --set `{setting}`, expected key=value"))?;
    let key = key.trim();
    let value = value.trim();
    if key.is_empty() || value.is_empty() {
        bail!("Invalid --set `{setting}`, expected key=value");
    }
    match key {
        "sort" => args.set.sort = value.parse()?,
        "order" => args.set.order = value.parse()?,
        "token-expiration" => args.set.token_expiration = parse_duration(value)?,
        "digest-auth-timeout" => args.set.digest_auth_timeout = parse_duration(value)?,
        "tokengen-secret" => args.set.tokengen_secret = Some(value.to_string()),
        "nonce-secret" => args.set.nonce_secret = Some(value.to_string()),
        "upload-concurrency" => {
            let concurrency: usize = value
                .parse()
                .with_context(|| format!("Invalid upload-concurrency `{value}`"))?;
            if concurrency == 0 {
                bail!("Invalid upload-concurrency `0`, expected a positive integer");
            }
            args.set.upload_concurrency = concurrency;
        }
        "edit-max-size" => args.set.edit_max_size = parse_size(value)?,
        "resumable-upload-min-size" => args.set.resumable_upload_min_size = parse_size(value)?,
        "search-max-results" => {
            args.set.search_max_results = value
                .parse()
                .with_context(|| format!("Invalid search-max-results `{value}`"))?;
        }
        "search-max-entries" => {
            args.set.search_max_entries = value
                .parse()
                .with_context(|| format!("Invalid search-max-entries `{value}`"))?;
        }
        "search-timeout" => args.set.search_timeout = parse_duration_allow_zero(value)?,
        "max-connections" => {
            args.set.max_connections = value
                .parse()
                .with_context(|| format!("Invalid max-connections `{value}`"))?;
        }
        "header-read-timeout" => {
            args.set.header_read_timeout = parse_duration_allow_zero(value)?;
        }
        "tls-handshake-timeout" => {
            args.set.tls_handshake_timeout = parse_duration_allow_zero(value)?;
        }
        _ => bail!("Unknown setting `{key}`. Run `dufs --set help` to list available settings"),
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LegacyAdvancedKeys {
    sort: Option<serde::de::IgnoredAny>,
    order: Option<serde::de::IgnoredAny>,
    #[serde(rename = "token-expiration")]
    token_expiration: Option<serde::de::IgnoredAny>,
    #[serde(rename = "digest-auth-timeout")]
    digest_auth_timeout: Option<serde::de::IgnoredAny>,
    #[serde(rename = "tokengen-secret")]
    tokengen_secret: Option<serde::de::IgnoredAny>,
    #[serde(rename = "nonce-secret")]
    nonce_secret: Option<serde::de::IgnoredAny>,
    #[serde(rename = "upload-concurrency")]
    upload_concurrency: Option<serde::de::IgnoredAny>,
    #[serde(rename = "edit-max-size")]
    edit_max_size: Option<serde::de::IgnoredAny>,
    #[serde(rename = "resumable-upload-min-size")]
    resumable_upload_min_size: Option<serde::de::IgnoredAny>,
    #[serde(rename = "search-max-results")]
    search_max_results: Option<serde::de::IgnoredAny>,
    #[serde(rename = "search-max-entries")]
    search_max_entries: Option<serde::de::IgnoredAny>,
    #[serde(rename = "search-timeout")]
    search_timeout: Option<serde::de::IgnoredAny>,
    #[serde(rename = "max-connections")]
    max_connections: Option<serde::de::IgnoredAny>,
    #[serde(rename = "header-read-timeout")]
    header_read_timeout: Option<serde::de::IgnoredAny>,
    #[serde(rename = "tls-handshake-timeout")]
    tls_handshake_timeout: Option<serde::de::IgnoredAny>,
}

fn check_legacy_advanced_keys(contents: &str) -> Result<()> {
    let legacy: LegacyAdvancedKeys = serde_saphyr::from_str(contents)?;
    let mut keys = vec![];
    if legacy.sort.is_some() {
        keys.push("sort");
    }
    if legacy.order.is_some() {
        keys.push("order");
    }
    if legacy.token_expiration.is_some() {
        keys.push("token-expiration");
    }
    if legacy.digest_auth_timeout.is_some() {
        keys.push("digest-auth-timeout");
    }
    if legacy.tokengen_secret.is_some() {
        keys.push("tokengen-secret");
    }
    if legacy.nonce_secret.is_some() {
        keys.push("nonce-secret");
    }
    if legacy.upload_concurrency.is_some() {
        keys.push("upload-concurrency");
    }
    if legacy.edit_max_size.is_some() {
        keys.push("edit-max-size");
    }
    if legacy.resumable_upload_min_size.is_some() {
        keys.push("resumable-upload-min-size");
    }
    if legacy.search_max_results.is_some() {
        keys.push("search-max-results");
    }
    if legacy.search_max_entries.is_some() {
        keys.push("search-max-entries");
    }
    if legacy.search_timeout.is_some() {
        keys.push("search-timeout");
    }
    if legacy.max_connections.is_some() {
        keys.push("max-connections");
    }
    if legacy.header_read_timeout.is_some() {
        keys.push("header-read-timeout");
    }
    if legacy.tls_handshake_timeout.is_some() {
        keys.push("tls-handshake-timeout");
    }
    if !keys.is_empty() {
        bail!(
            "Advanced settings must be placed under `set:` in config.yaml, found top-level keys: {}",
            keys.join(", ")
        );
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RemovedKeys {
    #[serde(rename = "allow-symlink")]
    allow_symlink: Option<serde::de::IgnoredAny>,
}

fn check_removed_keys(contents: &str) -> Result<()> {
    let removed: RemovedKeys = serde_saphyr::from_str(contents)?;
    if removed.allow_symlink.is_some() {
        bail!("`allow-symlink` has been removed, use `external-symlinks` instead");
    }
    Ok(())
}

fn parse_duration(value: &str) -> Result<Duration> {
    let total = parse_duration_parts(value)?;
    if total.is_zero() {
        bail!(
            "Invalid duration `{}`, duration must be greater than zero",
            value.trim()
        );
    }
    Ok(total)
}

fn parse_duration_allow_zero(value: &str) -> Result<Duration> {
    if value.trim() == "0" {
        return Ok(Duration::ZERO);
    }
    parse_duration_parts(value)
}

fn parse_duration_parts(value: &str) -> Result<Duration> {
    let value = value.trim();
    if value.is_empty() {
        bail!("Invalid duration, expected e.g. 3d, 8h, 5m30s");
    }
    let bytes = value.as_bytes();
    let mut i = 0;
    let mut total = Duration::ZERO;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if start == i {
            bail!("Invalid duration `{value}`, expected e.g. 3d, 8h, 5m30s");
        }
        let num: u64 = value[start..i]
            .parse()
            .with_context(|| format!("Invalid duration `{value}`"))?;
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = value[unit_start..i].to_ascii_lowercase();
        let component = match unit.as_str() {
            "ms" => Duration::from_millis(num),
            "s" => Duration::from_secs(num),
            "m" => Duration::from_secs(
                num.checked_mul(60)
                    .ok_or_else(|| anyhow!("Invalid duration `{value}`, value is too large"))?,
            ),
            "h" => Duration::from_secs(
                num.checked_mul(60 * 60)
                    .ok_or_else(|| anyhow!("Invalid duration `{value}`, value is too large"))?,
            ),
            "d" => Duration::from_secs(
                num.checked_mul(60 * 60 * 24)
                    .ok_or_else(|| anyhow!("Invalid duration `{value}`, value is too large"))?,
            ),
            "" => bail!("Invalid duration `{value}`, missing unit (expected ms, s, m, h, d)"),
            _ => {
                bail!("Invalid duration `{value}`, unknown unit `{unit}` (expected ms, s, m, h, d)")
            }
        };
        total = total
            .checked_add(component)
            .ok_or_else(|| anyhow!("Invalid duration `{value}`, value is too large"))?;
    }
    Ok(total)
}

fn parse_size(value: &str) -> Result<u64> {
    let value = value.trim();
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        bail!("Invalid size `{value}`, expected e.g. 4m, 20m, 1g");
    }
    let num: u64 = value[..i]
        .parse()
        .with_context(|| format!("Invalid size `{value}`"))?;
    let unit = value[i..].to_ascii_lowercase();
    let factor = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024 * 1024 * 1024 * 1024,
        _ => bail!("Invalid size `{value}`, unknown unit `{unit}` (expected b, k, m, g, t)"),
    };
    num.checked_mul(factor)
        .ok_or_else(|| anyhow!("Invalid size `{value}`, value is too large"))
}

fn deserialize_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    let value: String = Deserialize::deserialize(deserializer)?;
    parse_duration(&value).map_err(serde::de::Error::custom)
}

fn deserialize_duration_allow_zero<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    struct DurationVisitor;

    impl serde::de::Visitor<'_> for DurationVisitor {
        type Value = Duration;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a duration string (e.g. 30s) or 0")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            parse_duration_allow_zero(value).map_err(serde::de::Error::custom)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if value == 0 {
                Ok(Duration::ZERO)
            } else {
                Err(serde::de::Error::custom(
                    "duration must be a string with a unit (e.g. 30s), or 0",
                ))
            }
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if value == 0 {
                Ok(Duration::ZERO)
            } else {
                Err(serde::de::Error::custom(
                    "duration must be a string with a unit (e.g. 30s), or 0",
                ))
            }
        }
    }

    deserializer.deserialize_any(DurationVisitor)
}

fn deserialize_size<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    struct SizeVisitor;

    impl serde::de::Visitor<'_> for SizeVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a size string (e.g. 4m) or byte count")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            parse_size(value).map_err(serde::de::Error::custom)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(value)
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if value < 0 {
                Err(serde::de::Error::custom("size must not be negative"))
            } else {
                Ok(value as u64)
            }
        }
    }

    deserializer.deserialize_any(SizeVisitor)
}

fn default_token_expiration() -> Duration {
    DEFAULT_TOKEN_EXPIRATION
}

fn default_digest_auth_timeout() -> Duration {
    DEFAULT_DIGEST_AUTH_TIMEOUT
}

fn default_upload_concurrency() -> usize {
    DEFAULT_UPLOAD_CONCURRENCY
}

fn default_edit_max_size() -> u64 {
    DEFAULT_EDIT_MAX_SIZE
}

fn default_resumable_upload_min_size() -> u64 {
    DEFAULT_RESUMABLE_UPLOAD_MIN_SIZE
}

fn default_search_timeout() -> Duration {
    Duration::ZERO
}

fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

fn default_header_read_timeout() -> Duration {
    DEFAULT_HEADER_READ_TIMEOUT
}

fn default_tls_handshake_timeout() -> Duration {
    DEFAULT_TLS_HANDSHAKE_TIMEOUT
}

fn deserialize_bind_addrs<'de, D>(deserializer: D) -> Result<Vec<BindAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrVec;

    impl<'de> serde::de::Visitor<'de> for StringOrVec {
        type Value = Vec<BindAddr>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("string or list of strings")
        }

        fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            BindAddr::parse_addrs(&[s]).map_err(serde::de::Error::custom)
        }

        fn visit_seq<S>(self, seq: S) -> Result<Self::Value, S::Error>
        where
            S: serde::de::SeqAccess<'de>,
        {
            let addrs: Vec<String> =
                Deserialize::deserialize(serde::de::value::SeqAccessDeserializer::new(seq))?;
            let addrs: Vec<&str> = addrs.iter().map(String::as_str).collect();
            BindAddr::parse_addrs(&addrs).map_err(serde::de::Error::custom)
        }
    }

    deserializer.deserialize_any(StringOrVec)
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrVec;

    impl<'de> serde::de::Visitor<'de> for StringOrVec {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("string or list of strings")
        }

        fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(vec![s.to_owned()])
        }

        fn visit_seq<S>(self, seq: S) -> Result<Self::Value, S::Error>
        where
            S: serde::de::SeqAccess<'de>,
        {
            Deserialize::deserialize(serde::de::value::SeqAccessDeserializer::new(seq))
        }
    }

    deserializer.deserialize_any(StringOrVec)
}

fn deserialize_access_control<'de, D>(deserializer: D) -> Result<AccessControl, D::Error>
where
    D: Deserializer<'de>,
{
    // Owned: YAML strings with escapes cannot be borrowed
    let rules: Vec<String> = Vec::deserialize(deserializer)?;
    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    AccessControl::new(&rules).map_err(serde::de::Error::custom)
}

fn deserialize_log_http<'de, D>(deserializer: D) -> Result<HttpLogger, D::Error>
where
    D: Deserializer<'de>,
{
    let value: String = Deserialize::deserialize(deserializer)?;
    value.parse().map_err(serde::de::Error::custom)
}

fn default_serve_path() -> PathBuf {
    PathBuf::from(".")
}

fn default_addrs() -> Vec<BindAddr> {
    let addrs = if is_ipv6_available() {
        ["0.0.0.0", "::"].as_slice()
    } else {
        ["0.0.0.0"].as_slice()
    };
    BindAddr::parse_addrs(addrs).unwrap()
}

fn default_port() -> u16 {
    5000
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
}
