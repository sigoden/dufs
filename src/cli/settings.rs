use super::*;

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
    #[serde(default)]
    pub skip_internal_log: bool,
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

pub(crate) fn apply_setting(args: &mut Args, setting: &str) -> Result<()> {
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
        "skip-internal-log" => {
            args.set.skip_internal_log = parse_bool(value)?;
        }
        _ => bail!("Unknown setting `{key}`. Run `dufs --set help` to list available settings"),
    }
    Ok(())
}

macro_rules! define_legacy_advanced_keys {
    ($($field:ident => $name:literal),+ $(,)?) => {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        pub(crate) struct LegacyAdvancedKeys {
            $(
                #[serde(rename = $name)]
                $field: Option<serde::de::IgnoredAny>,
            )+
        }

        impl LegacyAdvancedKeys {
            fn present_keys(&self) -> Vec<&'static str> {
                let mut keys = Vec::new();
                $(
                    if self.$field.is_some() {
                        keys.push($name);
                    }
                )+
                keys
            }
        }
    };
}

define_legacy_advanced_keys! {
    sort => "sort",
    order => "order",
    token_expiration => "token-expiration",
    digest_auth_timeout => "digest-auth-timeout",
    tokengen_secret => "tokengen-secret",
    nonce_secret => "nonce-secret",
    upload_concurrency => "upload-concurrency",
    edit_max_size => "edit-max-size",
    resumable_upload_min_size => "resumable-upload-min-size",
    search_max_results => "search-max-results",
    search_max_entries => "search-max-entries",
    search_timeout => "search-timeout",
    max_connections => "max-connections",
    header_read_timeout => "header-read-timeout",
    tls_handshake_timeout => "tls-handshake-timeout",
}

pub(crate) fn check_legacy_advanced_keys(contents: &str) -> Result<()> {
    let legacy: LegacyAdvancedKeys = serde_saphyr::from_str(contents)?;
    let keys = legacy.present_keys();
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
pub(crate) struct RemovedKeys {
    #[serde(rename = "allow-symlink")]
    allow_symlink: Option<serde::de::IgnoredAny>,
}

pub(crate) fn check_removed_keys(contents: &str) -> Result<()> {
    let removed: RemovedKeys = serde_saphyr::from_str(contents)?;
    if removed.allow_symlink.is_some() {
        bail!("`allow-symlink` has been removed, use `external-symlinks` instead");
    }
    Ok(())
}

pub(crate) fn parse_bool(value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("Invalid boolean `{value}`, expected `true` or `false`"),
    }
}

pub(crate) fn parse_duration(value: &str) -> Result<Duration> {
    let total = parse_duration_parts(value)?;
    if total.is_zero() {
        bail!(
            "Invalid duration `{}`, duration must be greater than zero",
            value.trim()
        );
    }
    Ok(total)
}

pub(crate) fn parse_duration_allow_zero(value: &str) -> Result<Duration> {
    if value.trim() == "0" {
        return Ok(Duration::ZERO);
    }
    parse_duration_parts(value)
}

pub(crate) fn parse_duration_parts(value: &str) -> Result<Duration> {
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

pub(crate) fn parse_size(value: &str) -> Result<u64> {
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

pub(crate) fn default_token_expiration() -> Duration {
    DEFAULT_TOKEN_EXPIRATION
}

pub(crate) fn default_digest_auth_timeout() -> Duration {
    DEFAULT_DIGEST_AUTH_TIMEOUT
}

pub(crate) fn default_upload_concurrency() -> usize {
    DEFAULT_UPLOAD_CONCURRENCY
}

pub(crate) fn default_edit_max_size() -> u64 {
    DEFAULT_EDIT_MAX_SIZE
}

pub(crate) fn default_resumable_upload_min_size() -> u64 {
    DEFAULT_RESUMABLE_UPLOAD_MIN_SIZE
}

pub(crate) fn default_search_timeout() -> Duration {
    Duration::ZERO
}

pub(crate) fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

pub(crate) fn default_header_read_timeout() -> Duration {
    DEFAULT_HEADER_READ_TIMEOUT
}

pub(crate) fn default_tls_handshake_timeout() -> Duration {
    DEFAULT_TLS_HANDSHAKE_TIMEOUT
}

pub(crate) fn default_serve_path() -> PathBuf {
    PathBuf::from(".")
}

pub(crate) fn default_addrs() -> Vec<BindAddr> {
    let addrs = if is_ipv6_available() {
        ["0.0.0.0", "::"].as_slice()
    } else {
        ["0.0.0.0"].as_slice()
    };
    BindAddr::parse_addrs(addrs).unwrap()
}

pub(crate) fn default_port() -> u16 {
    5000
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::prelude::*;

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
    fn parse_bool_accepts_case_insensitive_literals() {
        for (input, expected) in [
            ("true", true),
            ("TRUE", true),
            ("TrUe", true),
            ("false", false),
            ("FALSE", false),
            (" FaLsE ", false),
        ] {
            assert_eq!(parse_bool(input).unwrap(), expected, "{input}");
        }
        for input in ["", "yes", "1", "maybe"] {
            assert!(parse_bool(input).is_err(), "{input}");
        }
    }

    #[test]
    fn parse_duration_units_and_overflow() {
        assert_eq!(
            parse_duration("1h30m250ms").unwrap(),
            Duration::from_millis(90 * 60 * 1000 + 250)
        );
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration_allow_zero("0").unwrap(), Duration::ZERO);
        for input in [
            "",
            "3",
            "1x",
            "0s",
            "99999999999999999999s",
            "18446744073709551615d",
            "18446744073709551615h1h",
        ] {
            let err = parse_duration(input).unwrap_err().to_string();
            assert!(
                err.contains("Invalid duration") || err.contains("too large"),
                "{input}: {err}"
            );
        }
    }

    #[test]
    fn parse_size_units_and_overflow() {
        for (input, expected) in [
            ("0", 0),
            ("42b", 42),
            ("1k", 1024),
            ("2kb", 2048),
            ("3kib", 3 * 1024),
            ("1m", 1024 * 1024),
            ("2mb", 2 * 1024 * 1024),
            ("3mib", 3 * 1024 * 1024),
            ("1g", 1024 * 1024 * 1024),
            ("2gb", 2 * 1024 * 1024 * 1024),
            ("3gib", 3 * 1024 * 1024 * 1024),
            ("1t", 1024 * 1024 * 1024 * 1024),
            ("2tb", 2 * 1024 * 1024 * 1024 * 1024),
            ("3tib", 3 * 1024 * 1024 * 1024 * 1024),
        ] {
            assert_eq!(parse_size(input).unwrap(), expected, "{input}");
        }
        for input in [
            "",
            "4x",
            "-1m",
            "99999999999999999999",
            "18446744073709551615t",
        ] {
            let err = parse_size(input).unwrap_err().to_string();
            assert!(
                err.contains("Invalid size") || err.contains("too large"),
                "{input}: {err}"
            );
        }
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
