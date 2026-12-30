use super::*;

pub(crate) fn deserialize_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    let value: String = Deserialize::deserialize(deserializer)?;
    parse_duration(&value).map_err(serde::de::Error::custom)
}

pub(crate) fn deserialize_duration_allow_zero<'de, D>(deserializer: D) -> Result<Duration, D::Error>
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

pub(crate) fn deserialize_size<'de, D>(deserializer: D) -> Result<u64, D::Error>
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

pub(crate) fn deserialize_bind_addrs<'de, D>(deserializer: D) -> Result<Vec<BindAddr>, D::Error>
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

pub(crate) fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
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

pub(crate) fn deserialize_access_control<'de, D>(deserializer: D) -> Result<AccessControl, D::Error>
where
    D: Deserializer<'de>,
{
    // Owned: YAML strings with escapes cannot be borrowed
    let rules: Vec<String> = Vec::deserialize(deserializer)?;
    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    AccessControl::new(&rules).map_err(serde::de::Error::custom)
}

pub(crate) fn deserialize_log_http<'de, D>(deserializer: D) -> Result<HttpLogger, D::Error>
where
    D: Deserializer<'de>,
{
    let value: String = Deserialize::deserialize(deserializer)?;
    value.parse().map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_numeric_durations_and_sizes() {
        let args: Args = serde_saphyr::from_str(
            "set:\n  search-timeout: 0\n  header-read-timeout: -0\n  edit-max-size: 0\n  resumable-upload-min-size: 1024\n",
        )
        .unwrap();
        assert_eq!(args.set.search_timeout, Duration::ZERO);
        assert_eq!(args.set.header_read_timeout, Duration::ZERO);
        assert_eq!(args.set.edit_max_size, 0);
        assert_eq!(args.set.resumable_upload_min_size, 1024);

        for yaml in [
            "set:\n  search-timeout: 30\n",
            "set:\n  search-timeout: -30\n",
            "set:\n  edit-max-size: -1\n",
            "set:\n  token-expiration: 3600\n",
        ] {
            assert!(
                serde_saphyr::from_str::<Args>(yaml).is_err(),
                "expected error for {yaml}"
            );
        }
    }

    #[test]
    fn deserialize_log_format_and_invalid_auth_in_config() {
        let args: Args =
            serde_saphyr::from_str("log-format: \"$status|$http_user_agent\"\n").unwrap();
        let req = hyper::Request::builder()
            .uri("/")
            .header("user-agent", "agent/1")
            .body(())
            .unwrap();
        let data = args.http_logger.data(&req, None);
        assert_eq!(data.get("user-agent").map(String::as_str), Some("agent/1"));

        assert!(serde_saphyr::from_str::<Args>("auth:\n  - user:pass@/:rwx\n").is_err());
    }
}
