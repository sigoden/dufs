use std::{
    collections::HashMap,
    fmt::Write as _,
    net::SocketAddr,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use jiff::{tz::Offset, ZonedDateTime};

use crate::{auth::get_auth_user, utils::decode_uri};

pub const DEFAULT_LOG_FORMAT: &str =
    r#"$time_iso8601 $log_level - $remote_addr "$request" $status"#;

#[derive(Debug, Clone, PartialEq)]
pub struct HttpLogger {
    elements: Vec<LogElement>,
    needs_time_local: bool,
    needs_time_iso8601: bool,
    needs_msec: bool,
}

impl Default for HttpLogger {
    fn default() -> Self {
        DEFAULT_LOG_FORMAT
            .parse()
            .expect("default log format is always valid")
    }
}

#[derive(Debug, Clone, PartialEq)]
enum LogElement {
    Variable(String),
    Header(String),
    Literal(String),
}

impl HttpLogger {
    pub fn data<B>(
        &self,
        req: &hyper::Request<B>,
        addr: Option<SocketAddr>,
    ) -> HashMap<String, String> {
        let mut data = HashMap::default();
        let mut decoded_uri: Option<String> = None;
        for element in &self.elements {
            match element {
                LogElement::Variable(name) => match name.as_str() {
                    "request" | "request_method" | "request_uri" => {
                        if data.contains_key(name.as_str()) {
                            continue;
                        }
                        let value = match name.as_str() {
                            "request" => {
                                let decoded = decoded_uri.get_or_insert_with(|| {
                                    let uri = req.uri().to_string();
                                    decode_uri(&uri)
                                        .map(std::borrow::Cow::into_owned)
                                        .unwrap_or(uri)
                                });
                                format!("{} {decoded}", req.method())
                            }
                            "request_method" => req.method().to_string(),
                            "request_uri" => decoded_uri
                                .get_or_insert_with(|| {
                                    let uri = req.uri().to_string();
                                    decode_uri(&uri)
                                        .map(std::borrow::Cow::into_owned)
                                        .unwrap_or(uri)
                                })
                                .clone(),
                            _ => unreachable!(),
                        };
                        data.insert(name.to_string(), value);
                    }
                    "remote_user" => {
                        if let Some(user) =
                            req.headers().get("authorization").and_then(get_auth_user)
                        {
                            data.insert(name.to_string(), user);
                        }
                    }
                    "remote_addr" => {
                        if let Some(addr) = addr {
                            data.insert(name.to_string(), addr.ip().to_string());
                        }
                    }
                    _ => {}
                },
                LogElement::Header(name) => {
                    if let Some(value) = req.headers().get(name).and_then(|v| v.to_str().ok()) {
                        data.insert(name.to_string(), value.to_string());
                    }
                }
                LogElement::Literal(_) => {}
            }
        }
        data
    }

    pub fn log(&self, data: &HashMap<String, String>, err: Option<String>) {
        if self.elements.is_empty() {
            return;
        }
        let is_error = err.is_some();
        let (time_local, time_iso8601) = if self.needs_time_local || self.needs_time_iso8601 {
            let now = ZonedDateTime::now();
            let local = if self.needs_time_local
                || (self.needs_time_iso8601 && now.offset() != Offset::UTC)
            {
                now.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
            } else {
                String::new()
            };
            let iso8601 = if self.needs_time_iso8601 {
                if now.offset() == Offset::UTC {
                    now.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
                } else {
                    local.clone()
                }
            } else {
                String::new()
            };
            (local, iso8601)
        } else {
            (String::new(), String::new())
        };
        let msec = if self.needs_msec {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| format!("{:.3}", d.as_secs_f64()))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let log_level = if is_error { "ERROR" } else { "INFO" };

        let mut output = String::new();
        for element in &self.elements {
            match element {
                LogElement::Literal(value) => output.push_str(value),
                LogElement::Variable(name) => match name.as_str() {
                    "time_local" => output.push_str(&time_local),
                    "time_iso8601" => output.push_str(&time_iso8601),
                    "msec" => output.push_str(&msec),
                    "log_level" => output.push_str(log_level),
                    _ => push_log_value(&mut output, data.get(name.as_str()).map(String::as_str)),
                },
                LogElement::Header(name) => {
                    push_log_value(&mut output, data.get(name.as_str()).map(String::as_str));
                }
            }
        }
        match err {
            Some(err) => {
                output.push(' ');
                push_sanitized(&mut output, &err);
                emit_http_access(&output, true);
            }
            None => emit_http_access(&output, false),
        }
    }
}

/// Emit via the `log` crate with target `http_access` so the system logger
/// prints the line verbatim (no extra timestamp/level prefix).
fn emit_http_access(msg: &str, is_error: bool) {
    let level = if is_error {
        log::Level::Error
    } else {
        log::Level::Info
    };
    log::logger().log(
        &log::Record::builder()
            .args(format_args!("{}", msg))
            .level(level)
            .target("http_access")
            .build(),
    );
}

impl FromStr for HttpLogger {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut elements = vec![];
        let mut literal = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '$' {
                literal.push(c);
                continue;
            }
            let mut name = String::new();
            while let Some(&next) = chars.peek() {
                if next.is_alphanumeric() || next == '_' {
                    name.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            if name.is_empty() {
                literal.push('$');
                continue;
            }
            if !literal.is_empty() {
                elements.push(LogElement::Literal(std::mem::take(&mut literal)));
            }
            if let Some(value) = name.strip_prefix("http_") {
                elements.push(LogElement::Header(value.replace('_', "-")));
            } else {
                elements.push(LogElement::Variable(name));
            }
        }
        if !literal.is_empty() {
            elements.push(LogElement::Literal(literal));
        }
        let uses_time = |target: &str| {
            elements
                .iter()
                .any(|element| matches!(element, LogElement::Variable(name) if name == target))
        };
        let needs_time_local = uses_time("time_local");
        let needs_time_iso8601 = uses_time("time_iso8601");
        let needs_msec = uses_time("msec");
        Ok(Self {
            elements,
            needs_time_local,
            needs_time_iso8601,
            needs_msec,
        })
    }
}

fn push_log_value(output: &mut String, value: Option<&str>) {
    match value {
        Some(value) => push_sanitized(output, value),
        None => output.push('-'),
    }
}

fn push_sanitized(output: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            c if c.is_control() => {
                let _ = write!(output, "\\x{:02x}", c as u32);
            }
            c => output.push(c),
        }
    }
}

pub(crate) fn sanitize_log_value(s: &str) -> String {
    let mut output = String::with_capacity(s.len());
    push_sanitized(&mut output, s);
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn data_only_collects_variables_the_format_uses() {
        let logger: HttpLogger = r#"$request_method|$http_user_agent"#.parse().unwrap();
        let req = hyper::Request::builder()
            .method("PATCH")
            .uri("/dir/file%20name?x=1")
            .header("user-agent", "curl/8")
            .body(())
            .unwrap();
        let data = logger.data(&req, None);
        assert_eq!(data.get("request_method").unwrap(), "PATCH");
        assert_eq!(data.get("user-agent").unwrap(), "curl/8");
        assert!(!data.contains_key("request"));
        assert!(!data.contains_key("request_uri"));

        let logger: HttpLogger = r#"$request|$request_uri"#.parse().unwrap();
        let data = logger.data(&req, None);
        assert_eq!(data.get("request").unwrap(), "PATCH /dir/file name?x=1");
        assert_eq!(data.get("request_uri").unwrap(), "/dir/file name?x=1");
        assert!(!data.contains_key("request_method"));
    }

    #[test]
    fn data_only_formats_remote_addr_when_used() {
        let addr: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let req = hyper::Request::builder().uri("/").body(()).unwrap();
        let logger: HttpLogger = r#"$remote_addr"#.parse().unwrap();
        let data = logger.data(&req, Some(addr));
        assert_eq!(data.get("remote_addr").unwrap(), "127.0.0.1");

        let logger: HttpLogger = r#"$status"#.parse().unwrap();
        let data = logger.data(&req, Some(addr));
        assert!(data.is_empty());
    }

    #[test]
    fn log_format_caches_referenced_time_fields() {
        let logger: HttpLogger = r#"$time_local|$msec"#.parse().unwrap();
        assert!(logger.needs_time_local);
        assert!(!logger.needs_time_iso8601);
        assert!(logger.needs_msec);

        let logger: HttpLogger = r#"$time_iso8601"#.parse().unwrap();
        assert!(!logger.needs_time_local);
        assert!(logger.needs_time_iso8601);
        assert!(!logger.needs_msec);

        assert!(!HttpLogger::default().needs_time_local);
    }

    #[test]
    fn log_format_parses_literals_variables_and_headers() {
        let logger: HttpLogger = r#"lit $status|$http_x_forwarded_for|$$"#.parse().unwrap();
        assert_eq!(
            logger.elements,
            vec![
                LogElement::Literal("lit ".into()),
                LogElement::Variable("status".into()),
                LogElement::Literal("|".into()),
                LogElement::Header("x-forwarded-for".into()),
                LogElement::Literal("|$$".into()),
            ]
        );
    }

    static RECORDS: Mutex<Vec<(log::Level, String)>> = Mutex::new(Vec::new());
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    struct CaptureLogger;

    impl log::Log for CaptureLogger {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }

        fn log(&self, record: &log::Record) {
            RECORDS
                .lock()
                .unwrap()
                .push((record.level(), record.args().to_string()));
        }

        fn flush(&self) {}
    }

    fn install_capture_logger() {
        static INIT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        INIT.get_or_init(|| {
            log::set_boxed_logger(Box::new(CaptureLogger)).unwrap();
            log::set_max_level(log::LevelFilter::Info);
        });
    }

    #[test]
    fn log_formats_time_level_and_sanitizes_values() {
        install_capture_logger();
        let _test_guard = TEST_LOCK.lock().unwrap();
        RECORDS.lock().unwrap().clear();
        let logger: HttpLogger =
            "$time_local|$time_iso8601|$msec|$log_level|$request_uri|$http_x_missing|$status"
                .parse()
                .unwrap();
        let req = hyper::Request::builder()
            .uri("/dir/a%20b?x=1")
            .body(())
            .unwrap();
        let data = logger.data(&req, None);

        logger.log(&data, None);
        let (level, line) = RECORDS.lock().unwrap().last().unwrap().clone();
        assert_eq!(level, log::Level::Info);
        let parts: Vec<&str> = line.split('|').collect();
        assert_eq!(parts.len(), 7, "unexpected log line: {line}");
        assert!(
            regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$")
                .unwrap()
                .is_match(parts[0]),
            "bad $time_local: {line}"
        );
        assert!(
            regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$")
                .unwrap()
                .is_match(parts[1]),
            "bad $time_iso8601: {line}"
        );
        assert!(
            regex::Regex::new(r"^\d+\.\d{3}$")
                .unwrap()
                .is_match(parts[2]),
            "bad $msec: {line}"
        );
        assert_eq!(parts[3], "INFO");
        assert_eq!(parts[4], "/dir/a b?x=1");
        assert_eq!(parts[5], "-");
        assert_eq!(parts[6], "-");

        logger.log(&data, Some("bad\n\"quote\\slash".to_string()));
        let (level, line) = RECORDS.lock().unwrap().last().unwrap().clone();
        assert_eq!(level, log::Level::Error);
        assert!(line.contains("|ERROR|"));
        assert!(line.ends_with(r#" bad\x0a\"quote\\slash"#), "{line}");
    }

    #[test]
    fn data_falls_back_on_invalid_uri_and_non_utf8_header() {
        let logger: HttpLogger = "$request_uri|$http_x_custom".parse().unwrap();
        let req = hyper::Request::builder()
            .uri("/%FF")
            .header(
                "x-custom",
                hyper::header::HeaderValue::from_bytes(b"x\xFF").unwrap(),
            )
            .body(())
            .unwrap();
        let data = logger.data(&req, None);
        assert_eq!(data.get("request_uri").map(String::as_str), Some("/%FF"));
        assert!(!data.contains_key("x-custom"));
    }
}
