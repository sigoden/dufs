use std::{
    collections::HashMap,
    fmt::Write as _,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use jiff::{tz::Offset, ZonedDateTime};

use crate::{auth::get_auth_user, server::Request, utils::decode_uri};

pub const DEFAULT_LOG_FORMAT: &str =
    r#"$time_iso8601 $log_level - $remote_addr "$request" $status"#;

#[derive(Debug, Clone, PartialEq)]
pub struct HttpLogger {
    elements: Vec<LogElement>,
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
    pub fn data(&self, req: &Request) -> HashMap<String, String> {
        let mut data = HashMap::default();
        let mut request_vars_inserted = false;
        for element in &self.elements {
            match element {
                LogElement::Variable(name) => match name.as_str() {
                    "request" | "request_method" | "request_uri" => {
                        if request_vars_inserted {
                            continue;
                        }
                        request_vars_inserted = true;
                        let uri = req.uri().to_string();
                        let decoded_uri = decode_uri(&uri)
                            .map(std::borrow::Cow::into_owned)
                            .unwrap_or(uri);
                        data.entry("request".to_string())
                            .or_insert_with(|| format!("{} {decoded_uri}", req.method()));
                        data.entry("request_method".to_string())
                            .or_insert_with(|| req.method().to_string());
                        data.entry("request_uri".to_string())
                            .or_insert_with(|| decoded_uri);
                    }
                    "remote_user" => {
                        if let Some(user) =
                            req.headers().get("authorization").and_then(get_auth_user)
                        {
                            data.insert(name.to_string(), user);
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
        let now = ZonedDateTime::now();
        let time_local = now.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string();
        let time_iso8601 = if now.offset() == Offset::UTC {
            now.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
        } else {
            time_local.clone()
        };
        let msec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| format!("{:.3}", d.as_secs_f64()))
            .unwrap_or_default();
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
        Ok(Self { elements })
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
