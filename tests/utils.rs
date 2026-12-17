use base64::{engine::general_purpose::STANDARD, Engine as _};
use indexmap::IndexSet;
use serde_json::Value;

#[macro_export]
macro_rules! assert_resp_paths {
    ($resp:ident) => {
        assert_resp_paths!($resp, self::fixtures::FILES)
    };
    ($resp:ident, $files:expr) => {
        assert_eq!($resp.status(), 200);
        let body = $resp.text()?;
        let paths = self::utils::retrieve_index_paths(&body);
        assert!(!paths.is_empty());
        for file in $files {
            assert!(paths.contains(&file.to_string()));
        }
    };
}

#[macro_export]
macro_rules! fetch {
    ($method:literal, $url:expr) => {
        reqwest::blocking::Client::new().request(reqwest::Method::from_bytes($method)?, $url)
    };
}

#[allow(dead_code)]
pub fn retrieve_index_paths(content: &str) -> IndexSet<String> {
    let value = retrieve_json(content).unwrap();
    let paths = value
        .get("paths")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|v| {
            let name = v.get("name")?.as_str()?;
            let path_type = v.get("path_type")?.as_str()?;
            if path_type.ends_with("Dir") {
                Some(format!("{name}/"))
            } else {
                Some(name.to_owned())
            }
        })
        .collect();
    paths
}

#[allow(dead_code)]
pub fn retrieve_edit_file(content: &str) -> Option<bool> {
    let value = retrieve_json(content).unwrap();
    let value = value.get("editable").unwrap();
    Some(value.as_bool().unwrap())
}

#[allow(dead_code)]
pub type HttpHeaders = Vec<(String, String)>;

#[allow(dead_code)]
pub type HttpResponseHead = (u16, HttpHeaders);

#[allow(dead_code)]
pub fn read_http_response_head(
    reader: &mut std::io::BufReader<std::net::TcpStream>,
) -> Result<HttpResponseHead, Box<dyn std::error::Error>> {
    use std::io::{BufRead, Read};

    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    assert!(n > 0, "unexpected EOF reading HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing HTTP status code")?
        .parse()?;

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse()?;
            }
            headers.push((key, val));
        }
    }
    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body)?;
    }
    Ok((status, headers))
}

#[allow(dead_code)]
pub fn encode_uri(v: &str) -> String {
    let parts: Vec<_> = v.split('/').map(urlencoding::encode).collect();
    parts.join("/")
}

#[allow(dead_code)]
pub fn fs_folds_case(path: &std::path::Path) -> bool {
    let probe = path.join("DufsCaseProbe.dufs");
    if std::fs::write(&probe, b"").is_err() {
        return false;
    }
    let folded = path.join("DUFSCASEPROBE.DUFS").exists();
    let _ = std::fs::remove_file(&probe);
    folded
}

#[cfg(windows)]
#[allow(dead_code)]
pub fn short_name(path: &std::path::Path) -> Option<String> {
    let output = std::process::Command::new("cmd")
        .arg("/C")
        .arg(format!("for %I in (\"{}\") do @echo %~sI", path.display()))
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let short = String::from_utf8(output.stdout).ok()?;
    let name = std::path::Path::new(short.trim())
        .file_name()?
        .to_str()?
        .to_string();
    name.contains('~').then_some(name)
}

#[allow(dead_code)]
pub fn retrieve_json(content: &str) -> Option<Value> {
    let lines: Vec<&str> = content.lines().collect();
    let start_tag = "<template id=\"index-data\">";
    let end_tag = "</template>";

    let line = lines.iter().find(|v| v.contains(start_tag))?;

    let start_index = line.find(start_tag)?;
    let start_content_index = start_index + start_tag.len();

    let end_index = line[start_content_index..].find(end_tag)?;
    let end_content_index = start_content_index + end_index;

    let value = &line[start_content_index..end_content_index];
    let value = STANDARD.decode(value).ok()?;
    let value = serde_json::from_slice(&value).ok()?;

    Some(value)
}
