use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

#[macro_export]
macro_rules! assert_resp_paths {
    ($resp:ident) => {
        assert_resp_paths!($resp, self::fixtures::root_entries())
    };
    ($resp:ident, $files:expr) => {{
        assert_eq!($resp.status(), 200);
        let body = $resp.text()?;
        let mut paths = self::utils::retrieve_index_paths(&body);
        let mut expected: Vec<String> = $files.iter().map(|v| v.to_string()).collect();
        paths.sort();
        expected.sort();
        assert_eq!(paths, expected);
    }};
}

#[macro_export]
macro_rules! fetch {
    ($method:expr, $url:expr) => {
        reqwest::blocking::Client::new().request(reqwest::Method::from_bytes($method)?, $url)
    };
}

#[allow(dead_code)]
pub fn retrieve_index_paths(content: &str) -> Vec<String> {
    let value = retrieve_json(content).unwrap();
    value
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
        .collect()
}

/// Collect a directory tree as `{ "relative/path": bytes }`, using `/` separators
/// and trailing `/` for directory entries.
#[allow(dead_code)]
pub fn collect_dir_entries(root: &Path) -> std::io::Result<HashMap<String, Vec<u8>>> {
    fn walk(
        path: &Path,
        root: &Path,
        entries: &mut HashMap<String, Vec<u8>>,
    ) -> std::io::Result<()> {
        for entry in std::fs::read_dir(path)? {
            let path = entry?.path();
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace(std::path::MAIN_SEPARATOR, "/");
            if path.is_dir() {
                entries.insert(format!("{relative}/"), Vec::new());
                walk(&path, root, entries)?;
            } else {
                entries.insert(relative, std::fs::read(&path)?);
            }
        }
        Ok(())
    }

    let mut entries = HashMap::new();
    walk(root, root, &mut entries)?;
    Ok(entries)
}

/// Names a root-level search for `query` must return, derived from the
/// filesystem rather than from the server implementation.
#[allow(dead_code)]
pub fn expected_search_paths(root: &Path, query: &str) -> std::io::Result<Vec<String>> {
    let query = query.to_lowercase();
    let mut paths: Vec<String> = collect_dir_entries(root)?
        .into_keys()
        .filter(|path| !path.ends_with('/'))
        .filter(|path| {
            path.rsplit('/')
                .next()
                .unwrap()
                .to_lowercase()
                .contains(&query)
        })
        .collect();
    paths.sort();
    Ok(paths)
}

/// Parse all ZIP entries and reject duplicate entry names.
#[allow(dead_code)]
pub fn read_zip_entries(
    bytes: &[u8],
) -> Result<HashMap<String, Vec<u8>>, Box<dyn std::error::Error>> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
    let mut entries = HashMap::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.to_string();
        let mut content = Vec::new();
        entry.read_to_end(&mut content)?;
        assert!(
            entries.insert(name.clone(), content).is_none(),
            "duplicate ZIP entry `{name}`"
        );
    }
    Ok(entries)
}

#[allow(dead_code)]
pub fn error_code(resp: &reqwest::blocking::Response) -> Option<&str> {
    resp.headers()
        .get("x-dufs-error-code")
        .and_then(|v| v.to_str().ok())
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
pub fn junction_dir(link: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    let output = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "mklink /J failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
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
