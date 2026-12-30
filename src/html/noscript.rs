use crate::{
    server::{IndexData, PathItem, PathType, SearchTruncationReason, MAX_SUBPATHS_COUNT},
    utils::encode_uri,
};

use jiff::Timestamp;
use std::fmt::Write as _;
use xml::escape::escape_str_pcdata;

pub fn detect_noscript(user_agent: &str) -> bool {
    const NOSCRIPT_USER_AGENTS: [&str; 8] = [
        "lynx/", "w3m/", "links ", "elinks/", "curl/", "wget/", "httpie/", "aria2/",
    ];
    if user_agent.is_ascii() {
        let bytes = user_agent.as_bytes();
        NOSCRIPT_USER_AGENTS.iter().any(|prefix| {
            bytes.len() >= prefix.len()
                && bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        })
    } else {
        let lower = user_agent.to_lowercase();
        NOSCRIPT_USER_AGENTS
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    }
}

pub fn generate_noscript_html(data: &IndexData) -> String {
    let mut html = String::new();
    let title = format!("Index of {}", escape_str_pcdata(&data.href));

    let _ = writeln!(html, "<html>");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<title>{title}</title>");
    html.push_str(
        r"<style>
  td {
    padding: 0.2rem;
    text-align: left;
  }
  td:nth-child(3) {
    text-align: right;
  }
</style>
",
    );
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body>");
    let _ = writeln!(html, "<h1>{title}</h1>");
    if data.search_truncated == Some(true) {
        let message = match data.search_truncated_reason {
            Some(SearchTruncationReason::MaxResults) => {
                "Search results may be incomplete because the result limit was reached."
            }
            Some(SearchTruncationReason::MaxEntries) => {
                "Search results may be incomplete because the directory traversal limit was reached."
            }
            Some(SearchTruncationReason::Timeout) => {
                "Search results may be incomplete because the search timed out."
            }
            None => "Search results may be incomplete because a server search limit was reached.",
        };
        let _ = writeln!(
            html,
            "<p class=\"search-notice\">{}</p>",
            escape_str_pcdata(message)
        );
    }
    let _ = writeln!(html, "<table>");
    let _ = writeln!(html, "  <tbody>");
    html.push_str("    <tr><td><a href=\"../?noscript\">../</a></td><td></td><td></td></tr>\n");

    for path in &data.paths {
        render_path_item(&mut html, path);
    }

    let _ = writeln!(html, "  </tbody>");
    let _ = writeln!(html, "</table>");
    let _ = writeln!(html, "</body>");

    html
}

fn render_path_item(html: &mut String, path: &PathItem) {
    let mut href = encode_uri(&path.name);
    let mut name = escape_str_pcdata(&path.name).to_string();
    if path.path_type.is_dir() {
        href.push_str("/?noscript");
        name.push('/');
    }
    let mtime = format_mtime(path.mtime).unwrap_or_default();
    let size = format_size(path.size, path.path_type);

    let _ = writeln!(
        html,
        "    <tr><td><a href=\"{href}\">{name}</a></td><td>{mtime}</td><td>{size}</td></tr>"
    );
}

fn format_mtime(mtime: u64) -> Option<String> {
    let datetime = Timestamp::from_millisecond(mtime as i64).ok()?;
    Some(datetime.strftime("%Y-%m-%dT%H:%M:%S.%3fZ").to_string())
}

fn format_size(size: u64, path_type: PathType) -> String {
    if path_type.is_dir() {
        let unit = if size == 1 { "item" } else { "items" };
        if size >= MAX_SUBPATHS_COUNT {
            format!(">{} {unit}", MAX_SUBPATHS_COUNT - 1)
        } else {
            format!("{size} {unit}")
        }
    } else if size == 0 {
        "0 B".to_string()
    } else {
        const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
        let i = (size as f64).log2() / 10.0;
        let i = i.floor() as usize;

        if i >= UNITS.len() {
            // Handle extremely large numbers beyond Terabytes
            return format!("{:.2} PB", size as f64 / 1024.0f64.powi(5));
        }

        let size = size as f64 / 1024.0f64.powi(i as i32);
        format!("{:.2} {}", size, UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::DataKind;

    #[test]
    fn detect_noscript_matches_prefixes_case_insensitively() {
        for ua in [
            "curl/8.0",
            "CURL/8.0",
            "Wget/1.21",
            "HTTPie/3",
            "Lynx/2.9",
            "ELinks/0.12",
            "links 2.0",
            "aria2/1.36",
            "w3m/0.5",
        ] {
            assert!(detect_noscript(ua), "{ua}");
        }
        assert!(!detect_noscript("Mozilla/5.0 Firefox/120"));
        assert!(!detect_noscript(""));
        // Non-ASCII user agents still use the same lowercasing behavior.
        assert!(detect_noscript("CURL/8.0 中文"));
    }

    #[test]
    fn noscript_renders_truncation_reasons_and_size_limits() {
        let path = |name: &str, size: u64, path_type: PathType| PathItem {
            path_type,
            name: name.to_string(),
            mtime: 0,
            size,
            etag: None,
            allow_upload: false,
            allow_delete: false,
            readonly_descendant: false,
        };
        let make_data = |reason: Option<SearchTruncationReason>, paths: Vec<PathItem>| IndexData {
            href: "/".to_string(),
            kind: DataKind::Index,
            uri_prefix: "/".to_string(),
            sort: crate::cli::SortBy::Name,
            order: crate::cli::SortOrder::Asc,
            upload_concurrency: 1,
            allow_upload: false,
            allow_delete: false,
            allow_search: false,
            allow_archive: false,
            dir_exists: true,
            auth: false,
            user: None,
            paths,
            search_truncated: Some(true),
            search_truncated_reason: reason,
        };

        for (reason, notice) in [
            (
                Some(SearchTruncationReason::MaxResults),
                "result limit was reached",
            ),
            (
                Some(SearchTruncationReason::MaxEntries),
                "directory traversal limit was reached",
            ),
            (Some(SearchTruncationReason::Timeout), "search timed out"),
            (None, "server search limit was reached"),
        ] {
            let html = generate_noscript_html(&make_data(reason, vec![]));
            assert!(html.contains(notice), "missing `{notice}`");
        }

        let html = generate_noscript_html(&make_data(
            None,
            vec![
                path("bigdir", MAX_SUBPATHS_COUNT, PathType::Dir),
                path("huge.bin", 1024u64.pow(5) * 2, PathType::File),
            ],
        ));
        assert!(html.contains(&format!(">{} items", MAX_SUBPATHS_COUNT - 1)));
        assert!(html.contains("2.00 PB"));
        assert_eq!(format_mtime(i64::MAX as u64), None);
    }
}
