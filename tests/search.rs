mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;

fn write_matching_files(
    server: &TestServer,
    count: usize,
    prefix: &str,
) -> Result<Vec<String>, Error> {
    let mut names = Vec::with_capacity(count);
    for i in 0..count {
        let name = format!("{prefix}{i:04}.txt");
        fs::write(server.path().join(&name), b"match")?;
        names.push(name);
    }
    Ok(names)
}

fn assert_unique<T: std::hash::Hash + Eq + Clone + std::fmt::Debug>(items: &[T]) {
    let unique: HashSet<T> = items.iter().cloned().collect();
    assert_eq!(unique.len(), items.len(), "duplicate result in {items:?}");
}

fn json_path_names_from_value(json: &Value) -> Vec<String> {
    json["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path["name"].as_str().unwrap().to_owned())
        .collect()
}

fn assert_truncated_search(
    resp: reqwest::blocking::Response,
    reason: &str,
    allowed: &[String],
    max_len: Option<usize>,
) -> Result<(), Error> {
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        reason
    );
    let text = resp.text()?;
    let json: Value = serde_json::from_str(&text)?;
    assert_eq!(json["search_truncated"], true);
    assert_eq!(json["search_truncated_reason"], reason);
    let names = json_path_names_from_value(&json);
    if let Some(max_len) = max_len {
        assert!(names.len() <= max_len, "{names:?}");
    }
    assert_unique(&names);
    assert!(names.iter().all(|name| allowed.contains(name)));
    Ok(())
}

#[rstest]
#[case::default_unlimited(&["-A"], 1005, None)]
#[case::exact_limit(&["-A", "--set", "search-max-results=10"], 10, Some("max_results"))]
#[case::below_limit(&["-A", "--set", "search-max-results=10"], 9, None)]
fn search_completeness(
    #[case] args: &[&str],
    #[case] count: usize,
    #[case] truncated: Option<&str>,
) -> Result<(), Error> {
    let server = server(args);
    let mut expected = write_matching_files(&server, count, "match-")?;
    expected.sort();

    let resp = reqwest::blocking::get(format!("{}?q=match-&json", server.url()))?;
    assert_eq!(resp.status(), 200);
    match truncated {
        Some(reason) => assert_eq!(
            resp.headers().get("x-dufs-search-truncated").unwrap(),
            reason
        ),
        None => assert!(resp.headers().get("x-dufs-search-truncated").is_none()),
    }
    let text = resp.text()?;
    let json: Value = serde_json::from_str(&text)?;
    assert_eq!(json["paths"].as_array().unwrap().len(), count);
    match truncated {
        Some(reason) => {
            assert_eq!(json["search_truncated"], true);
            assert_eq!(json["search_truncated_reason"], reason);
        }
        None => {
            assert!(json.get("search_truncated").is_none());
            assert!(json.get("search_truncated_reason").is_none());
        }
    }
    let mut actual = json_path_names_from_value(&json);
    actual.sort();
    assert_eq!(actual, expected);
    Ok(())
}

#[rstest]
fn search_max_results_truncates_and_reports(
    #[with(&["-A", "--set", "search-max-results=10"])] server: TestServer,
) -> Result<(), Error> {
    let generated = write_matching_files(&server, 12, "match-")?;

    let resp = reqwest::blocking::get(format!("{}?q=match-&json", server.url()))?;
    assert_truncated_search(resp, "max_results", &generated, Some(10))?;

    let resp = reqwest::blocking::get(format!("{}?q=match-", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        "max_results"
    );
    let body = resp.text()?;
    let json = utils::retrieve_json(&body).unwrap();
    assert_eq!(json["search_truncated"], true);
    assert_eq!(json["search_truncated_reason"], "max_results");
    let names = json_path_names_from_value(&json);
    assert_unique(&names);
    assert!(names.iter().all(|name| generated.contains(name)));

    let resp = reqwest::blocking::get(format!("{}?q=match-&simple", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        "max_results"
    );
    let text = resp.text()?;
    let lines: Vec<String> = text
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 10);
    assert_unique(&lines);
    assert!(lines.iter().all(|line| generated.contains(line)));

    let resp = reqwest::blocking::get(format!("{}?q=match-&noscript", server.url()))?;
    assert_eq!(resp.status(), 200);
    let text = resp.text()?;
    assert!(
        text.contains("Search results may be incomplete because the result limit was reached."),
        "{text}"
    );
    let rows: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("<a href=\"match-"))
        .collect();
    assert_eq!(rows.len(), 10);
    Ok(())
}

#[rstest]
fn search_max_entries_truncates_and_reports(
    #[with(&["-A", "--set", "search-max-entries=1"])] server: TestServer,
) -> Result<(), Error> {
    let expected = utils::expected_search_paths(server.path(), "test")?;
    let resp = reqwest::blocking::get(format!("{}?q=test&json", server.url()))?;
    assert_truncated_search(resp, "max_entries", &expected, Some(1))
}

#[rstest]
fn search_timeout_truncates_and_reports(
    #[with(&["-A", "--set", "search-timeout=1ms"])] server: TestServer,
) -> Result<(), Error> {
    let generated = write_matching_files(&server, 400, "hit-")?;
    let resp = reqwest::blocking::get(format!("{}?q=hit-&json", server.url()))?;
    assert_truncated_search(resp, "timeout", &generated, Some(400))
}

#[rstest]
#[case::decomposed_name("Re\u{301}sume\u{301}.txt", "r\u{e9}sum\u{e9}", true)]
#[case::decomposed_query("R\u{e9}sum\u{e9}.txt", "re\u{301}sume\u{301}", true)]
#[case::decomposed_hangul("\u{1107}\u{1169}\u{1100}\u{1169}.txt", "\u{bcf4}\u{ace0}", true)]
#[case::exact_name_with_final_sigma("ΟΔΟΣ.txt", "ΟΔΟΣ", true)]
#[case::sharp_s_name("Straße.txt", "strasse", true)]
#[case::sharp_s_query("STRASSE.txt", "straße", true)]
#[case::base_letter_in_decomposed_name("Re\u{301}sume\u{301}.txt", "resume", false)]
#[case::base_letter_prefix_of_decomposed_name("Cafe\u{301}.txt", "cafe", true)]
#[case::other_accent("Re\u{301}sume\u{301}.txt", "r\u{e8}sum\u{e8}", false)]
fn search_matches_equivalent_unicode_names(
    #[with(&["-A"])] server: TestServer,
    #[case] name: &str,
    #[case] query: &str,
    #[case] found: bool,
) -> Result<(), Error> {
    fs::write(server.path().join(name), b"match")?;

    let mut url = server.url();
    url.query_pairs_mut()
        .append_pair("q", query)
        .append_pair("json", "");
    let json: Value = serde_json::from_str(&reqwest::blocking::get(url)?.text()?)?;
    let expected: Vec<String> = found.then(|| name.to_owned()).into_iter().collect();
    assert_eq!(json_path_names_from_value(&json), expected);
    Ok(())
}
