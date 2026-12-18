mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;
use serde_json::Value;
use std::fs;

fn write_matching_files(server: &TestServer, count: usize, prefix: &str) -> Result<(), Error> {
    for i in 0..count {
        fs::write(server.path().join(format!("{prefix}{i:04}.txt")), b"match")?;
    }
    Ok(())
}

#[rstest]
fn search_default_is_unlimited(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    write_matching_files(&server, 1005, "match-")?;
    let resp = reqwest::blocking::get(format!("{}?q=match-&json", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("x-dufs-search-truncated").is_none());
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(json["paths"].as_array().unwrap().len(), 1005);
    assert!(json.get("search_truncated").is_none());
    assert!(json.get("search_truncated_reason").is_none());
    Ok(())
}

#[rstest]
fn search_max_results_truncates_and_reports(
    #[with(&["-A", "--set", "search-max-results=10"])] server: TestServer,
) -> Result<(), Error> {
    write_matching_files(&server, 12, "match-")?;

    let resp = reqwest::blocking::get(format!("{}?q=match-&json", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        "max_results"
    );
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(json["paths"].as_array().unwrap().len(), 10);
    assert_eq!(json["search_truncated"], true);
    assert_eq!(json["search_truncated_reason"], "max_results");

    let resp = reqwest::blocking::get(format!("{}?q=match-", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        "max_results"
    );
    let json = utils::retrieve_json(&resp.text()?).unwrap();
    assert_eq!(json["search_truncated"], true);
    assert_eq!(json["search_truncated_reason"], "max_results");

    let resp = reqwest::blocking::get(format!("{}?q=match-&simple", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        "max_results"
    );
    let text = resp.text()?;
    assert_eq!(text.lines().filter(|line| !line.is_empty()).count(), 10);

    let resp = reqwest::blocking::get(format!("{}?q=match-&noscript", server.url()))?;
    assert_eq!(resp.status(), 200);
    let text = resp.text()?;
    assert!(
        text.contains("Search results may be incomplete because the result limit was reached."),
        "{text}"
    );
    Ok(())
}

#[rstest]
fn search_max_entries_truncates_and_reports(
    #[with(&["-A", "--set", "search-max-entries=1"])] server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?q=test&json", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        "max_entries"
    );
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(json["search_truncated"], true);
    assert_eq!(json["search_truncated_reason"], "max_entries");
    Ok(())
}

#[rstest]
fn search_timeout_truncates_and_reports(
    #[with(&["-A", "--set", "search-timeout=1ms"])] server: TestServer,
) -> Result<(), Error> {
    write_matching_files(&server, 400, "hit-")?;
    let resp = reqwest::blocking::get(format!("{}?q=hit-&json", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        "timeout"
    );
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(json["search_truncated"], true);
    assert_eq!(json["search_truncated_reason"], "timeout");
    assert!(json["paths"].as_array().unwrap().len() <= 400);
    Ok(())
}

#[rstest]
fn search_max_results_exact_match_is_conservatively_reported(
    #[with(&["-A", "--set", "search-max-results=10"])] server: TestServer,
) -> Result<(), Error> {
    write_matching_files(&server, 10, "match-")?;

    let resp = reqwest::blocking::get(format!("{}?q=match-&json", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-dufs-search-truncated").unwrap(),
        "max_results"
    );
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(json["paths"].as_array().unwrap().len(), 10);
    assert_eq!(json["search_truncated"], true);
    assert_eq!(json["search_truncated_reason"], "max_results");
    Ok(())
}

#[rstest]
fn search_max_results_below_limit_is_complete(
    #[with(&["-A", "--set", "search-max-results=10"])] server: TestServer,
) -> Result<(), Error> {
    write_matching_files(&server, 9, "match-")?;

    let resp = reqwest::blocking::get(format!("{}?q=match-&json", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("x-dufs-search-truncated").is_none());
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert_eq!(json["paths"].as_array().unwrap().len(), 9);
    assert!(json.get("search_truncated").is_none());
    assert!(json.get("search_truncated_reason").is_none());
    Ok(())
}
