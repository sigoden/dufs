mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use jiff::{fmt::rfc2822, Span};
use reqwest::header::{
    HeaderName, ACCEPT_RANGES, CACHE_CONTROL, ETAG, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH,
    IF_UNMODIFIED_SINCE, LAST_MODIFIED,
};
use reqwest::{Method, StatusCode};
use rstest::rstest;

#[rstest]
#[case(IF_UNMODIFIED_SINCE, 1, StatusCode::OK)]
#[case(IF_UNMODIFIED_SINCE, 0, StatusCode::OK)]
#[case(IF_UNMODIFIED_SINCE, -1, StatusCode::PRECONDITION_FAILED)]
#[case(IF_MODIFIED_SINCE, 1, StatusCode::NOT_MODIFIED)]
#[case(IF_MODIFIED_SINCE, 0, StatusCode::NOT_MODIFIED)]
#[case(IF_MODIFIED_SINCE, -1, StatusCode::OK)]
fn get_file_with_if_modified_since_condition(
    #[case] header_condition: HeaderName,
    #[case] duration_after_file_modified: i64,
    #[case] expected_code: StatusCode,
    server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", format!("{}index.html", server.url())).send()?;

    let last_modified = resp
        .headers()
        .get(LAST_MODIFIED)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| rfc2822::parse(s).ok())
        .expect("Received no valid last modified header");

    let req_modified_time = last_modified
        .checked_add(Span::new().days(duration_after_file_modified))?
        .strftime("%a, %d %b %Y %T GMT")
        .to_string();

    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header(header_condition, req_modified_time)
        .send()?;

    assert_eq!(resp.status(), expected_code);
    Ok(())
}

fn same_etag(etag: &str) -> String {
    etag.to_owned()
}

fn different_etag(etag: &str) -> String {
    format!("{etag}1234")
}

#[rstest]
#[case(IF_MATCH, same_etag, StatusCode::OK)]
#[case(IF_MATCH, different_etag, StatusCode::PRECONDITION_FAILED)]
#[case(IF_NONE_MATCH, same_etag, StatusCode::NOT_MODIFIED)]
#[case(IF_NONE_MATCH, different_etag, StatusCode::OK)]
fn get_file_with_etag_match(
    #[case] header_condition: HeaderName,
    #[case] etag_modifier: fn(&str) -> String,
    #[case] expected_code: StatusCode,
    server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", format!("{}index.html", server.url())).send()?;

    let etag = resp
        .headers()
        .get(ETAG)
        .and_then(|h| h.to_str().ok())
        .expect("Received no valid etag header");

    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header(header_condition, etag_modifier(etag))
        .send()?;

    assert_eq!(resp.status(), expected_code);
    Ok(())
}

#[rstest]
#[case(Method::GET, IF_NONE_MATCH, ETAG)]
#[case(Method::HEAD, IF_NONE_MATCH, ETAG)]
#[case(Method::GET, IF_MODIFIED_SINCE, LAST_MODIFIED)]
#[case(Method::HEAD, IF_MODIFIED_SINCE, LAST_MODIFIED)]
fn not_modified_preserves_cache_headers(
    #[case] method: Method,
    #[case] condition: HeaderName,
    #[case] validator: HeaderName,
    server: TestServer,
) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let client = reqwest::blocking::Client::new();
    let initial = client.get(&url).send()?;
    assert_eq!(initial.status(), StatusCode::OK);
    let etag = initial.headers()[ETAG].clone();
    let last_modified = initial.headers()[LAST_MODIFIED].clone();
    let cache_control = initial.headers()[CACHE_CONTROL].clone();
    let accept_ranges = initial.headers()[ACCEPT_RANGES].clone();
    let validator = initial.headers()[validator].clone();

    let resp = client
        .request(method, &url)
        .header(condition, validator)
        .send()?;

    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(resp.headers().get(ETAG), Some(&etag));
    assert_eq!(resp.headers().get(LAST_MODIFIED), Some(&last_modified));
    assert_eq!(resp.headers().get(CACHE_CONTROL), Some(&cache_control));
    assert_eq!(resp.headers().get(ACCEPT_RANGES), Some(&accept_ranges));
    assert!(resp.bytes()?.is_empty());
    Ok(())
}
