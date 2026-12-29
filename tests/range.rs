mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rstest::rstest;

#[rstest]
fn get_file_range(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=0-6"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes 0-6/18");
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.headers().get("content-length").unwrap(), "7");
    assert_eq!(resp.text()?, "This is");
    Ok(())
}

#[rstest]
fn get_file_range_if_range(server: TestServer) -> Result<(), Error> {
    let url = format!("{}index.html", server.url());
    let head = fetch!(b"HEAD", &url).send()?;
    let etag = head.headers().get("etag").unwrap().clone();
    let resp = fetch!(b"GET", &url)
        .header("range", "bytes=0-6")
        .header("if-range", etag)
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes 0-6/18");
    assert_eq!(resp.text()?, "This is");

    let resp = fetch!(b"GET", &url)
        .header("range", "bytes=0-6")
        .header("if-range", "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-length").unwrap(), "18");
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn get_file_range_if_range_date_must_match_exactly(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §13.1.5: HTTP-date If-Range is true only on exact match with
    // Last-Modified (and only for strong validators), unlike If-Modified-Since.
    let url = format!("{}index.html", server.url());
    let head = fetch!(b"HEAD", &url).send()?;
    let etag = head.headers().get("etag").unwrap().to_str()?;
    let last_modified = head.headers().get("last-modified").unwrap().to_str()?;

    let resp = fetch!(b"GET", &url)
        .header("range", "bytes=0-6")
        .header("if-range", last_modified)
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes 0-6/18");
    assert_eq!(resp.text()?, "This is");

    // A future date must not be treated like If-Modified-Since.
    for date in [
        "Wed, 21 Oct 2099 07:28:00 GMT",
        "Wed, 21 Oct 2015 07:28:00 GMT",
    ] {
        let resp = fetch!(b"GET", &url)
            .header("range", "bytes=0-6")
            .header("if-range", date)
            .send()?;
        assert_eq!(resp.status(), 200, "date: {date}");
        assert!(resp.headers().get("content-range").is_none());
        assert_eq!(resp.headers().get("content-length").unwrap(), "18");
        assert_eq!(resp.text()?, "This is index.html");
    }

    // Weak entity tags cannot be used as If-Range validators.
    let weak_etag = format!("W/{etag}");
    let resp = fetch!(b"GET", &url)
        .header("range", "bytes=0-6")
        .header("if-range", weak_etag)
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn get_file_range_beyond(server: TestServer) -> Result<(), Error> {
    // last-pos beyond EOF is clamped to size - 1 (RFC 9110 §14.1.2)
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=12-20"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers().get("content-range").unwrap(),
        "bytes 12-17/18"
    );
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.headers().get("content-length").unwrap(), "6");
    assert_eq!(resp.text()?, "x.html");
    Ok(())
}

#[rstest]
fn get_file_range_suffix_beyond_eof(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §14.1.2: a suffix longer than the file selects the whole file
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=-65536"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers().get("content-range").unwrap(),
        "bytes 0-17/18"
    );
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.headers().get("content-length").unwrap(), "18");
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn get_empty_file_range_ignored(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §14.2: Range may be ignored when the selected representation
    // has no content, since a 206 cannot express a zero-length byte range.
    std::fs::write(server.path().join("empty.txt"), "")?;
    for range in ["bytes=-5", "bytes=0-", "bytes=0-0"] {
        let resp = fetch!(b"GET", format!("{}empty.txt", server.url()))
            .header("range", HeaderValue::from_str(range)?)
            .send()?;
        assert_eq!(resp.status(), 200, "range: {range}");
        assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
        assert_eq!(resp.headers().get("content-length").unwrap(), "0");
        assert!(resp.headers().get("content-range").is_none());
        assert_eq!(resp.text()?, "");
    }
    Ok(())
}

#[rstest]
fn get_file_range_invalid(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=20-"))
        .send()?;
    assert_eq!(resp.status(), 416);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes */18");
    Ok(())
}

#[rstest]
fn get_file_range_unknown_unit_ignored(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §14.2: MUST ignore a Range header with an unknown range unit
    // and respond as if Range were absent.
    for range in ["items=0-10", "items=abc", "bytes", "0-10", "=0-1"] {
        let resp = fetch!(b"GET", format!("{}index.html", server.url()))
            .header("range", HeaderValue::from_str(range)?)
            .send()?;
        assert_eq!(resp.status(), 200, "range: {range}");
        assert!(resp.headers().get("content-range").is_none());
        assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
        assert_eq!(resp.headers().get("content-length").unwrap(), "18");
        assert_eq!(resp.text()?, "This is index.html");
    }
    Ok(())
}

#[rstest]
fn get_file_range_case_insensitive_unit(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §14.1: range unit names are case-insensitive.
    for unit in ["Bytes", "BYTES", "bYtEs"] {
        let resp = fetch!(b"GET", format!("{}index.html", server.url()))
            .header("range", HeaderValue::from_str(&format!("{unit}=0-6"))?)
            .send()?;
        assert_eq!(resp.status(), 206, "unit: {unit}");
        assert_eq!(resp.headers().get("content-range").unwrap(), "bytes 0-6/18");
        assert_eq!(resp.headers().get("content-length").unwrap(), "7");
        assert_eq!(resp.text()?, "This is");
    }
    Ok(())
}

#[rstest]
fn get_file_range_invalid_bytes_syntax(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §14.2: an invalid ranges-specifier for a supported unit may
    // be rejected with 416.
    for range in ["bytes=foo", "bytes=10-1"] {
        let resp = fetch!(b"GET", format!("{}index.html", server.url()))
            .header("range", HeaderValue::from_str(range)?)
            .send()?;
        assert_eq!(resp.status(), 416, "range: {range}");
        assert_eq!(resp.headers().get("content-range").unwrap(), "bytes */18");
    }
    Ok(())
}

#[rstest]
fn get_file_range_last_pos_beyond_eof(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §14.1.2: last-pos >= size must be clamped to size - 1, not 416
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=0-19"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers().get("content-range").unwrap(),
        "bytes 0-17/18"
    );
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.headers().get("content-length").unwrap(), "18");
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn get_file_range_last_pos_at_eof(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=0-18"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers().get("content-range").unwrap(),
        "bytes 0-17/18"
    );
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.headers().get("content-length").unwrap(), "18");
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn get_file_range_last_pos_beyond_eof_middle(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=6-99"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers().get("content-range").unwrap(),
        "bytes 6-17/18"
    );
    assert_eq!(resp.headers().get("content-length").unwrap(), "12");
    assert_eq!(resp.text()?, "s index.html");
    Ok(())
}

#[rstest]
fn head_file_range_ignored(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §14.2: range handling is only defined for GET; HEAD must ignore
    // Range and return the ordinary 200 headers.
    for range in ["bytes=0-19", "bytes=0-6", "bytes=20-", "bytes=-0"] {
        let resp = fetch!(b"HEAD", format!("{}index.html", server.url()))
            .header("range", HeaderValue::from_str(range)?)
            .send()?;
        assert_eq!(resp.status(), 200, "range: {range}");
        assert!(resp.headers().get("content-range").is_none());
        assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
        assert_eq!(resp.headers().get("content-length").unwrap(), "18");
        assert_eq!(resp.text()?, "");
    }
    Ok(())
}

#[rstest]
fn get_file_multipart_range_last_pos_beyond_eof(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=0-19, 6-17"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");

    let content_type = resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()?
        .to_string();
    assert!(content_type.starts_with("multipart/byteranges; boundary="));

    let boundary = content_type.split_once('=').unwrap().1.trim_ascii_start();
    assert!(!boundary.is_empty());

    let body = resp.text()?;
    let parts = parse_multipart_body(&body, boundary);
    assert_eq!(parts.len(), 2);

    let (headers, body) = &parts[0];
    assert_eq!(headers.get("content-range").unwrap(), "bytes 0-17/18");
    assert_eq!(*body, "This is index.html");

    let (headers, body) = &parts[1];
    assert_eq!(headers.get("content-range").unwrap(), "bytes 6-17/18");
    assert_eq!(*body, "s index.html");

    Ok(())
}

#[rstest]
fn get_file_multipart_range_first_pos_beyond_eof(server: TestServer) -> Result<(), Error> {
    // RFC 9110 §14.1.1: a range set with at least one satisfiable range is
    // satisfiable, the unsatisfiable range (first-pos >= size) is skipped
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=0-19, 20-"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers().get("content-range").unwrap(),
        "bytes 0-17/18"
    );
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

fn parse_multipart_body<'a>(body: &'a str, boundary: &str) -> Vec<(HeaderMap, &'a str)> {
    body.split(&format!("--{boundary}"))
        .filter(|part| !part.is_empty() && *part != "--\r\n")
        .map(|part| {
            let (head, body) = part.trim_ascii().split_once("\r\n\r\n").unwrap();
            let headers = head
                .split("\r\n")
                .fold(HeaderMap::new(), |mut headers, header| {
                    let (key, value) = header.split_once(":").unwrap();
                    let key = HeaderName::from_bytes(key.as_bytes()).unwrap();
                    let value = HeaderValue::from_str(value.trim_ascii_start()).unwrap();
                    headers.insert(key, value);
                    headers
                });
            (headers, body)
        })
        .collect()
}

#[rstest]
fn get_file_multipart_range(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=0-11, 6-17"))
        .send()?;
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");

    let content_type = resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()?
        .to_string();
    assert!(content_type.starts_with("multipart/byteranges; boundary="));

    let boundary = content_type.split_once('=').unwrap().1.trim_ascii_start();
    assert!(!boundary.is_empty());

    let body = resp.text()?;
    let parts = parse_multipart_body(&body, boundary);
    assert_eq!(parts.len(), 2);

    let (headers, body) = &parts[0];
    assert_eq!(headers.get("content-range").unwrap(), "bytes 0-11/18");
    assert_eq!(*body, "This is inde");

    let (headers, body) = &parts[1];
    assert_eq!(headers.get("content-range").unwrap(), "bytes 6-17/18");
    assert_eq!(*body, "s index.html");

    Ok(())
}

#[rstest]
fn get_file_range_suffix_zero(server: TestServer) -> Result<(), Error> {
    // a zero-length suffix range is unsatisfiable (and used to underflow)
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=-0"))
        .send()?;
    assert_eq!(resp.status(), 416);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes */18");
    Ok(())
}

#[rstest]
fn get_file_multipart_range_too_many(server: TestServer) -> Result<(), Error> {
    // more than 32 ranges would let a client amplify a small request
    let ranges = (0..18)
        .map(|end| format!("0-{end}"))
        .chain((0..16).map(|end| format!("1-{end}")))
        .collect::<Vec<_>>()
        .join(",");
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", format!("bytes={ranges}"))
        .send()?;
    assert_eq!(resp.status(), 416);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes */18");
    Ok(())
}

#[rstest]
fn head_file_multipart_range_ignored(server: TestServer) -> Result<(), Error> {
    // HEAD must ignore Range and return the same headers as an ordinary HEAD.
    let resp = fetch!(b"HEAD", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=0-11, 6-17"))
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/html; charset=UTF-8"
    );
    assert!(resp.headers().get("content-range").is_none());
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.headers().get("content-length").unwrap(), "18");
    assert_eq!(resp.text()?, "");
    Ok(())
}

#[rstest]
fn get_file_multipart_range_large(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    // a range larger than the read buffer must be streamed back intact
    let data: String = (0..200_000u32)
        .map(|i| (b'a' + (i % 26) as u8) as char)
        .collect();
    let url = format!("{}big.txt", server.url());
    let resp = fetch!(b"PUT", &url).body(data.clone()).send()?;
    assert_eq!(resp.status(), 201);

    let resp = fetch!(b"GET", &url)
        .header(
            "range",
            HeaderValue::from_static("bytes=0-149999, 100000-199999"),
        )
        .send()?;
    assert_eq!(resp.status(), 206);

    let content_type = resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()?
        .to_string();
    let boundary = content_type.split_once('=').unwrap().1.trim_ascii_start();
    let body = resp.text()?;
    let parts = parse_multipart_body(&body, boundary);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].1, &data[0..150_000]);
    assert_eq!(parts[1].1, &data[100_000..200_000]);
    Ok(())
}

#[rstest]
fn get_file_multipart_range_invalid(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=20-30, 40-"))
        .send()?;
    assert_eq!(resp.status(), 416);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes */18");
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(resp.headers().get("content-length").unwrap(), "0");
    Ok(())
}

#[rstest]
fn get_file_multipart_range_skip_unsatisfiable(server: TestServer) -> Result<(), Error> {
    // only the satisfiable ranges of the set are served
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header(
            "range",
            HeaderValue::from_static("bytes=20-30, 0-6, -0, 8-12"),
        )
        .send()?;
    assert_eq!(resp.status(), 206);
    let content_type = resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()?
        .to_string();
    let boundary = content_type
        .strip_prefix("multipart/byteranges; boundary=")
        .unwrap();
    let body = resp.text()?;
    let parts = parse_multipart_body(&body, boundary);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].0.get("content-range").unwrap(), "bytes 0-6/18");
    assert_eq!(parts[0].1, "This is");
    assert_eq!(parts[1].0.get("content-range").unwrap(), "bytes 8-12/18");
    assert_eq!(parts[1].1, "index");
    Ok(())
}

#[rstest]
fn get_file_range_reversed(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=10-1"))
        .send()?;
    assert_eq!(resp.status(), 416);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes */18");
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    Ok(())
}

#[rstest]
fn get_file_multipart_range_reversed(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"GET", format!("{}index.html", server.url()))
        .header("range", HeaderValue::from_static("bytes=10-1,20-2"))
        .send()?;
    assert_eq!(resp.status(), 416);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes */18");
    assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
    Ok(())
}
