mod fixtures;
mod utils;

use chrono::{DateTime, Duration};
use fixtures::{server, Error, TestServer, FILES};
use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH, IF_UNMODIFIED_SINCE, LAST_MODIFIED};
use rstest::rstest;
use xml::escape::escape_str_pcdata;

fn file_etag(server: &TestServer, name: &str) -> Result<String, Error> {
    let resp = fetch!(b"HEAD", format!("{}{}", server.url(), name)).send()?;
    Ok(resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("Received no valid etag header")
        .to_owned())
}

fn file_last_modified(server: &TestServer, name: &str) -> Result<String, Error> {
    let resp = fetch!(b"HEAD", format!("{}{}", server.url(), name)).send()?;
    Ok(resp
        .headers()
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .expect("Received no valid last modified header")
        .to_owned())
}

#[rstest]
fn propfind_dir(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    assert!(body.contains("<D:displayname>dir1</D:displayname>"));
    for f in FILES {
        assert!(body.contains(&format!("<D:href>/dir1/{}</D:href>", utils::encode_uri(f))));
        assert!(body.contains(&format!(
            "<D:displayname>{}</D:displayname>",
            escape_str_pcdata(f)
        )));
    }
    Ok(())
}

#[rstest]
fn propfind_dir_depth0(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("depth", "0")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    assert!(body.contains("<D:displayname>dir1</D:displayname>"));
    assert_eq!(
        body.lines()
            .filter(|v| *v == "<D:status>HTTP/1.1 200 OK</D:status>")
            .count(),
        1
    );
    Ok(())
}

#[rstest]
fn propfind_dir_depth2(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("depth", "2")
        .send()?;
    assert_eq!(resp.status(), 400);
    let body = resp.text()?;
    assert_eq!(body, "Invalid depth: only 0 and 1 are allowed.");
    Ok(())
}

#[rstest]
fn propfind_dir_depth_infinity(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("depth", "infinity")
        .send()?;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/xml; charset=utf-8")
    );
    let body = resp.text()?;
    assert!(body.contains("<D:propfind-finite-depth/>"));
    Ok(())
}

#[rstest]
fn propfind_404(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn propfind_double_slash(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", server.url()).send()?;
    assert_eq!(resp.status(), 207);
    Ok(())
}

#[rstest]
fn propfind_file(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    assert!(body.contains("<D:displayname>test.html</D:displayname>"));
    assert_eq!(
        body.lines()
            .filter(|v| *v == "<D:status>HTTP/1.1 200 OK</D:status>")
            .count(),
        1
    );
    Ok(())
}

#[rstest]
fn propfind_file_getetag(server: TestServer) -> Result<(), Error> {
    let etag = file_etag(&server, "test.html")?;
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header("depth", "0")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains(&format!("<D:getetag>{etag}</D:getetag>")));
    Ok(())
}

#[rstest]
fn propfind_dir_getetag(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;

    for name in ["dir1/test.txt", "dir1/test.html", "dir1/index.html"] {
        let etag = file_etag(&server, name)?;
        assert!(
            body.contains(&format!("<D:getetag>{etag}</D:getetag>")),
            "missing getetag for {name}"
        );
    }
    Ok(())
}

#[rstest]
fn propfind_getetag_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}test.txt", server.url()))
        .header("depth", "0")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    let etag = body
        .split("<D:getetag>")
        .nth(1)
        .and_then(|v| v.split("</D:getetag>").next())
        .expect("PROPFIND response has no getetag");

    let resp = fetch!(b"PUT", format!("{}test.txt", server.url()))
        .header(IF_MATCH, etag)
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 201);

    let new_etag = file_etag(&server, "test.txt")?;
    assert_ne!(etag, new_etag.as_str());
    Ok(())
}

#[rstest]
fn proppatch_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    Ok(())
}

#[rstest]
fn proppatch_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn mkcol_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url())).send()?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn mkcol_not_allow_upload(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url())).send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn mkcol_already_exists(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 405);
    Ok(())
}

#[rstest]
fn copy_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn copy_not_allow_upload(server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn copy_no_overwrite_without_delete(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let dest_url = format!("{}test.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    Ok(())
}

#[rstest]
fn copy_overwrite_false(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}test.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.html");
    Ok(())
}

#[rstest]
fn copy_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}404", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn move_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.status(), 200);
    let resp = reqwest::blocking::get(origin_url)?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn move_not_allow_upload(#[with(&["--allow-delete"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn move_not_allow_delete(#[with(&["--allow-upload"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn move_overwrite_false(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let dest_url = format!("{}index.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}test.txt", server.url()))
        .header("Destination", &dest_url)
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&dest_url)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");
    let resp = reqwest::blocking::get(format!("{}test.txt", server.url()))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");
    Ok(())
}

#[rstest]
fn move_overwrite_false_missing_destination(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.status(), 200);
    let resp = reqwest::blocking::get(format!("{}test.html", server.url()))?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn move_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}404", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn lock_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    Ok(())
}

#[rstest]
fn lock_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn unlock_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn unlock_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn put_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"PUT", &url)
        .header(IF_MATCH, "\"stale\"")
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 412);

    let resp = fetch!(b"PUT", &url)
        .header(IF_MATCH, etag.as_str())
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 201);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.text()?, "changed");
    Ok(())
}

#[rstest]
fn put_if_none_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());

    let resp = fetch!(b"PUT", &url)
        .header(IF_NONE_MATCH, "*")
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 412);

    let new_url = format!("{}new.txt", server.url());
    let resp = fetch!(b"PUT", &new_url)
        .header(IF_NONE_MATCH, "*")
        .body("new")
        .send()?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn put_if_unmodified_since(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let last_modified = file_last_modified(&server, "test.txt")?;
    let modified_at = DateTime::parse_from_rfc2822(&last_modified)?;
    let stale = (modified_at - Duration::days(1))
        .format("%a, %d %b %Y %T GMT")
        .to_string();

    let resp = fetch!(b"PUT", &url)
        .header(IF_UNMODIFIED_SINCE, stale)
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 412);

    let resp = fetch!(b"PUT", &url)
        .header(IF_UNMODIFIED_SINCE, last_modified)
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn delete_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"DELETE", &url)
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 200);

    let resp = fetch!(b"DELETE", &url)
        .header(IF_MATCH, etag.as_str())
        .send()?;
    assert_eq!(resp.status(), 204);
    Ok(())
}

#[rstest]
fn copy_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let new_url = format!("{}test2.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"COPY", &url)
        .header("Destination", &new_url)
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&new_url)?;
    assert_eq!(resp.status(), 404);

    let resp = fetch!(b"COPY", &url)
        .header("Destination", &new_url)
        .header(IF_MATCH, etag.as_str())
        .send()?;
    assert_eq!(resp.status(), 204);
    Ok(())
}

#[rstest]
fn move_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.txt", server.url());
    let new_url = format!("{}test2.txt", server.url());
    let etag = file_etag(&server, "test.txt")?;

    let resp = fetch!(b"MOVE", &url)
        .header("Destination", &new_url)
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 200);

    let resp = fetch!(b"MOVE", &url)
        .header("Destination", &new_url)
        .header(IF_MATCH, etag.as_str())
        .send()?;
    assert_eq!(resp.status(), 204);
    Ok(())
}

#[rstest]
fn mkcol_if_match_missing(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url()))
        .header(IF_MATCH, "*")
        .send()?;
    assert_eq!(resp.status(), 412);
    Ok(())
}

#[rstest]
fn mkcol_if_none_match_missing(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url()))
        .header(IF_NONE_MATCH, "*")
        .send()?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn propfind_if_none_match(server: TestServer) -> Result<(), Error> {
    let etag = file_etag(&server, "test.html")?;
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url()))
        .header(IF_NONE_MATCH, etag.as_str())
        .send()?;
    assert_eq!(resp.status(), 412);
    Ok(())
}

#[rstest]
fn proppatch_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .header(IF_MATCH, "\"stale\"")
        .send()?;
    assert_eq!(resp.status(), 412);
    Ok(())
}

#[rstest]
fn patch_if_match(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let etag = file_etag(&server, "test.txt")?;
    let resp = fetch!(b"PATCH", format!("{}test.txt", server.url()))
        .header("X-Update-Range", "bytes=0-")
        .header(IF_MATCH, etag.as_str())
        .body("changed")
        .send()?;
    assert_eq!(resp.status(), 204);
    Ok(())
}

fn read_http_response_head(
    reader: &mut std::io::BufReader<std::net::TcpStream>,
) -> Result<(u16, Vec<(String, String)>), Error> {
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

#[rstest]
fn propfind_split_packet_preserves_keep_alive(server: TestServer) -> Result<(), Error> {
    use std::io::{BufReader, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut stream = TcpStream::connect(("127.0.0.1", server.port()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let body = b"<d:propfind xmlns:d='DAV:'><d:prop><d:displayname/></d:prop></d:propfind>";
    let head = format!(
        "PROPFIND / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nDepth: 1\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        body.len()
    );

    // Send headers and XML body in separate writes (as Go's net/http does).
    stream.write_all(head.as_bytes())?;
    stream.flush()?;
    std::thread::sleep(Duration::from_millis(50));
    stream.write_all(body)?;
    stream.flush()?;

    let (status1, _) = read_http_response_head(&mut reader)?;
    assert_eq!(status1, 207);

    // The same HTTP/1.1 connection must remain open for the next request.
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let (status2, _) = read_http_response_head(&mut reader)?;
    assert_eq!(status2, 207);
    Ok(())
}

#[rstest]
fn propfind_unauth_split_packet_preserves_keep_alive(
    #[with(&["-a", "user:pass@/:rw"])] server: TestServer,
) -> Result<(), Error> {
    use std::io::{BufReader, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut stream = TcpStream::connect(("127.0.0.1", server.port()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let body = b"<d:propfind xmlns:d='DAV:'><d:prop><d:displayname/></d:prop></d:propfind>";
    let unauth_head = format!(
        "PROPFIND / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nDepth: 1\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        body.len()
    );

    stream.write_all(unauth_head.as_bytes())?;
    stream.flush()?;
    std::thread::sleep(Duration::from_millis(50));
    stream.write_all(body)?;
    stream.flush()?;

    let (status1, _) = read_http_response_head(&mut reader)?;
    assert_eq!(status1, 401);

    // Retry with Basic auth on the exact same keep-alive socket.
    let auth_head = format!(
        "PROPFIND / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Basic dXNlcjpwYXNz\r\nDepth: 1\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        body.len()
    );
    stream.write_all(auth_head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let (status2, _) = read_http_response_head(&mut reader)?;
    assert_eq!(status2, 207);
    Ok(())
}

#[rstest]
fn rejected_large_put_sets_connection_close(
    #[with(&["-a", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    use std::io::{BufReader, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut stream = TcpStream::connect(("127.0.0.1", server.port()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let body = vec![b'x'; 128 * 1024];
    let head = format!(
        "PUT /denied.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;

    let (status, headers) = read_http_response_head(&mut reader)?;
    assert_eq!(status, 401);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "connection" && v.eq_ignore_ascii_case("close")),
        "expected Connection: close header, got: {headers:?}"
    );
    Ok(())
}
