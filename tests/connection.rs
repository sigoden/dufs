mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

fn connect_raw(server: &TestServer) -> Result<(TcpStream, BufReader<TcpStream>), Error> {
    let stream = TcpStream::connect(("127.0.0.1", server.port()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
    let reader = BufReader::new(stream.try_clone()?);
    Ok((stream, reader))
}

fn assert_connection_close(headers: &[(String, String)]) {
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "connection" && v.eq_ignore_ascii_case("close")),
        "expected Connection: close header, got: {headers:?}"
    );
}

#[rstest]
fn unread_body_split_packet_preserves_keep_alive(server: TestServer) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;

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

    let (status1, _) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status1, 207);

    // The same HTTP/1.1 connection must remain open for the next request.
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let (status2, _) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status2, 207);
    Ok(())
}

#[rstest]
fn unread_body_unauth_split_packet_preserves_keep_alive(
    #[with(&["-a", "user:pass@/:rw"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;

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

    let (status1, _) = utils::read_http_response_head(&mut reader)?;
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

    let (status2, _) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status2, 207);
    Ok(())
}

#[rstest]
fn rejected_large_put_sets_connection_close(
    #[with(&["-a", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;

    let body = vec![b'x'; 128 * 1024];
    let head = format!(
        "PUT /denied.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;

    let (status, headers) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status, 401);
    assert_connection_close(&headers);
    Ok(())
}

#[rstest]
fn rejected_expect_continue_omits_100_continue(
    #[with(&["-a", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;

    let head = format!(
        "PUT /denied.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nExpect: 100-continue\r\nContent-Length: 1024\r\n\r\n",
        server.port()
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()?;

    let (status, headers) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status, 401);
    assert_connection_close(&headers);
    Ok(())
}

#[rstest]
fn failed_put_sets_connection_close(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;

    // `test.txt` is a regular file, so creating `test.txt/denied.bin` fails
    // inside `handle_upload` before the request body is consumed.
    let body = b"x";
    let head = format!(
        "PUT /test.txt/denied.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let (status, headers) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status, 500);
    assert_connection_close(&headers);
    Ok(())
}
