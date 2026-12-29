mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;
use std::io::{BufReader, Read, Write};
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
fn rejected_large_put_drains_body_while_client_is_writing(
    #[with(&["-a", "user:pass@/:rw", "-A"])] server: TestServer,
) -> Result<(), Error> {
    let (stream, mut reader) = connect_raw(&server)?;
    let mut writer = stream.try_clone()?;
    let body = vec![b'x'; 1024 * 1024];
    let head = format!(
        "PUT /denied.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUser-Agent: Microsoft-WebDAV-MiniRedir/10.0.26300\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        body.len()
    );

    let writer_handle = std::thread::spawn(move || -> std::io::Result<()> {
        writer.write_all(head.as_bytes())?;
        for chunk in body.chunks(16 * 1024) {
            writer.write_all(chunk)?;
        }
        writer.flush()?;
        Ok(())
    });

    let (status, headers) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status, 401);
    assert_connection_close(&headers);
    writer_handle.join().unwrap()?;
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
fn rejected_propfind_infinite_depth_omits_100_continue(server: TestServer) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;

    let head = format!(
        "PROPFIND /dir1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nDepth: infinity\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        1024 * 1024 + 1
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()?;

    let (status, headers) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status, 403);
    assert_connection_close(&headers);
    Ok(())
}

#[rstest]
fn unsupported_expect_returns_417(server: TestServer) -> Result<(), Error> {
    for expect in ["bogus", "100-CONTINUE, bogus", "100-continue;foo=bar"] {
        let (mut stream, mut reader) = connect_raw(&server)?;
        let head = format!(
            "PUT /file.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nExpect: {expect}\r\nContent-Length: 1024\r\n\r\n",
            server.port()
        );
        stream.write_all(head.as_bytes())?;
        stream.flush()?;

        let (status, headers) = utils::read_http_response_head(&mut reader)?;
        assert_eq!(status, 417, "expect: {expect}");
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "x-dufs-error-code" && v == "expectation-failed"),
            "expect: {expect}, headers: {headers:?}"
        );
        assert_connection_close(&headers);
    }
    Ok(())
}

#[rstest]
fn case_insensitive_100_continue_is_accepted(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;
    let head = format!(
        "PUT /case.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nExpect: 100-CONTINUE\r\nContent-Length: 3\r\n\r\nabc",
        server.port()
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()?;

    let mut status = 100;
    while status < 200 {
        (status, _) = utils::read_http_response_head(&mut reader)?;
    }
    assert_eq!(status, 201);
    assert_eq!(
        std::fs::read_to_string(server.path().join("case.bin"))?,
        "abc"
    );
    Ok(())
}

#[rstest]
fn idle_connection_closes_after_header_read_timeout(
    #[with(&["--set", "header-read-timeout=100ms"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, _reader) = connect_raw(&server)?;
    let mut buf = [0u8; 1];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
            ) => {}
        other => panic!("expected server to close idle connection, got {other:?}"),
    }
    Ok(())
}

#[rstest]
fn stalled_h2_preface_times_out(
    #[with(&["--set", "header-read-timeout=100ms"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, _reader) = connect_raw(&server)?;
    // A matching prefix of the HTTP/2 client preface stalls auto protocol
    // detection before hyper's HTTP/1 header timeout starts.
    stream.write_all(b"P")?;
    stream.flush()?;
    let mut buf = [0u8; 1];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
            ) => {}
        other => panic!("expected server to close stalled preface, got {other:?}"),
    }
    Ok(())
}

#[rstest]
fn header_read_timeout_does_not_interrupt_slow_download(
    #[with(&["--set", "header-read-timeout=100ms"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;
    let request = format!(
        "GET /test.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        server.port()
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;

    // A slow reader must not be interrupted by the header timeout.
    std::thread::sleep(Duration::from_millis(300));
    let (status, _) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status, 200);
    Ok(())
}

#[rstest]
fn max_connections_limits_active_connections(
    #[with(&["--set", "max-connections=1"])] server: TestServer,
) -> Result<(), Error> {
    let (first, first_reader) = connect_raw(&server)?;
    std::thread::sleep(Duration::from_millis(50));

    let (mut second, mut second_reader) = connect_raw(&server)?;
    let request = format!(
        "GET /test.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        server.port()
    );
    second.write_all(request.as_bytes())?;
    second.flush()?;

    // The only connection slot is held by `first`, so no response arrives yet.
    second.set_read_timeout(Some(Duration::from_millis(300)))?;
    let mut buf = [0u8; 1];
    match second.read(&mut buf) {
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        other => panic!("expected second connection to be queued, got {other:?}"),
    }

    // Releasing the first connection lets the second one proceed.
    drop(first);
    drop(first_reader);
    second.set_read_timeout(Some(Duration::from_secs(5)))?;
    let (status, _) = utils::read_http_response_head(&mut second_reader)?;
    assert_eq!(status, 200);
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

#[rstest]
fn empty_chunked_body_is_allowed_for_delete(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;
    let head = format!(
        "DELETE /test.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        server.port()
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()?;

    let (status, _) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status, 204);
    assert!(!server.path().join("test.txt").exists());
    Ok(())
}

#[rstest]
fn rejected_dav_body_omits_100_continue(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let port = server.port();
    let requests = [
        format!(
            "DELETE /test.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nExpect: 100-continue\r\nContent-Length: 1024\r\n\r\n"
        ),
        format!(
            "MKCOL /body-dir HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nExpect: 100-continue\r\nContent-Length: 1024\r\n\r\n"
        ),
        format!(
            "COPY /test.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nDestination: http://127.0.0.1:{port}/copied.txt\r\nExpect: 100-continue\r\nContent-Length: 1024\r\n\r\n"
        ),
        format!(
            "MOVE /test.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nDestination: http://127.0.0.1:{port}/moved.txt\r\nExpect: 100-continue\r\nContent-Length: 1024\r\n\r\n"
        ),
    ];
    for request in requests {
        let (mut stream, mut reader) = connect_raw(&server)?;
        stream.write_all(request.as_bytes())?;
        stream.flush()?;

        let (status, headers) = utils::read_http_response_head(&mut reader)?;
        assert_eq!(status, 415, "request: {request}");
        assert_connection_close(&headers);
    }
    assert!(server.path().join("test.txt").exists());
    assert!(!server.path().join("body-dir").exists());
    assert!(!server.path().join("copied.txt").exists());
    assert!(!server.path().join("moved.txt").exists());
    Ok(())
}

#[rstest]
fn rejected_dav_body_sets_connection_close(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let (mut stream, mut reader) = connect_raw(&server)?;
    let body = vec![b'x'; 128 * 1024];
    let head = format!(
        "DELETE /test.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n",
        server.port(),
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;

    let (status, headers) = utils::read_http_response_head(&mut reader)?;
    assert_eq!(status, 415);
    assert_connection_close(&headers);
    assert!(server.path().join("test.txt").exists());
    Ok(())
}
