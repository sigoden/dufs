mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

#[rstest]
fn cors(#[with(&["--enable-cors"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(server.url())?;
    assert_eq!(
        resp.headers().get("access-control-allow-origin").unwrap(),
        "*"
    );
    assert!(resp
        .headers()
        .get("access-control-allow-credentials")
        .is_none());
    assert_eq!(
        resp.headers().get("access-control-allow-methods").unwrap(),
        "GET,HEAD,PROPFIND,OPTIONS,CHECKAUTH,LOGOUT,PUT,PATCH,MKCOL,COPY,PROPPATCH,DELETE,MOVE,LOCK,UNLOCK"
    );
    assert_eq!(
        resp.headers().get("access-control-allow-headers").unwrap(),
        "Authorization,Content-Type,Content-Range,Range,If-Match,If-None-Match,If-Modified-Since,If-Unmodified-Since,If-Range,If,Lock-Token,Depth,Destination,Overwrite,Timeout,X-Update-Range"
    );
    assert_eq!(
        resp.headers().get("access-control-expose-headers").unwrap(),
        "Accept-Ranges,Allow,Content-Disposition,Content-Range,DAV,ETag,Last-Modified,Lock-Token,Location,WWW-Authenticate,X-Dufs-Destination-Entry-Is-Dir,X-Dufs-Destination-Is-Dir,X-Dufs-Error-Code,X-Dufs-Search-Truncated"
    );
    Ok(())
}

#[rstest]
fn cors_preflight(#[with(&["--enable-cors"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::Client::new()
        .request(reqwest::Method::OPTIONS, server.url())
        .header("Origin", "https://example.com")
        .header("Access-Control-Request-Method", "PROPFIND")
        .header(
            "Access-Control-Request-Headers",
            "authorization, depth, destination",
        )
        .send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("access-control-allow-origin").unwrap(),
        "*"
    );
    assert!(resp
        .headers()
        .get("access-control-allow-credentials")
        .is_none());
    let methods = resp
        .headers()
        .get("access-control-allow-methods")
        .unwrap()
        .to_str()?;
    assert!(methods.split(',').any(|method| method == "PROPFIND"));
    let headers = resp
        .headers()
        .get("access-control-allow-headers")
        .unwrap()
        .to_str()?;
    let headers: Vec<String> = headers
        .split(',')
        .map(|header| header.to_ascii_lowercase())
        .collect();
    for expected in ["authorization", "content-range", "depth", "destination"] {
        assert!(headers.iter().any(|header| header == expected));
    }
    let exposed = resp
        .headers()
        .get("access-control-expose-headers")
        .unwrap()
        .to_str()?;
    assert!(exposed.split(',').any(|header| header == "ETag"));
    assert!(exposed
        .split(',')
        .any(|header| header == "X-Dufs-Error-Code"));
    Ok(())
}
