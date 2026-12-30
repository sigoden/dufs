//! Run file server with different args

mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

#[rstest]
fn path_prefix_index(#[with(&["--path-prefix", "xyz"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{}", server.url(), "xyz"))?;
    assert_resp_paths!(resp);
    Ok(())
}

#[rstest]
fn path_prefix_file(#[with(&["--path-prefix", "xyz"])] server: TestServer) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{}/index.html", server.url(), "xyz"))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
#[case("xyzpublic.txt")]
#[case("xyzevil/public.txt")]
fn path_prefix_rejects_mismatched_component(
    #[with(&["--path-prefix", "xyz"])] server: TestServer,
    #[case] path: &str,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{path}", server.url()))?;
    assert_eq!(resp.status(), 400);
    Ok(())
}

#[rstest]
fn path_prefix_propfind(
    #[with(&["--path-prefix", "xyz"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}{}", server.url(), "xyz")).send()?;
    let text = resp.text()?;
    assert!(text.contains("<D:href>/xyz/</D:href>"));
    Ok(())
}

#[rstest]
fn path_prefix_non_ascii(
    #[with(&["--path-prefix", "中文 目录"])] server: TestServer,
) -> Result<(), Error> {
    let prefix = utils::encode_uri("中文 目录");
    let resp = fetch!(b"GET", format!("{}{prefix}/", server.url())).send()?;
    assert_resp_paths!(resp);

    let resp = fetch!(b"GET", format!("{}{prefix}/test.txt", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is test.txt");

    let version = env!("CARGO_PKG_VERSION");
    let resp = fetch!(
        b"GET",
        format!("{}{prefix}/__dufs_v{version}__/index.css", server.url())
    )
    .send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}
