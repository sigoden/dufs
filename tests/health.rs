mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

const HEALTH_CHECK_PATH: &str = "__dufs__/health";
const HEALTH_CHECK_RESPONSE: &str = r#"{"status":"OK"}"#;

#[rstest]
#[case::normal(server(&[] as &[&str]), "")]
#[case::auth(server(&["--auth", "user:pass@/:rw", "-A"]), "")]
#[case::path_prefix(server(&["--path-prefix", "xyz"]), "xyz/")]
fn health(#[case] server: TestServer, #[case] prefix: &str) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{prefix}{HEALTH_CHECK_PATH}", server.url()))?;
    assert_eq!(resp.text()?, HEALTH_CHECK_RESPONSE);
    Ok(())
}

#[rstest]
fn head_health(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"HEAD", format!("{}{HEALTH_CHECK_PATH}", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/json"
    );
    assert_eq!(
        resp.headers()
            .get("content-length")
            .unwrap()
            .to_str()?
            .parse::<usize>()?,
        HEALTH_CHECK_RESPONSE.len()
    );
    assert_eq!(resp.text()?, "");
    Ok(())
}
