#![cfg(unix)]

mod fixtures;

use fixtures::{server, Error, TestServer};
use rstest::rstest;
use serde_json::Value;
use std::process::Command;
use std::time::Duration;

fn create_fifo(path: &std::path::Path) -> Result<(), Error> {
    let status = Command::new("mkfifo").arg(path).status()?;
    if !status.success() {
        return Err(format!("mkfifo failed with {status}").into());
    }
    Ok(())
}

fn client() -> Result<reqwest::blocking::Client, Error> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?)
}

#[rstest]
fn fifo_is_ignored_by_listing_search_and_propfind(
    #[with(&["-A", "--allow-search"])] server: TestServer,
) -> Result<(), Error> {
    create_fifo(&server.path().join("pipe"))?;
    let subdir = server.path().join("fifoonly");
    std::fs::create_dir(&subdir)?;
    create_fifo(&subdir.join("pipe"))?;
    let client = client()?;

    // The HTML directory listing must not block opening the FIFO either.
    let resp = client.get(server.url()).send()?;
    assert_eq!(resp.status(), 200);

    let resp = client.get(format!("{}?json", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let json: Value = serde_json::from_str(&resp.text()?)?;
    let paths = json["paths"].as_array().unwrap();
    assert!(!paths.iter().any(|item| item["name"] == "pipe"));
    assert!(paths.iter().all(|item| item.get("editable").is_none()));
    let fifoonly = paths
        .iter()
        .find(|item| item["name"] == "fifoonly")
        .expect("subdirectory should be listed");
    assert_eq!(fifoonly["size"].as_u64(), Some(0));

    let resp = client
        .get(format!("{}fifoonly/?json", server.url()))
        .send()?;
    assert_eq!(resp.status(), 200);
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert!(json["paths"].as_array().unwrap().is_empty());

    let resp = client.get(format!("{}?q=pipe&json", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let json: Value = serde_json::from_str(&resp.text()?)?;
    assert!(json["paths"].as_array().unwrap().is_empty());

    let resp = client
        .request(reqwest::Method::from_bytes(b"PROPFIND")?, server.url())
        .header("Depth", "1")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(!body.contains("<D:href>/pipe</D:href>"));
    assert!(body.contains("<D:href>/fifoonly/</D:href>"));

    let resp = client.get(format!("{}pipe?json", server.url())).send()?;
    assert_eq!(resp.status(), 404);

    Ok(())
}
