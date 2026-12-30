mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

#[rstest]
#[case::default(&[] as &[&str], |_: &str| false)]
#[case::literal(
    &["--hidden", ".git,index.html"],
    |path: &str| path == ".git/" || path == "index.html"
)]
#[case::glob(&["--hidden", "*.html"], |path: &str| path.ends_with(".html"))]
#[case::invalid_pattern(&["--hidden", "["], |_: &str| false)]
fn hidden_get_dir(#[case] args: &[&str], #[case] excluded: fn(&str) -> bool) -> Result<(), Error> {
    let server = server(args);
    let resp = reqwest::blocking::get(server.url())?;
    let expected: Vec<String> = fixtures::root_entries()
        .into_iter()
        .filter(|path| !excluded(path))
        .map(str::to_owned)
        .collect();
    assert_resp_paths!(resp, expected);
    Ok(())
}

#[rstest]
#[case(server(&[] as &[&str]), true)]
#[case(server(&["--hidden", ".git,index.html"]), false)]
fn hidden_propfind_dir(#[case] server: TestServer, #[case] exist: bool) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", server.url()).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    assert_eq!(body.contains("<D:href>/.git/</D:href>"), exist);
    assert_eq!(body.contains("<D:href>/index.html</D:href>"), exist);
    Ok(())
}

#[rstest]
#[case(server(&["--allow-search"] as &[&str]), true)]
#[case(server(&["--allow-search", "--hidden", ".git,test.html"]), false)]
fn hidden_search_dir(#[case] server: TestServer, #[case] exist: bool) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?q={}", server.url(), "test.html"))?;
    assert_eq!(resp.status(), 200);
    let mut paths = utils::retrieve_index_paths(&resp.text()?);
    paths.sort();
    if exist {
        let mut expected: Vec<String> = utils::collect_dir_entries(server.path())?
            .into_keys()
            .filter(|path| path == "test.html" || path.ends_with("/test.html"))
            .collect();
        expected.sort();
        assert!(!expected.is_empty());
        assert_eq!(paths, expected);
    } else {
        assert!(paths.is_empty(), "{paths:?}");
    }
    Ok(())
}

#[rstest]
#[case(server(&["--hidden", "hidden/"]), "dir4/", 1)]
#[case(server(&["--hidden", "hidden"]), "dir4/", 0)]
fn hidden_dir_only(
    #[case] server: TestServer,
    #[case] dir: &str,
    #[case] count: usize,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}{}", server.url(), dir))?;
    assert_eq!(resp.status(), 200);
    let paths = utils::retrieve_index_paths(&resp.text()?);
    assert_eq!(paths.len(), count);
    Ok(())
}

#[rstest]
fn hidden_entries_are_excluded_from_zip(
    #[with(&["--allow-archive", "--hidden", "test.html,dir1/"])] server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(format!("{}?zip", server.url()))?;
    assert_eq!(resp.status(), 200);
    let entries = utils::read_zip_entries(&resp.bytes()?)?;
    let mut expected = utils::collect_dir_entries(server.path())?;
    expected.retain(|path, _| {
        path != "test.html" && !path.ends_with("/test.html") && !path.starts_with("dir1/")
    });
    assert!(expected.contains_key("index.html"));
    assert_eq!(entries, expected);
    Ok(())
}
