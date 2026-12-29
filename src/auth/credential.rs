use std::borrow::Cow;

use super::*;

pub(crate) const REALM: &str = "DUFS";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthScheme {
    Basic,
    Digest,
}

fn is_ows(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn is_tchar(c: u8) -> bool {
    matches!(
        c,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn is_qdtext(c: u8) -> bool {
    matches!(c, b'\t' | b' ' | 0x21 | 0x23..=0x5B | 0x5D..=0x7E | 0x80..=0xFF)
}

fn is_quoted_pair_char(c: u8) -> bool {
    c == b'\t' || c == b' ' || (0x21..=0x7E).contains(&c) || c >= 0x80
}

/// Parse the auth-scheme and the credentials that follow it.
///
/// RFC 9110 §11.1 defines `auth-scheme` as a case-insensitive token and
/// §11.4 allows `1*SP` between the scheme and the credentials.
fn parse_auth_scheme(authorization: &HeaderValue) -> Option<(AuthScheme, &[u8])> {
    let bytes = authorization.as_bytes();
    let mut i = 0;
    while bytes.get(i).is_some_and(|&c| is_ows(c)) {
        i += 1;
    }
    let start = i;
    while bytes.get(i).is_some_and(|&c| is_tchar(c)) {
        i += 1;
    }
    let scheme = &bytes[start..i];
    let scheme = if scheme.eq_ignore_ascii_case(b"basic") {
        AuthScheme::Basic
    } else if scheme.eq_ignore_ascii_case(b"digest") {
        AuthScheme::Digest
    } else {
        return None;
    };
    let sp_start = i;
    while bytes.get(i) == Some(&b' ') {
        i += 1;
    }
    if i == sp_start {
        return None;
    }
    Some((scheme, &bytes[i..]))
}

pub fn www_authenticate(res: &mut Response, args: &Args, stale: bool) -> Result<()> {
    if args.auth.use_hashed_password {
        let basic = HeaderValue::from_str(&format!("Basic realm=\"{REALM}\", charset=\"UTF-8\""))?;
        res.headers_mut().insert(WWW_AUTHENTICATE, basic);
    } else {
        let nonce = create_nonce(&args.auth.nonce_secret)?;
        let stale = if stale { ", stale=true" } else { "" };
        let digest = HeaderValue::from_str(&format!(
            "Digest realm=\"{REALM}\", nonce=\"{nonce}\", qop=\"auth\"{stale}"
        ))?;
        let basic = HeaderValue::from_str(&format!("Basic realm=\"{REALM}\", charset=\"UTF-8\""))?;
        res.headers_mut().append(WWW_AUTHENTICATE, digest);
        res.headers_mut().append(WWW_AUTHENTICATE, basic);
    }
    Ok(())
}

pub fn get_auth_user(authorization: &HeaderValue) -> Option<String> {
    match parse_auth_scheme(authorization)? {
        (AuthScheme::Basic, value) => {
            let value: Vec<u8> = STANDARD.decode(value.trim_ascii_end()).ok()?;
            let (user, _) = std::str::from_utf8(&value).ok()?.split_once(':')?;
            Some(user.to_string())
        }
        (AuthScheme::Digest, value) => {
            let digest_map = to_headermap(value).ok()?;
            let username = digest_map.get(b"username".as_ref())?;
            std::str::from_utf8(username).ok().map(str::to_owned)
        }
    }
}

/// Result of checking an `Authorization` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    /// Credentials are valid for this request.
    Valid,
    /// Credentials are valid, but the Digest nonce has expired. The client
    /// should retry with a fresh nonce without re-prompting the user.
    Stale,
    /// Credentials are missing, malformed, or forged.
    Invalid,
}

#[cfg(test)]
pub(crate) fn check_auth(
    authorization: &HeaderValue,
    method: &str,
    request_target: &str,
    auth_user: &str,
    auth_pass: &str,
) -> AuthResult {
    check_auth_with_timeout(
        authorization,
        method,
        request_target,
        auth_user,
        auth_pass,
        &NonceSecret::from("test-nonce-secret"),
        DEFAULT_DIGEST_AUTH_TIMEOUT,
    )
}

pub(crate) fn check_auth_with_timeout(
    authorization: &HeaderValue,
    method: &str,
    request_target: &str,
    auth_user: &str,
    auth_pass: &str,
    nonce_secret: &NonceSecret,
    digest_auth_timeout: Duration,
) -> AuthResult {
    match parse_auth_scheme(authorization) {
        Some((AuthScheme::Basic, value)) => {
            let Some(value) = STANDARD.decode(value.trim_ascii_end()).ok() else {
                return AuthResult::Invalid;
            };
            let Some((user, pass)) = std::str::from_utf8(&value)
                .ok()
                .and_then(|v| v.split_once(':'))
            else {
                return AuthResult::Invalid;
            };

            if user != auth_user {
                return AuthResult::Invalid;
            }

            if auth_pass.starts_with("$6$") {
                if sha_crypt::ShaCrypt::SHA512
                    .verify_password(pass.as_bytes(), auth_pass)
                    .is_ok()
                {
                    return AuthResult::Valid;
                }
            } else if pass == auth_pass {
                return AuthResult::Valid;
            }

            AuthResult::Invalid
        }
        Some((AuthScheme::Digest, value)) => {
            // A stored password hash is not a password. In particular it must not
            // be usable as the HA1 secret for Digest authentication.
            if auth_pass.starts_with("$6$") {
                return AuthResult::Invalid;
            }
            check_digest_auth(
                value,
                method,
                request_target,
                auth_user,
                auth_pass,
                nonce_secret,
                digest_auth_timeout,
            )
            .unwrap_or(AuthResult::Invalid)
        }
        None => AuthResult::Invalid,
    }
}

/// Verify a Digest `Authorization` header. Returns `None` for malformed input;
/// `check_auth` maps that to [`AuthResult::Invalid`].
pub(crate) fn check_digest_auth(
    value: &[u8],
    method: &str,
    request_target: &str,
    auth_user: &str,
    auth_pass: &str,
    nonce_secret: &NonceSecret,
    digest_auth_timeout: Duration,
) -> Option<AuthResult> {
    let digest_map = to_headermap(value).ok()?;
    let username = digest_map
        .get(b"username".as_ref())
        .and_then(|b| std::str::from_utf8(b).ok())?;
    let nonce = digest_map.get(b"nonce".as_ref())?;
    let user_response = digest_map.get(b"response".as_ref())?;
    let uri = digest_map.get(b"uri".as_ref())?;

    // RFC 7616 §3.4.6: the `uri` directive must designate the resource
    // actually being requested. Without this check a captured header would
    // authenticate a request for any other path that uses the same method.
    if std::str::from_utf8(uri).ok()? != request_target {
        return Some(AuthResult::Invalid);
    }
    if auth_user != username {
        return Some(AuthResult::Invalid);
    }

    // `Ok(false)` means the nonce is authentic but expired. The response is
    // still verified below so an expired nonce can be answered with
    // `stale=true` instead of forcing the client to prompt the user again.
    let Ok(nonce_valid) = validate_nonce(nonce.as_ref(), nonce_secret, digest_auth_timeout) else {
        return Some(AuthResult::Invalid);
    };

    let mut h = Context::new();
    h.consume(format!("{auth_user}:{REALM}:{auth_pass}").as_bytes());
    let auth_pass = format!("{:x}", h.finalize());

    let mut ha = Context::new();
    ha.consume(method);
    ha.consume(b":");
    ha.consume(uri.as_ref());
    let ha = format!("{:x}", ha.finalize());

    let qop = digest_map.get(b"qop".as_ref())?;
    if qop.as_ref() != b"auth" {
        return Some(AuthResult::Invalid);
    }
    // `nc` and `cnonce` are mandatory for qop=auth (RFC 7616 §3.4.1) and are
    // part of the response digest.
    let nc = digest_map.get(b"nc".as_ref())?;
    if nc.len() != 8 || !nc.iter().all(u8::is_ascii_hexdigit) {
        return Some(AuthResult::Invalid);
    }
    let cnonce = digest_map.get(b"cnonce".as_ref())?;

    let mut c = Context::new();
    c.consume(&auth_pass);
    c.consume(b":");
    c.consume(nonce.as_ref());
    c.consume(b":");
    c.consume(nc.as_ref());
    c.consume(b":");
    c.consume(cnonce.as_ref());
    c.consume(b":");
    c.consume(qop.as_ref());
    c.consume(b":");
    c.consume(&*ha);
    let correct_response = format!("{:x}", c.finalize());

    if correct_response.as_bytes() != user_response.as_ref() {
        return Some(AuthResult::Invalid);
    }

    if !nonce_valid {
        // The digest is valid but the nonce is too old. A compliant client
        // retries with the fresh nonce and does not re-prompt the user.
        return Some(AuthResult::Stale);
    }

    Some(AuthResult::Valid)
}

pub(crate) fn to_headermap(header: &[u8]) -> Result<HashMap<Vec<u8>, Cow<'_, [u8]>>, ()> {
    let mut ret = HashMap::new();
    let mut i = 0;
    loop {
        while header.get(i).is_some_and(|&c| is_ows(c)) {
            i += 1;
        }
        if i >= header.len() {
            break;
        }
        if header[i] == b',' {
            // Empty list elements between parameters are ignored (RFC 9110 §5.6.1.2).
            i += 1;
            continue;
        }

        let key_start = i;
        while header.get(i).is_some_and(|&c| is_tchar(c)) {
            i += 1;
        }
        if i == key_start {
            return Err(());
        }
        let key: Vec<u8> = header[key_start..i]
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();

        while header.get(i).is_some_and(|&c| is_ows(c)) {
            i += 1;
        }
        if header.get(i) != Some(&b'=') {
            return Err(());
        }
        i += 1;
        while header.get(i).is_some_and(|&c| is_ows(c)) {
            i += 1;
        }

        let value: Cow<'_, [u8]> = match header.get(i) {
            Some(b'"') => {
                i += 1;
                let mut content_start = i;
                let mut decoded: Option<Vec<u8>> = None;
                loop {
                    let c = *header.get(i).ok_or(())?;
                    match c {
                        b'"' => {
                            let val = match decoded {
                                Some(mut v) => {
                                    v.extend_from_slice(&header[content_start..i]);
                                    Cow::Owned(v)
                                }
                                None => Cow::Borrowed(&header[content_start..i]),
                            };
                            i += 1;
                            break val;
                        }
                        b'\\' => {
                            let escaped = *header.get(i + 1).ok_or(())?;
                            if !is_quoted_pair_char(escaped) {
                                return Err(());
                            }
                            let v = match decoded.as_mut() {
                                Some(v) => {
                                    v.extend_from_slice(&header[content_start..i]);
                                    v
                                }
                                None => decoded.insert(header[content_start..i].to_vec()),
                            };
                            v.push(escaped);
                            i += 2;
                            content_start = i;
                        }
                        c if is_qdtext(c) => {
                            i += 1;
                        }
                        _ => return Err(()),
                    }
                }
            }
            Some(c) if is_tchar(*c) => {
                let value_start = i;
                while header.get(i).is_some_and(|&c| is_tchar(c)) {
                    i += 1;
                }
                Cow::Borrowed(&header[value_start..i])
            }
            _ => return Err(()),
        };

        while header.get(i).is_some_and(|&c| is_ows(c)) {
            i += 1;
        }
        match header.get(i) {
            None => {}
            Some(b',') => i += 1,
            _ => return Err(()),
        }
        if ret.insert(key, value).is_some() {
            // Parameter names must be unique (RFC 9110 §11.2).
            return Err(());
        }
        if header.get(i).is_none() {
            break;
        }
    }
    if ret.is_empty() {
        return Err(());
    }
    Ok(ret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::test_util::*;

    fn digest_authorization(
        user: &str,
        pass: &str,
        nonce: &str,
        uri: &str,
        nc: &str,
    ) -> HeaderValue {
        let mut ha1 = Context::new();
        ha1.consume(format!("{user}:{REALM}:{pass}").as_bytes());
        let ha1 = format!("{:x}", ha1.finalize());
        let mut ha2 = Context::new();
        ha2.consume(b"GET:");
        ha2.consume(uri.as_bytes());
        let ha2 = format!("{:x}", ha2.finalize());
        let cnonce = "0123456789abcdef";
        let mut resp = Context::new();
        resp.consume(ha1.as_bytes());
        resp.consume(b":");
        resp.consume(nonce.as_bytes());
        resp.consume(b":");
        resp.consume(nc.as_bytes());
        resp.consume(b":");
        resp.consume(cnonce.as_bytes());
        resp.consume(b":auth:");
        resp.consume(ha2.as_bytes());
        let response = format!("{:x}", resp.finalize());
        HeaderValue::from_str(&format!(
            "Digest username=\"{user}\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{response}\", qop=auth, nc={nc}, cnonce=\"{cnonce}\""
        ))
        .unwrap()
    }

    #[test]
    fn test_digest_rejects_hashed_password_and_auth_int() {
        let user = "hashed-user";
        let hash = "$6$salt$hash";
        let nonce = nonce_with_offset(50);
        let auth = digest_authorization(user, hash, &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, hash),
            AuthResult::Invalid
        );

        let user = "auth-int-user";
        let nonce = nonce_with_offset(51);
        let mut ha1 = Context::new();
        ha1.consume(format!("{user}:{REALM}:pass").as_bytes());
        let ha1 = format!("{:x}", ha1.finalize());
        let mut ha2 = Context::new();
        ha2.consume(b"GET:/file.txt");
        let ha2 = format!("{:x}", ha2.finalize());
        let mut resp = Context::new();
        resp.consume(ha1.as_bytes());
        resp.consume(b":");
        resp.consume(nonce.as_bytes());
        resp.consume(b":00000001:0123456789abcdef:auth-int:");
        resp.consume(ha2.as_bytes());
        let response = format!("{:x}", resp.finalize());
        let auth = HeaderValue::from_str(&format!(
            "Digest username=\"{user}\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"/file.txt\", response=\"{response}\", qop=auth-int, nc=00000001, cnonce=\"0123456789abcdef\""
        ))
        .unwrap();
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_to_headermap() {
        let map = to_headermap(br#"username="user", realm="DUFS", nonce="abc""#).unwrap();
        assert_eq!(
            map.get(b"username".as_ref()).map(|v| v.as_ref()),
            Some(b"user".as_ref())
        );
        assert_eq!(
            map.get(b"realm".as_ref()).map(|v| v.as_ref()),
            Some(b"DUFS".as_ref())
        );
        assert_eq!(
            map.get(b"nonce".as_ref()).map(|v| v.as_ref()),
            Some(b"abc".as_ref())
        );
    }

    #[test]
    fn test_to_headermap_abnf() {
        let map = to_headermap(
            br#"Username = "a\"b\\c, d", realm = DUFS, empty = "", qop=auth, , nc = 00000001"#,
        )
        .unwrap();
        assert_eq!(
            map.get(b"username".as_ref()).map(|v| v.as_ref()),
            Some(br#"a"b\c, d"#.as_ref())
        );
        assert_eq!(
            map.get(b"realm".as_ref()).map(|v| v.as_ref()),
            Some(b"DUFS".as_ref())
        );
        assert_eq!(
            map.get(b"empty".as_ref()).map(|v| v.as_ref()),
            Some(b"".as_ref())
        );
        assert_eq!(
            map.get(b"qop".as_ref()).map(|v| v.as_ref()),
            Some(b"auth".as_ref())
        );
        assert_eq!(
            map.get(b"nc".as_ref()).map(|v| v.as_ref()),
            Some(b"00000001".as_ref())
        );

        assert!(to_headermap(br#"username="a", USERNAME="b""#).is_err());
        assert!(to_headermap(br#"username="a\""#).is_err());
        assert!(to_headermap(b"username=\"a\\").is_err());
        assert!(to_headermap(b"user name=\"a\"").is_err());
        assert!(to_headermap(b"username=a=b").is_err());
        assert!(to_headermap(b"username=a b").is_err());
        assert!(to_headermap(b"username=\"a\" b").is_err());
        assert!(to_headermap(b"username=\"a\x01b\"").is_err());
        assert!(to_headermap(b"username=\"a\\\x01\"").is_err());
    }

    #[test]
    fn test_to_headermap_malformed_no_panic() {
        for header in [
            &b"a=\""[..],
            b"a==,",
            b"a=",
            b"=,",
            b"a=\"b",
            b"a=\"\"",
            b"a=\"b\",",
            b"a=\"b\" , c",
            b" , =, \"",
            b"",
            b",",
            b"\"",
        ] {
            // must not panic; the caller treats Err as invalid credentials
            let _ = to_headermap(header);
        }
    }

    #[test]
    fn test_auth_scheme_case_insensitive_and_whitespace() {
        for auth in [
            &b"basic dXNlcjpwYXNz"[..],
            b"BASIC  dXNlcjpwYXNz",
            b"bAsIc   dXNlcjpwYXNz",
        ] {
            let auth = HeaderValue::from_bytes(auth).unwrap();
            assert_eq!(get_auth_user(&auth).as_deref(), Some("user"));
            assert_eq!(
                check_auth(&auth, "GET", "/file.txt", "user", "pass"),
                AuthResult::Valid
            );
        }
        for auth in [&b"Basic"[..], b"BasicdXNlcjpwYXNz", b"Basic\tdXNlcjpwYXNz"] {
            let auth = HeaderValue::from_bytes(auth).unwrap();
            assert_eq!(get_auth_user(&auth), None);
            assert_eq!(
                check_auth(&auth, "GET", "/file.txt", "user", "pass"),
                AuthResult::Invalid
            );
        }

        let nonce = nonce_with_offset(60);
        let digest = digest_authorization("user", "pass", &nonce, "/file.txt", "00000001");
        let raw = digest.to_str().unwrap();
        let rest = raw.strip_prefix("Digest ").unwrap();
        for authorization in [
            format!("digest {rest}"),
            format!("DIGEST   {rest}"),
            format!("dIgEsT  {rest}"),
        ] {
            let auth = HeaderValue::from_str(&authorization).unwrap();
            assert_eq!(get_auth_user(&auth).as_deref(), Some("user"));
            assert_eq!(
                check_auth(&auth, "GET", "/file.txt", "user", "pass"),
                AuthResult::Valid
            );
        }
        let auth = HeaderValue::from_str(&format!("Digest\t{rest}")).unwrap();
        assert_eq!(get_auth_user(&auth), None);
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", "user", "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_digest_auth_param_whitespace_and_escapes() {
        let user = "a\"b\\c";
        let pass = "pass";
        let nonce = nonce_with_offset(70);
        let mut ha1 = Context::new();
        ha1.consume(format!("{user}:{REALM}:{pass}").as_bytes());
        let ha1 = format!("{:x}", ha1.finalize());
        let mut ha2 = Context::new();
        ha2.consume(b"GET:/file.txt");
        let ha2 = format!("{:x}", ha2.finalize());
        let cnonce = "0123456789abcdef";
        let mut resp = Context::new();
        resp.consume(ha1.as_bytes());
        resp.consume(b":");
        resp.consume(nonce.as_bytes());
        resp.consume(b":00000001:");
        resp.consume(cnonce.as_bytes());
        resp.consume(b":auth:");
        resp.consume(ha2.as_bytes());
        let response = format!("{:x}", resp.finalize());
        let auth = HeaderValue::from_str(&format!(
            "Digest Username = \"a\\\"b\\\\c\", realm = \"DUFS\", nonce = \"{nonce}\", uri = \"/file.txt\", response = \"{response}\", qop = auth, nc = 00000001, cnonce = \"{cnonce}\""
        ))
        .unwrap();
        assert_eq!(get_auth_user(&auth).as_deref(), Some(user));
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, pass),
            AuthResult::Valid
        );
    }

    #[test]
    fn test_www_authenticate_basic_charset() {
        let args = Args::default();
        let mut res = Response::default();
        www_authenticate(&mut res, &args, false).unwrap();
        let challenges: Vec<&str> = res
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(challenges.contains(&"Basic realm=\"DUFS\", charset=\"UTF-8\""));

        let mut args = Args::default();
        args.auth.use_hashed_password = true;
        let mut res = Response::default();
        www_authenticate(&mut res, &args, false).unwrap();
        let challenges: Vec<&str> = res
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(challenges, vec!["Basic realm=\"DUFS\", charset=\"UTF-8\""]);
    }

    #[test]
    fn test_validate_nonce_custom_timeout() {
        let secret = test_nonce_secret();
        let nonce = nonce_with_offset(120);
        assert!(!validate_nonce(nonce.as_bytes(), &secret, Duration::from_secs(60)).unwrap());
        assert!(validate_nonce(nonce.as_bytes(), &secret, Duration::from_secs(300)).unwrap());

        let user = "custom-timeout";
        let auth = digest_authorization(user, "pass", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth_with_timeout(
                &auth,
                "GET",
                "/file.txt",
                user,
                "pass",
                &secret,
                Duration::from_secs(60)
            ),
            AuthResult::Stale
        );
        let valid_nonce = nonce_with_offset(121);
        let auth = digest_authorization(user, "pass", &valid_nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth_with_timeout(
                &auth,
                "GET",
                "/file.txt",
                user,
                "pass",
                &secret,
                Duration::from_secs(300)
            ),
            AuthResult::Valid
        );
    }

    #[test]
    fn test_digest_binds_uri_to_request_target() {
        let user = "uri-user";
        let nonce = nonce_with_offset(10);
        let auth = digest_authorization(user, "pass", &nonce, "/public/hello.txt", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/public/hello.txt", user, "pass"),
            AuthResult::Valid
        );
        // the same header must not authenticate a different resource
        assert_eq!(
            check_auth(&auth, "GET", "/private/secret.txt", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_digest_binds_query_to_request_target() {
        let user = "query-user";
        let nonce = nonce_with_offset(20);
        let auth = digest_authorization(user, "pass", &nonce, "/dir/?simple", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/dir/?simple", user, "pass"),
            AuthResult::Valid
        );
        // query flags such as ?zip must be covered by the digest too
        assert_eq!(
            check_auth(&auth, "GET", "/dir/?zip", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_digest_replay_is_allowed() {
        let user = "replay-user";
        let nonce = nonce_with_offset(30);
        let auth = digest_authorization(user, "pass", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, "pass"),
            AuthResult::Valid
        );
        // Digest replay protection is intentionally not tracked: replaying the
        // same header while the nonce is valid is accepted.
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, "pass"),
            AuthResult::Valid
        );
        // Counts out of order and repeated are accepted for the same reason.
        let next = digest_authorization(user, "pass", &nonce, "/file.txt", "00000002");
        assert_eq!(
            check_auth(&next, "GET", "/file.txt", user, "pass"),
            AuthResult::Valid
        );
        let older = digest_authorization(user, "pass", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&older, "GET", "/file.txt", user, "pass"),
            AuthResult::Valid
        );
        // malformed / non-8-digit counts are still rejected
        let malformed = digest_authorization(user, "pass", &nonce, "/file.txt", "000003");
        assert_eq!(
            check_auth(&malformed, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_digest_expired_nonce_is_stale() {
        let user = "stale-user";
        let nonce = nonce_with_offset(DEFAULT_DIGEST_AUTH_TIMEOUT.as_secs() as u32 + 60);
        let auth = digest_authorization(user, "pass", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&auth, "GET", "/file.txt", user, "pass"),
            AuthResult::Stale
        );

        // Only a valid digest gets the stale hint.
        let wrong_pass = digest_authorization(user, "wrong", &nonce, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&wrong_pass, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );
        let wrong_uri = digest_authorization(user, "pass", &nonce, "/other.txt", "00000001");
        assert_eq!(
            check_auth(&wrong_uri, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );

        // A forged nonce must never be reported as stale.
        let mut tampered = nonce.into_bytes();
        let last = tampered.last_mut().unwrap();
        *last = if *last == b'0' { b'1' } else { b'0' };
        let tampered = std::str::from_utf8(&tampered).unwrap().to_string();
        let forged = digest_authorization(user, "pass", &tampered, "/file.txt", "00000001");
        assert_eq!(
            check_auth(&forged, "GET", "/file.txt", user, "pass"),
            AuthResult::Invalid
        );
    }

    #[test]
    fn test_www_authenticate_stale_flag() {
        let args = Args::default();

        let mut res = Response::default();
        www_authenticate(&mut res, &args, true).unwrap();
        let challenges: Vec<&str> = res
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(challenges.iter().any(|v| v.contains("stale=true")));

        let mut res = Response::default();
        www_authenticate(&mut res, &args, false).unwrap();
        let challenges: Vec<&str> = res
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(challenges.iter().all(|v| !v.contains("stale=true")));
    }
}
