use super::*;

pub(crate) fn add_cors(res: &mut Response) {
    // A wildcard origin cannot be combined with credentialed requests, so the
    // credentials header is deliberately omitted. dufs authenticates with
    // Basic/Digest rather than cookies, and CORS stays as permissive as
    // possible for every other request.
    res.headers_mut()
        .typed_insert(AccessControlAllowOrigin::ANY);
    res.headers_mut().insert(
        "Access-Control-Allow-Methods",
        HeaderValue::from_static("*"),
    );
    res.headers_mut().insert(
        "Access-Control-Allow-Headers",
        HeaderValue::from_static("Authorization,*"),
    );
    res.headers_mut().insert(
        "Access-Control-Expose-Headers",
        HeaderValue::from_static("*"),
    );
}

pub(crate) fn res_multistatus(res: &mut Response, content: &str) {
    *res.status_mut() = StatusCode::MULTI_STATUS;
    res.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    *res.body_mut() = body_full(format!(
        r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:">
{content}
</D:multistatus>"#,
    ));
}

pub(crate) fn status_not_found(res: &mut Response) {
    *res.status_mut() = StatusCode::NOT_FOUND;
    *res.body_mut() = body_full("Not Found");
}

pub(crate) fn status_no_content(res: &mut Response) {
    *res.status_mut() = StatusCode::NO_CONTENT;
}

#[derive(Clone, Copy)]
pub(crate) enum Disposition {
    Inline,
    Attachment,
}

pub(crate) fn set_content_disposition(
    res: &mut Response,
    disposition: Disposition,
    filename: &str,
) -> Result<()> {
    let kind = match disposition {
        Disposition::Inline => "inline",
        Disposition::Attachment => "attachment",
    };
    let filename: String = filename
        .chars()
        .map(|ch| {
            if ch.is_ascii_control() && ch != '\t' {
                ' '
            } else {
                ch
            }
        })
        .collect();
    let quoted = filename.replace('\\', "\\\\").replace('"', "\\\"");
    let value = if filename.is_ascii() {
        HeaderValue::from_str(&format!("{kind}; filename=\"{quoted}\"",))?
    } else {
        HeaderValue::from_bytes(
            format!(
                "{kind}; filename=\"{quoted}\"; filename*=UTF-8''{}",
                encode_uri(&filename),
            )
            .as_bytes(),
        )?
    };
    res.headers_mut().insert(CONTENT_DISPOSITION, value);
    Ok(())
}

pub(crate) fn set_webdav_headers(res: &mut Response) {
    res.headers_mut().insert(
        "Allow",
        HeaderValue::from_static(
            "GET,HEAD,PUT,OPTIONS,DELETE,PATCH,PROPFIND,COPY,MOVE,CHECKAUTH,LOGOUT",
        ),
    );
    res.headers_mut()
        .insert("DAV", HeaderValue::from_static("1, 2, 3"));
}

pub(crate) async fn get_content_type(path: &Path) -> Result<String> {
    let mut buffer: Vec<u8> = vec![];
    fs::File::open(path)
        .await?
        .take(1024)
        .read_to_end(&mut buffer)
        .await?;
    let mime = mime_guess::from_path(path).first();
    let is_text = content_inspector::inspect(&buffer).is_text();
    let content_type = if is_text {
        let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Allow);
        detector.feed(&buffer, buffer.len() < 1024);
        let enc = detector.guess(None, chardetng::Utf8Detection::Allow);
        let charset = format!("; charset={}", enc.name());
        match mime {
            Some(m) => format!("{m}{charset}"),
            None => format!("text/plain{charset}"),
        }
    } else {
        match mime {
            Some(m) => m.to_string(),
            None => "application/octet-stream".into(),
        }
    };
    Ok(content_type)
}

impl Server {
    pub(crate) fn auth_reject(&self, res: &mut Response, stale: bool) -> Result<()> {
        set_webdav_headers(res);

        www_authenticate(res, &self.args, stale)?;
        *res.status_mut() = StatusCode::UNAUTHORIZED;
        Ok(())
    }
}
