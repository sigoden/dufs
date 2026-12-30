use super::*;
use std::collections::HashSet;
use xml::reader::{EventReader, XmlEvent};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct DavName {
    namespace: Option<String>,
    local: String,
}

impl DavName {
    fn dav(local: &str) -> Self {
        Self {
            namespace: Some("DAV:".to_string()),
            local: local.to_string(),
        }
    }

    fn is_dav(&self) -> bool {
        self.namespace.as_deref() == Some("DAV:")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DavDepth {
    Zero,
    One,
    Infinity,
}

impl DavDepth {
    fn parse_with_default(headers: &HeaderMap, default: Self) -> Option<Self> {
        let mut values = headers.get_all("depth").iter();
        let value = values.next();
        if values.next().is_some() {
            return None;
        }
        match value {
            None => Some(default),
            Some(value) => match value.to_str().ok()?.trim() {
                "0" => Some(Self::Zero),
                "1" => Some(Self::One),
                value if value.eq_ignore_ascii_case("infinity") => Some(Self::Infinity),
                _ => None,
            },
        }
    }

    pub(crate) fn parse_propfind(headers: &HeaderMap) -> Option<Self> {
        // Compatibility with existing clients: PROPFIND without a Depth header
        // defaults to Depth: 1 rather than RFC 4918's recommended infinity,
        // avoiding expensive recursive walks or 403 propfind-finite-depth
        // responses when the header is omitted.
        Self::parse_with_default(headers, Self::One)
    }

    pub(crate) fn parse_copy(headers: &HeaderMap) -> Option<Self> {
        Self::parse_with_default(headers, Self::Infinity)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PropfindKind {
    AllProp,
    PropName,
    Prop,
}

pub(crate) struct PropfindRequest {
    kind: PropfindKind,
    props: Vec<DavName>,
}

impl PropfindRequest {
    fn allprop() -> Self {
        Self {
            kind: PropfindKind::AllProp,
            props: Vec::new(),
        }
    }
}

fn owned_dav_name(name: &xml::name::OwnedName) -> DavName {
    DavName {
        namespace: name.namespace.clone(),
        local: name.local_name.clone(),
    }
}

fn is_dav_element(name: &xml::name::OwnedName, local: &str) -> bool {
    name.namespace.as_deref() == Some("DAV:") && name.local_name == local
}

const MAX_DAV_PROPERTIES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PropfindBodyError {
    Invalid,
    TooManyProperties,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProppatchBodyError {
    Invalid,
    TooManyProperties,
}

/// Parse a PROPFIND XML body. An empty body means `allprop` (RFC 4918 §9.1).
pub(crate) fn parse_propfind_body(body: &[u8]) -> Result<PropfindRequest, PropfindBodyError> {
    if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(PropfindRequest::allprop());
    }
    let parser = EventReader::new(body);
    let mut depth = 0usize;
    let mut skip_depth: Option<usize> = None;
    let mut saw_root = false;
    let mut kind: Option<PropfindKind> = None;
    let mut props = Vec::new();
    let mut collecting: Option<usize> = None;
    let mut saw_include = false;
    for event in parser {
        match event.map_err(|_| PropfindBodyError::Invalid)? {
            XmlEvent::StartElement { name, .. } => {
                depth += 1;
                if skip_depth.is_some() {
                    continue;
                }
                if depth == 1 {
                    if saw_root || !is_dav_element(&name, "propfind") {
                        return Err(PropfindBodyError::Invalid);
                    }
                    saw_root = true;
                } else if depth == 2 {
                    if is_dav_element(&name, "prop") {
                        if kind.is_some() {
                            return Err(PropfindBodyError::Invalid);
                        }
                        kind = Some(PropfindKind::Prop);
                        collecting = Some(depth);
                    } else if is_dav_element(&name, "propname") {
                        if kind.is_some() {
                            return Err(PropfindBodyError::Invalid);
                        }
                        kind = Some(PropfindKind::PropName);
                    } else if is_dav_element(&name, "allprop") {
                        if kind.is_some() {
                            return Err(PropfindBodyError::Invalid);
                        }
                        kind = Some(PropfindKind::AllProp);
                    } else if is_dav_element(&name, "include") {
                        if kind != Some(PropfindKind::AllProp) || saw_include {
                            return Err(PropfindBodyError::Invalid);
                        }
                        saw_include = true;
                        collecting = Some(depth);
                    } else {
                        // RFC 4918 §17: ignore unrecognized extension elements
                        // together with their children (see Appendix A.4).
                        skip_depth = Some(depth);
                    }
                } else {
                    match collecting {
                        // RFC 4918 §14.20: `prop` must not contain property
                        // values; `include` children are property names only.
                        Some(start) if depth == start + 1 => {
                            if props.len() >= MAX_DAV_PROPERTIES {
                                return Err(PropfindBodyError::TooManyProperties);
                            }
                            props.push(owned_dav_name(&name));
                        }
                        // RFC 4918 §17: extension elements are allowed inside
                        // EMPTY elements such as `allprop` and `propname`.
                        None if matches!(
                            kind,
                            Some(PropfindKind::AllProp) | Some(PropfindKind::PropName)
                        ) =>
                        {
                            if name.namespace.as_deref() == Some("DAV:") {
                                return Err(PropfindBodyError::Invalid);
                            }
                            skip_depth = Some(depth);
                        }
                        _ => return Err(PropfindBodyError::Invalid),
                    }
                }
            }
            XmlEvent::EndElement { .. } => {
                if skip_depth == Some(depth) {
                    skip_depth = None;
                } else if skip_depth.is_none() && collecting == Some(depth) {
                    collecting = None;
                }
                depth = depth.saturating_sub(1);
            }
            XmlEvent::Characters(text) | XmlEvent::CData(text)
                if skip_depth.is_none() && !text.trim().is_empty() =>
            {
                return Err(PropfindBodyError::Invalid);
            }
            _ => {}
        }
    }
    if !saw_root {
        return Err(PropfindBodyError::Invalid);
    }
    let Some(kind) = kind else {
        return Err(PropfindBodyError::Invalid);
    };
    Ok(PropfindRequest { kind, props })
}

/// Parse a PROPPATCH XML body and collect every property named in a
/// `set`/`remove` instruction. This server rejects changes to all properties,
/// but it must still parse the request and report each requested property.
pub(crate) fn parse_proppatch_body(body: &[u8]) -> Result<Vec<DavName>, ProppatchBodyError> {
    if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Err(ProppatchBodyError::Invalid);
    }
    let parser = EventReader::new(body);
    let mut depth = 0usize;
    let mut skip_depth: Option<usize> = None;
    let mut saw_root = false;
    let mut saw_instruction = false;
    let mut instruction_depth: Option<usize> = None;
    let mut instruction_is_remove = false;
    let mut instruction_has_prop = false;
    let mut prop_depth: Option<usize> = None;
    let mut props = Vec::new();
    for event in parser {
        match event.map_err(|_| ProppatchBodyError::Invalid)? {
            XmlEvent::StartElement { name, .. } => {
                depth += 1;
                if skip_depth.is_some() {
                    continue;
                }
                if depth == 1 {
                    if saw_root || !is_dav_element(&name, "propertyupdate") {
                        return Err(ProppatchBodyError::Invalid);
                    }
                    saw_root = true;
                } else if depth == 2 {
                    let is_set = is_dav_element(&name, "set");
                    let is_remove = is_dav_element(&name, "remove");
                    if !is_set && !is_remove {
                        // RFC 4918 §17: ignore unrecognized extension elements.
                        skip_depth = Some(depth);
                        continue;
                    }
                    saw_instruction = true;
                    instruction_depth = Some(depth);
                    instruction_is_remove = is_remove;
                    instruction_has_prop = false;
                } else if depth == 3 {
                    if instruction_depth != Some(2) {
                        return Err(ProppatchBodyError::Invalid);
                    }
                    if !is_dav_element(&name, "prop") {
                        skip_depth = Some(depth);
                        continue;
                    }
                    if instruction_has_prop {
                        return Err(ProppatchBodyError::Invalid);
                    }
                    instruction_has_prop = true;
                    prop_depth = Some(depth);
                } else if prop_depth.is_none() {
                    return Err(ProppatchBodyError::Invalid);
                } else if depth == 4 {
                    if props.len() >= MAX_DAV_PROPERTIES {
                        return Err(ProppatchBodyError::TooManyProperties);
                    }
                    props.push(owned_dav_name(&name));
                } else if instruction_is_remove {
                    // RFC 4918 §14.23: `remove` property elements must be empty.
                    return Err(ProppatchBodyError::Invalid);
                }
            }
            XmlEvent::EndElement { .. } => {
                if skip_depth == Some(depth) {
                    skip_depth = None;
                } else if skip_depth.is_none() {
                    if prop_depth == Some(depth) {
                        prop_depth = None;
                    }
                    if instruction_depth == Some(depth) {
                        if !instruction_has_prop {
                            return Err(ProppatchBodyError::Invalid);
                        }
                        instruction_depth = None;
                        instruction_is_remove = false;
                        instruction_has_prop = false;
                    }
                }
                depth = depth.saturating_sub(1);
            }
            XmlEvent::Characters(text) | XmlEvent::CData(text)
                if skip_depth.is_none() && !text.trim().is_empty() =>
            {
                // `set` property values may contain text, but structural
                // elements must not. `remove` properties must be empty.
                let in_set_property_value = !instruction_is_remove
                    && prop_depth.is_some_and(|prop_depth| depth > prop_depth);
                if !in_set_property_value {
                    return Err(ProppatchBodyError::Invalid);
                }
            }
            _ => {}
        }
    }
    if !saw_root || !saw_instruction || props.is_empty() {
        return Err(ProppatchBodyError::Invalid);
    }
    Ok(props)
}

fn escape_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn format_prop(name: &DavName, value: Option<&str>) -> String {
    if name.is_dav() {
        match value {
            Some(value) => format!("<D:{}>{value}</D:{}>", name.local, name.local),
            None => format!("<D:{}/>", name.local),
        }
    } else if let Some(namespace) = &name.namespace {
        format!("<P:{} xmlns:P=\"{}\"/>", name.local, escape_attr(namespace))
    } else {
        format!("<{}/>", name.local)
    }
}

fn dav_property_value(item: &PathItem, name: &DavName) -> Option<String> {
    if !name.is_dav() {
        return None;
    }
    let mtime = Timestamp::from_millisecond(item.mtime as i64)
        .ok()
        .and_then(|value| {
            DateTimePrinter::new()
                .timestamp_to_rfc9110_string(&value)
                .ok()
        })
        .unwrap_or_default();
    match name.local.as_str() {
        "displayname" => Some(escape_str_pcdata(item.base_name()).into_owned()),
        "getlastmodified" => Some(mtime),
        "resourcetype" => Some(if item.is_dir() {
            "<D:collection/>".to_string()
        } else {
            String::new()
        }),
        "getcontentlength" if !item.is_dir() => Some(item.size.to_string()),
        "getetag" => item
            .etag
            .as_deref()
            .map(|etag| escape_str_pcdata(etag).into_owned()),
        "supportedlock" | "lockdiscovery" => Some(String::new()),
        _ => None,
    }
}

fn dav_allprop_names(item: &PathItem) -> Vec<DavName> {
    let mut names = vec![
        DavName::dav("displayname"),
        DavName::dav("getlastmodified"),
        DavName::dav("resourcetype"),
    ];
    if item.is_dir() {
        names.push(DavName::dav("supportedlock"));
        names.push(DavName::dav("lockdiscovery"));
    } else {
        names.push(DavName::dav("getcontentlength"));
        if item.etag.is_some() {
            names.push(DavName::dav("getetag"));
        }
        names.push(DavName::dav("supportedlock"));
        names.push(DavName::dav("lockdiscovery"));
    }
    names
}

fn to_dav_response(item: &PathItem, prefix: &str, request: &PropfindRequest) -> String {
    let href = item.dav_href(prefix);
    if request.kind == PropfindKind::PropName {
        let mut props = String::new();
        for name in dav_allprop_names(item) {
            props.push_str(&format_prop(&name, None));
        }
        return format!(
            r#"<D:response>
<D:href>{href}</D:href>
<D:propstat>
<D:prop>{props}</D:prop>
<D:status>HTTP/1.1 200 OK</D:status>
</D:propstat>
</D:response>"#
        );
    }

    let requested: Vec<DavName> = if request.kind == PropfindKind::AllProp {
        let mut names = dav_allprop_names(item);
        for name in &request.props {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        names
    } else {
        let mut seen = HashSet::new();
        request
            .props
            .iter()
            .filter(|name| seen.insert((*name).clone()))
            .cloned()
            .collect()
    };

    let mut found = String::new();
    let mut missing = String::new();
    for name in requested {
        match dav_property_value(item, &name) {
            Some(value) => found.push_str(&format_prop(&name, Some(&value))),
            None => missing.push_str(&format_prop(&name, None)),
        }
    }
    let mut propstats = String::new();
    if !found.is_empty() || missing.is_empty() {
        propstats.push_str(&format!(
            "<D:propstat>\n<D:prop>{found}</D:prop>\n<D:status>HTTP/1.1 200 OK</D:status>\n</D:propstat>"
        ));
    }
    if !missing.is_empty() {
        propstats.push_str(&format!(
            "<D:propstat>\n<D:prop>{missing}</D:prop>\n<D:status>HTTP/1.1 404 Not Found</D:status>\n</D:propstat>"
        ));
    }
    format!(
        r#"<D:response>
<D:href>{href}</D:href>
{propstats}
</D:response>"#
    )
}

/// RFC 4918 §9.1: PROPFIND with `Depth: infinity` is rejected because this
/// server only supports finite-depth PROPFIND on collections.
pub(crate) fn reject_propfind_infinite_depth(depth: DavDepth, res: &mut Response) -> bool {
    if depth != DavDepth::Infinity {
        return false;
    }
    *res.status_mut() = StatusCode::FORBIDDEN;
    res.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    *res.body_mut() = body_full(
        r#"<?xml version="1.0" encoding="utf-8" ?>
<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>"#,
    );
    true
}

impl Server {
    pub(crate) async fn handle_delete(&self, path: &Path, res: &mut Response) -> Result<()> {
        match remove_fs_entry(path).await {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                status_not_found(res);
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        }

        status_no_content(res);
        Ok(())
    }

    pub(crate) async fn handle_propfind_dir(
        &self,
        path: &Path,
        depth: DavDepth,
        request: &PropfindRequest,
        ctx: &RequestContext<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths = match self.to_pathitem(path, &self.args.serve_path).await {
            Ok(Some(v)) => vec![v],
            Ok(None) => vec![],
            Err(err) if is_not_found_error(&err) => {
                status_not_found(res);
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        if depth == DavDepth::One {
            match self
                .list_dir(path, &self.args.serve_path, &ctx.access_paths, ctx.user())
                .await
            {
                Ok(child) => paths.extend(child),
                Err(err) if is_not_found_error(&err) => {
                    status_not_found(res);
                    return Ok(());
                }
                Err(_) => {
                    DufsErrorCode::InternalError.respond(res);
                    return Ok(());
                }
            }
        }
        let output = paths
            .iter()
            .map(|v| to_dav_response(v, self.args.uri_prefix.as_str(), request))
            .collect::<String>();
        res_multistatus(res, &output);
        Ok(())
    }

    pub(crate) async fn handle_propfind_file(
        &self,
        path: &Path,
        request: &PropfindRequest,
        res: &mut Response,
    ) -> Result<()> {
        match self.to_pathitem(path, &self.args.serve_path).await {
            Ok(Some(pathitem)) => {
                res_multistatus(
                    res,
                    &to_dav_response(&pathitem, self.args.uri_prefix.as_str(), request),
                );
            }
            Ok(None) => status_not_found(res),
            Err(err) if is_not_found_error(&err) => status_not_found(res),
            Err(err) => return Err(err),
        }
        Ok(())
    }

    pub(crate) async fn handle_mkcol(
        &self,
        path: &Path,
        allow: &HeaderValue,
        res: &mut Response,
    ) -> Result<()> {
        if fs::symlink_metadata(path).await.is_ok() {
            DufsErrorCode::AlreadyExists
                .respond_method_not_allowed(res, &allow_without(allow, "MKCOL"));
            return Ok(());
        }
        if has_unusable_ancestor(path).await {
            DufsErrorCode::Conflict.respond(res);
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            if let Err(err) = fs::create_dir_all(parent).await {
                match err.kind() {
                    io::ErrorKind::AlreadyExists
                    | io::ErrorKind::NotFound
                    | io::ErrorKind::NotADirectory => {
                        DufsErrorCode::Conflict.respond(res);
                        return Ok(());
                    }
                    _ => return Err(err.into()),
                }
            }
        }
        match fs::create_dir(path).await {
            Ok(()) => {
                *res.status_mut() = StatusCode::CREATED;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if fs::symlink_metadata(path).await.is_ok() {
                    DufsErrorCode::AlreadyExists
                        .respond_method_not_allowed(res, &allow_without(allow, "MKCOL"));
                } else {
                    DufsErrorCode::Conflict.respond(res);
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                DufsErrorCode::Conflict.respond(res);
            }
            Err(err) => return Err(err.into()),
        }
        Ok(())
    }

    pub(crate) async fn handle_copy(
        &self,
        path: &Path,
        req: &HeadRequest,
        ctx: &RequestContext<'_>,
        target: PreconditionTarget<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let Some(dest) = self.extract_dest(req, path, ctx.user(), res).await else {
            return Ok(());
        };
        if dest.path == self.args.serve_path {
            DufsErrorCode::InvalidDestination.respond(res);
            return Ok(());
        }

        let source_entry_meta = match fs::symlink_metadata(path).await {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                status_not_found(res);
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };
        let source_entry_is_dir = source_entry_meta.is_dir();
        if !source_entry_is_dir {
            // A symlink to a directory is still a link entry. Keep treating it
            // as an unsupported collection source rather than recursively
            // copying through a possibly external link.
            if fs::metadata(path).await.is_ok_and(|meta| meta.is_dir()) {
                DufsErrorCode::IsADirectory.respond(res);
                return Ok(());
            }
        }

        let Some(overwrite) = parse_overwrite(req.headers()) else {
            DufsErrorCode::InvalidOverwrite.respond(res);
            return Ok(());
        };
        if overwrite && (same_entry(path, &dest.path).await || same_target(path, &dest.path).await)
        {
            DufsErrorCode::Forbidden
                .respond_with(res, "Forbidden: source and destination are the same");
            return Ok(());
        }
        let Ok(src_meta) = fs::metadata(path).await else {
            status_not_found(res);
            return Ok(());
        };
        if !source_entry_is_dir && src_meta.is_dir() {
            DufsErrorCode::IsADirectory.respond(res);
            return Ok(());
        }
        // COPY overwrite replaces an existing destination entry itself rather
        // than following a final destination symlink.
        if self
            .guard_root_contained(&dest.path, RootGuardMode::FinalSymlinkEntry)
            .await
        {
            DufsErrorCode::InvalidDestination.respond(res);
            return Ok(());
        }

        let copy_depth = if source_entry_is_dir {
            match DavDepth::parse_copy(req.headers()) {
                Some(DavDepth::Zero) => DavDepth::Zero,
                Some(DavDepth::Infinity) => DavDepth::Infinity,
                _ => {
                    DufsErrorCode::InvalidDepth
                        .respond_with(res, "Invalid depth: expected 0 or infinity.");
                    return Ok(());
                }
            }
        } else {
            DavDepth::Infinity
        };
        let mut dest_existed = fs::symlink_metadata(&dest.path).await.is_ok();
        if !overwrite && dest_existed {
            DufsErrorCode::DestinationExists.respond(res);
            return Ok(());
        }
        if dest_existed && overwrite && !self.args.allow_delete {
            DufsErrorCode::DeleteDisabled.respond(res);
            return Ok(());
        }
        if source_entry_is_dir && dest_parent_in_dir(&dest.path, path).await {
            DufsErrorCode::Conflict
                .respond_with(res, "Conflict: destination is inside the source directory");
            return Ok(());
        }
        if dest_existed && dest_parent_in_dir(path, &dest.path).await {
            DufsErrorCode::Conflict
                .respond_with(res, "Conflict: source is inside the destination directory");
            return Ok(());
        }
        if source_entry_is_dir && copy_depth == DavDepth::Infinity {
            let copy_tree_supported = match tokio::task::spawn_blocking({
                let path = path.to_path_buf();
                move || collection_copy_supported(&path)
            })
            .await
            {
                Ok(Ok(supported)) => supported,
                Ok(Err(err)) if err.kind() == io::ErrorKind::NotFound => {
                    status_not_found(res);
                    return Ok(());
                }
                _ => false,
            };
            if !copy_tree_supported {
                status_forbidden_message(
                    res,
                    "Forbidden: collection contains entries that cannot be copied",
                );
                return Ok(());
            }
            if self.args.auth.has_rules() {
                let allowed = match self.collection_copy_allowed(path, ctx.user()).await {
                    Ok(allowed) => allowed,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        status_not_found(res);
                        return Ok(());
                    }
                    Err(_) => false,
                };
                if !allowed {
                    DufsErrorCode::Forbidden.respond(res);
                    return Ok(());
                }
            }
        }

        // RFC 9110 §13.2.1: ignore conditional headers when the same request
        // without them would have failed before processing request content.
        if !self
            .check_dav_preconditions(req.headers(), target, ctx.user(), res)
            .await
        {
            return Ok(());
        }
        if entry_missing(path).await {
            status_not_found(res);
            return Ok(());
        }
        ensure_path_parent(&dest.path).await?;

        let mut failures = Vec::new();
        // RFC 4918 §9.8.5: an existing destination is removed before the copy
        // when Overwrite is T. No temporary sibling is created in the parent.
        if dest_existed && overwrite {
            match remove_fs_entry(&dest.path).await {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    dest_existed = false;
                }
                Err(err) => return Err(err.into()),
            }
        }
        if let Err(err) = copy_entry(
            path,
            source_entry_is_dir,
            copy_depth,
            &dest.path,
            &mut failures,
        )
        .await
        {
            return respond_copy_entry_error(path, err, res).await;
        }
        if !failures.is_empty() {
            self.respond_copy_failures(&dest.path, &failures, res);
            return Ok(());
        }

        // RFC 4918 §9.8.5: 201 when a new destination is created, 204 when an
        // existing destination is overwritten.
        if dest_existed {
            status_no_content(res);
        } else {
            *res.status_mut() = StatusCode::CREATED;
        }
        Ok(())
    }

    pub(crate) async fn handle_move(
        &self,
        path: &Path,
        req: &HeadRequest,
        ctx: &RequestContext<'_>,
        target: PreconditionTarget<'_>,
        res: &mut Response,
    ) -> Result<()> {
        let Some(dest) = self.extract_dest(req, path, ctx.user(), res).await else {
            return Ok(());
        };
        if dest.path == self.args.serve_path {
            DufsErrorCode::InvalidDestination.respond(res);
            return Ok(());
        }

        // A relative symlink resolves against its own parent directory, so moving
        // it to a different parent changes what it points at without changing the
        // request path. The target check below would catch the new target, but
        // refusing the move as well closes the race between that check and the
        // following filesystem operation. Renaming a symlink within the same
        // parent preserves its target, but moving a directory that contains a
        // symlink can still expose the link under a new path while another
        // request is being authorized, so those moves are refused as well.
        if self.args.auth.has_rules()
            && contains_symlink(path).await
            && (path.parent() != dest.path.parent() || !is_symlink_path(path).await)
        {
            DufsErrorCode::Forbidden.respond_with(
                res,
                "Forbidden: cannot move symlinks when access rules are enabled",
            );
            return Ok(());
        }

        if self
            .guard_root_contained(&dest.path, RootGuardMode::FinalSymlinkEntry)
            .await
        {
            DufsErrorCode::InvalidDestination.respond(res);
            return Ok(());
        }

        let Some(overwrite) = parse_overwrite(req.headers()) else {
            DufsErrorCode::InvalidOverwrite.respond(res);
            return Ok(());
        };
        let mut dest_meta = if dest.case_rename {
            None
        } else {
            fs::symlink_metadata(&dest.path).await.ok()
        };
        if dest_meta.is_some() && !overwrite {
            // Report whether the destination should be treated as a
            // directory container, following a directory symlink even
            // though overwrite/type checks operate on the link entry.
            let dest_is_dir = fs::metadata(&dest.path)
                .await
                .is_ok_and(|meta| meta.is_dir());
            let dest_entry_is_dir = dest_meta.as_ref().is_some_and(|meta| meta.is_dir());
            DufsErrorCode::DestinationExists.respond(res);
            res.headers_mut().insert(
                DESTINATION_IS_DIR_HEADER,
                HeaderValue::from_static(if dest_is_dir { "true" } else { "false" }),
            );
            res.headers_mut().insert(
                DESTINATION_ENTRY_IS_DIR_HEADER,
                HeaderValue::from_static(if dest_entry_is_dir { "true" } else { "false" }),
            );
            return Ok(());
        }
        if !dest.case_rename && same_entry(path, &dest.path).await {
            DufsErrorCode::Forbidden
                .respond_with(res, "Forbidden: source and destination are the same");
            return Ok(());
        }
        if !dest.case_rename && symlink_targets_entry(path, &dest.path).await {
            DufsErrorCode::Forbidden.respond_with(
                res,
                "Forbidden: destination is the target of the source symlink",
            );
            return Ok(());
        }
        let src_is_dir = fs::symlink_metadata(path)
            .await
            .is_ok_and(|meta| meta.is_dir());
        // Renaming a directory into itself fails with EINVAL after creating
        // any missing destination parents. Reject it before touching the
        // filesystem so a bad destination leaves the source tree unchanged.
        if src_is_dir && !dest.case_rename && dest_parent_in_dir(&dest.path, path).await {
            DufsErrorCode::Conflict
                .respond_with(res, "Conflict: destination is inside the source directory");
            return Ok(());
        }
        if dest_meta.is_some() && dest_parent_in_dir(path, &dest.path).await {
            DufsErrorCode::Conflict
                .respond_with(res, "Conflict: source is inside the destination directory");
            return Ok(());
        }

        // A relative symlink's text resolves against its new parent after a
        // move; if that makes it loop back to an existing regular-file
        // destination, overwrite destroys the file. Missing or symlink
        // destinations are intentionally allowed.
        if !dest.case_rename && symlink_move_would_loop(path, &dest.path).await {
            DufsErrorCode::Forbidden.respond_with(
                res,
                "Forbidden: destination would make the source symlink point to itself",
            );
            return Ok(());
        }

        // RFC 9110 §13.2.1: ignore conditional headers when the same request
        // without them would have failed before processing request content.
        if !self
            .check_dav_preconditions(req.headers(), target, ctx.user(), res)
            .await
        {
            return Ok(());
        }
        if entry_missing(path).await {
            status_not_found(res);
            return Ok(());
        }
        ensure_path_parent(&dest.path).await?;

        // RFC 4918 §9.9.3: an existing destination is removed with Depth:
        // infinity before the move when Overwrite is T.
        if dest_meta.is_some() {
            match remove_fs_entry(&dest.path).await {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    dest_meta = None;
                }
                Err(err) => return Err(err.into()),
            }
        }

        match fs::rename(path, &dest.path).await {
            Ok(()) => {}
            Err(err) => match err.kind() {
                io::ErrorKind::DirectoryNotEmpty => {
                    DufsErrorCode::Conflict
                        .respond_with(res, "Conflict: destination directory is not empty");
                    return Ok(());
                }
                io::ErrorKind::AlreadyExists => {
                    DufsErrorCode::Conflict.respond(res);
                    return Ok(());
                }
                io::ErrorKind::InvalidInput => {
                    DufsErrorCode::Conflict.respond_with(res, "Conflict: invalid destination");
                    return Ok(());
                }
                io::ErrorKind::NotFound => {
                    if entry_missing(path).await {
                        status_not_found(res);
                    } else {
                        DufsErrorCode::Conflict.respond(res);
                    }
                    return Ok(());
                }
                _ => return Err(err.into()),
            },
        }

        // RFC 4918 §9.9.4: 201 when a new destination URL mapping is created,
        // 204 when an existing destination is overwritten. On a case-insensitive
        // filesystem a case-only rename resolves to the same entry and is 204;
        // on a case-sensitive filesystem it creates a new mapping and is 201.
        if dest.case_rename || dest_meta.is_some() {
            status_no_content(res);
        } else {
            *res.status_mut() = StatusCode::CREATED;
        }
        Ok(())
    }

    async fn collection_copy_allowed(&self, path: &Path, user: Option<&str>) -> io::Result<bool> {
        let method = Method::from_bytes(b"COPY").expect("valid COPY method");
        let mut entries = fs::read_dir(path).await?;
        while let Some(entry) = entries.next_entry().await? {
            let entry_path = entry.path();
            let Some(relative) = relative_path(&self.args.serve_path, &entry_path) else {
                return Ok(false);
            };
            if !self
                .args
                .auth
                .can_access(user, &relative, &method, &self.args.serve_path)
                .await
            {
                return Ok(false);
            }
            if entry.file_type().await?.is_dir()
                && !Box::pin(self.collection_copy_allowed(&entry_path, user)).await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) async fn handle_proppatch(
        &self,
        req_path: &str,
        props: Vec<DavName>,
        res: &mut Response,
    ) -> Result<()> {
        let mut seen = HashSet::new();
        let mut output_props = String::new();
        for prop in props {
            if seen.insert(prop.clone()) {
                output_props.push_str(&format_prop(&prop, None));
            }
        }
        let href = escape_str_pcdata(req_path);
        let output = format!(
            r#"<D:response>
<D:href>{href}</D:href>
<D:propstat>
<D:prop>{output_props}</D:prop>
<D:status>HTTP/1.1 403 Forbidden</D:status>
</D:propstat>
</D:response>"#
        );
        res_multistatus(res, &output);
        Ok(())
    }

    /// RFC 4918 §9.8.3: a failure on an internal member of a collection COPY
    /// must be reported as 207 Multi-Status with the offending member's URL.
    /// Any partial copy already written at the destination is intentionally left
    /// in place.
    fn respond_copy_failures(&self, dest: &Path, failures: &[CopyFailure], res: &mut Response) {
        let mut output = String::new();
        for failure in failures {
            let href = self.dav_dest_href(&failure.dest);
            let reason = failure.status.canonical_reason().unwrap_or("");
            output.push_str(&format!(
                "<D:response>\n<D:href>{href}</D:href>\n<D:status>HTTP/1.1 {} {reason}</D:status>\n</D:response>",
                failure.status.as_u16()
            ));
        }
        let dest_href = self.dav_dest_href(dest);
        output.push_str(&format!(
            "<D:response>\n<D:href>{dest_href}</D:href>\n<D:status>HTTP/1.1 409 Conflict</D:status>\n</D:response>"
        ));
        res_multistatus(res, &output);
    }

    fn dav_dest_href(&self, dest: &Path) -> String {
        let relative = relative_path(&self.args.serve_path, dest).unwrap_or_default();
        let href = encode_uri(&format!("{}{}", self.args.uri_prefix.as_str(), relative));
        escape_str_pcdata(&href).into_owned()
    }
}

struct CopyFailure {
    dest: PathBuf,
    status: StatusCode,
}

impl CopyFailure {
    fn from_io(dest: &Path, err: io::Error) -> Self {
        let status = match err.kind() {
            io::ErrorKind::AlreadyExists => StatusCode::PRECONDITION_FAILED,
            io::ErrorKind::NotFound => StatusCode::CONFLICT,
            io::ErrorKind::PermissionDenied => StatusCode::FORBIDDEN,
            io::ErrorKind::IsADirectory
            | io::ErrorKind::NotADirectory
            | io::ErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self {
            dest: dest.to_path_buf(),
            status,
        }
    }
}

fn collection_copy_supported(path: &Path) -> io::Result<bool> {
    for entry in WalkDir::new(path).follow_links(false) {
        let entry = entry?;
        let file_type = entry.file_type();
        if !file_type.is_dir() && !file_type.is_file() {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn copy_entry(
    src: &Path,
    src_is_dir: bool,
    depth: DavDepth,
    dest: &Path,
    failures: &mut Vec<CopyFailure>,
) -> io::Result<()> {
    if src_is_dir {
        if depth == DavDepth::Zero {
            fs::create_dir(dest).await
        } else {
            copy_directory_tree(src, dest, failures).await
        }
    } else {
        copy_new_file(src, dest).await
    }
}

async fn entry_missing(path: &Path) -> bool {
    matches!(
        fs::symlink_metadata(path).await,
        Err(err) if err.kind() == io::ErrorKind::NotFound
    )
}

async fn respond_copy_entry_error(src: &Path, err: io::Error, res: &mut Response) -> Result<()> {
    if err.kind() == io::ErrorKind::NotFound && entry_missing(src).await {
        status_not_found(res);
        return Ok(());
    }
    respond_copy_error(err, res)
}

fn respond_copy_error(err: io::Error, res: &mut Response) -> Result<()> {
    match err.kind() {
        io::ErrorKind::AlreadyExists => DufsErrorCode::DestinationExists.respond(res),
        io::ErrorKind::NotFound => DufsErrorCode::Conflict.respond(res),
        io::ErrorKind::IsADirectory | io::ErrorKind::NotADirectory => {
            DufsErrorCode::InvalidDestination.respond(res)
        }
        _ => return Err(err.into()),
    }
    Ok(())
}

async fn copy_directory_tree(
    src: &Path,
    dest: &Path,
    failures: &mut Vec<CopyFailure>,
) -> io::Result<()> {
    fs::create_dir(dest).await?;
    copy_directory_contents(src, dest, failures).await
}

async fn copy_directory_contents(
    src: &Path,
    dest: &Path,
    failures: &mut Vec<CopyFailure>,
) -> io::Result<()> {
    let mut entries = fs::read_dir(src).await?;
    while let Some(entry) = entries.next_entry().await? {
        let src_path = entry.path();
        let dest_path = dest.join(entry.file_name());
        let file_type = match entry.file_type().await {
            Ok(file_type) => file_type,
            Err(err) => {
                failures.push(CopyFailure::from_io(&dest_path, err));
                continue;
            }
        };
        let result = if file_type.is_dir() {
            Box::pin(copy_directory_tree(&src_path, &dest_path, failures)).await
        } else if file_type.is_file() {
            copy_new_file(&src_path, &dest_path).await
        } else {
            failures.push(CopyFailure {
                dest: dest_path,
                status: StatusCode::FORBIDDEN,
            });
            continue;
        };
        if let Err(err) = result {
            failures.push(CopyFailure::from_io(&dest_path, err));
        }
    }
    Ok(())
}

async fn remove_fs_entry(path: &Path) -> io::Result<()> {
    let result = remove_fs_entry_inner(path).await;
    if let Err(err) = result {
        // A concurrent delete can make the platform report a different error
        // (for example ERROR_ACCESS_DENIED on Windows) after the entry is
        // already gone or delete-pending. Report the operation as not found
        // so callers return 404/Conflict instead of 500.
        if err.kind() == io::ErrorKind::NotFound
            || entry_missing_after_delete_error(path, &err).await
        {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(not(windows))]
async fn entry_missing_after_delete_error(path: &Path, _err: &io::Error) -> bool {
    entry_missing(path).await
}

#[cfg(windows)]
async fn entry_missing_after_delete_error(path: &Path, err: &io::Error) -> bool {
    entry_missing(path).await
        || (is_access_denied_error(err) && wait_for_delete_pending(path).await)
}

#[cfg(windows)]
fn is_access_denied_error(err: &io::Error) -> bool {
    err.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32)
}

#[cfg(windows)]
async fn wait_for_delete_pending(path: &Path) -> bool {
    // While a deleted file has open handles, Windows keeps it in a
    // delete-pending state where concurrent deletes and metadata queries
    // fail with ERROR_ACCESS_DENIED. Wait briefly for that state to clear so
    // transient race errors are classified as NotFound, while genuine
    // permission errors (where the entry remains readable) still propagate.
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        match fs::symlink_metadata(path).await {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return true,
            Err(err) if is_access_denied_error(&err) => {}
            _ => return false,
        }
    }
    false
}

async fn remove_fs_entry_inner(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path).await?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if meta.file_type().is_symlink_dir() {
            return fs::remove_dir(path).await;
        }
    }
    if meta.is_dir() {
        match fs::remove_dir(path).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => {
                fs::remove_dir_all(path).await
            }
            Err(err) => Err(err),
        }
    } else {
        fs::remove_file(path).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dav_depth_rejects_multiple_and_non_utf8_headers() {
        let mut headers = HeaderMap::new();
        assert_eq!(DavDepth::parse_propfind(&headers), Some(DavDepth::One));
        assert_eq!(DavDepth::parse_copy(&headers), Some(DavDepth::Infinity));

        headers.insert("depth", HeaderValue::from_static("0"));
        assert_eq!(DavDepth::parse_propfind(&headers), Some(DavDepth::Zero));

        headers.append("depth", HeaderValue::from_static("1"));
        assert_eq!(DavDepth::parse_propfind(&headers), None);

        let mut headers = HeaderMap::new();
        headers.insert("depth", HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(DavDepth::parse_copy(&headers), None);
    }

    #[test]
    fn copy_failure_maps_io_errors_to_status() {
        for (kind, status) in [
            (
                io::ErrorKind::AlreadyExists,
                StatusCode::PRECONDITION_FAILED,
            ),
            (io::ErrorKind::NotFound, StatusCode::CONFLICT),
            (io::ErrorKind::PermissionDenied, StatusCode::FORBIDDEN),
            (io::ErrorKind::IsADirectory, StatusCode::BAD_REQUEST),
            (io::ErrorKind::NotADirectory, StatusCode::BAD_REQUEST),
            (io::ErrorKind::InvalidInput, StatusCode::BAD_REQUEST),
            (io::ErrorKind::Other, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            let failure = CopyFailure::from_io(Path::new("/dest"), io::Error::new(kind, "test"));
            assert_eq!(failure.status, status, "{kind:?}");
            assert_eq!(failure.dest, Path::new("/dest"));
        }
    }

    #[tokio::test]
    async fn copy_entry_error_maps_vanished_source_to_not_found() {
        use assert_fs::prelude::*;

        let dir = assert_fs::TempDir::new().unwrap();
        let missing = dir.path().join("missing");
        let mut res = Response::default();
        respond_copy_entry_error(&missing, io::Error::from(io::ErrorKind::NotFound), &mut res)
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let existing = dir.child("source.txt");
        existing.write_str("x").unwrap();
        let mut res = Response::default();
        respond_copy_entry_error(
            existing.path(),
            io::Error::from(io::ErrorKind::NotFound),
            &mut res,
        )
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn dav_xml_parsers_reject_structural_edge_cases() {
        for body in [
            r#"<D:propfind xmlns:D="DAV:"><D:include><D:getetag/></D:include></D:propfind>"#,
            r#"<D:propfind xmlns:D="DAV:"><D:prop><D:getetag><D:nested/></D:getetag></D:prop></D:propfind>"#,
            r#"<D:propfind xmlns:D="DAV:"><D:allprop/><D:prop/></D:propfind>"#,
            r#"<D:propfind xmlns:D="DAV:"><D:allprop/><D:include>text<D:getetag/></D:include></D:propfind>"#,
        ] {
            assert!(
                matches!(
                    parse_propfind_body(body.as_bytes()),
                    Err(PropfindBodyError::Invalid)
                ),
                "expected invalid PROPFIND: {body}"
            );
        }
        assert!(parse_propfind_body(
            br#"<D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:getetag/></D:include></D:propfind>"#
        )
        .is_ok());

        for body in [
            r#"<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><D:x><D:nested/></D:x></D:prop></D:remove></D:propertyupdate>"#,
            r#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop/></D:set><D:set><D:prop/></D:set></D:propertyupdate>"#,
        ] {
            assert!(
                parse_proppatch_body(body.as_bytes()).is_err(),
                "expected invalid PROPPATCH: {body}"
            );
        }
    }
}
