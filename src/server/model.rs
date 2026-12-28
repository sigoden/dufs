use super::*;

#[derive(Debug, Serialize, PartialEq)]
pub enum DataKind {
    Index,
    Edit,
    View,
    New,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SearchTruncationReason {
    MaxResults,
    MaxEntries,
    Timeout,
}

impl SearchTruncationReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MaxResults => "max_results",
            Self::MaxEntries => "max_entries",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct IndexData {
    pub href: String,
    pub kind: DataKind,
    pub uri_prefix: String,
    pub sort: SortBy,
    pub order: SortOrder,
    pub upload_concurrency: usize,
    pub allow_upload: bool,
    pub allow_delete: bool,
    pub allow_search: bool,
    pub allow_archive: bool,
    pub dir_exists: bool,
    pub auth: bool,
    pub user: Option<String>,
    pub paths: Vec<PathItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_truncated_reason: Option<SearchTruncationReason>,
}

#[derive(Debug, Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub struct PathItem {
    pub path_type: PathType,
    pub name: String,
    pub mtime: u64,
    pub size: u64,
    pub etag: Option<String>,
    pub allow_upload: bool,
    pub allow_delete: bool,
    pub readonly_descendant: bool,
}

impl PathItem {
    pub fn is_dir(&self) -> bool {
        self.path_type.is_dir()
    }

    pub fn to_dav_xml(&self, prefix: &str) -> String {
        let mtime = Timestamp::from_millisecond(self.mtime as i64)
            .ok()
            .and_then(|v| DateTimePrinter::new().timestamp_to_rfc9110_string(&v).ok())
            .unwrap_or_default();
        let mut href = encode_uri(&format!("{}{}", prefix, self.name));
        if self.is_dir() && !href.ends_with('/') {
            href.push('/');
        }
        let displayname = escape_str_pcdata(self.base_name());
        let etag = self
            .etag
            .as_deref()
            .map(|etag| format!("<D:getetag>{}</D:getetag>\n", escape_str_pcdata(etag)))
            .unwrap_or_default();
        match self.path_type {
            PathType::Dir | PathType::SymlinkDir => format!(
                r#"<D:response>
<D:href>{href}</D:href>
<D:propstat>
<D:prop>
<D:displayname>{displayname}</D:displayname>
<D:getlastmodified>{mtime}</D:getlastmodified>
<D:resourcetype><D:collection/></D:resourcetype>
</D:prop>
<D:status>HTTP/1.1 200 OK</D:status>
</D:propstat>
</D:response>"#
            ),
            PathType::File | PathType::SymlinkFile => format!(
                r#"<D:response>
<D:href>{href}</D:href>
<D:propstat>
<D:prop>
<D:displayname>{displayname}</D:displayname>
{etag}<D:getcontentlength>{}</D:getcontentlength>
<D:getlastmodified>{mtime}</D:getlastmodified>
<D:resourcetype></D:resourcetype>
</D:prop>
<D:status>HTTP/1.1 200 OK</D:status>
</D:propstat>
</D:response>"#,
                self.size
            ),
        }
    }

    pub fn base_name(&self) -> &str {
        self.name.split('/').next_back().unwrap_or_default()
    }

    fn compare_name(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => {
                alphanumeric_sort::compare_str(self.name.to_lowercase(), other.name.to_lowercase())
            }
            v => v,
        }
    }

    fn compare_mtime(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => self.mtime.cmp(&other.mtime),
            v => v,
        }
    }

    fn compare_size(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => self.size.cmp(&other.size),
            v => v,
        }
    }
}

pub(crate) fn sort_paths(paths: &mut [PathItem], sort: SortBy, order: SortOrder) {
    paths.sort_by(|a, b| match sort {
        SortBy::Name => a.compare_name(b),
        SortBy::Mtime => a.compare_mtime(b),
        SortBy::Size => a.compare_size(b),
    });
    if order == SortOrder::Desc {
        paths.reverse();
        // Keep directories grouped on top, in reverse order within each group.
        paths.sort_by_key(|item| !item.path_type.is_dir());
    }
}

#[derive(Debug, Serialize, Clone, Copy, Eq, PartialEq)]
pub enum PathType {
    Dir,
    SymlinkDir,
    File,
    SymlinkFile,
}

impl PathType {
    pub fn is_dir(self) -> bool {
        matches!(self, Self::Dir | Self::SymlinkDir)
    }
}

impl Ord for PathType {
    fn cmp(&self, other: &Self) -> Ordering {
        let to_value = |t: &Self| -> u8 {
            if matches!(t, Self::Dir | Self::SymlinkDir) {
                0
            } else {
                1
            }
        };
        to_value(self).cmp(&to_value(other))
    }
}

impl PartialOrd for PathType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct EditData {
    pub(crate) href: String,
    pub(crate) kind: DataKind,
    pub(crate) uri_prefix: String,
    pub(crate) allow_upload: bool,
    pub(crate) allow_delete: bool,
    pub(crate) auth: bool,
    pub(crate) user: Option<String>,
    pub(crate) editable: bool,
}
