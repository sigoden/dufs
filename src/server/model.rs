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

#[derive(Debug, Serialize, Eq, PartialEq)]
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

    fn compare_group(&self, other: &Self) -> Ordering {
        // Directories stay grouped ahead of files, with symlink variants sorted
        // together with their target kind.
        if self.is_dir() == other.is_dir() {
            Ordering::Equal
        } else if self.is_dir() {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    }

    fn compare_mtime(&self, other: &Self) -> Ordering {
        match self.compare_group(other) {
            Ordering::Equal => self.mtime.cmp(&other.mtime),
            v => v,
        }
    }

    fn compare_size(&self, other: &Self) -> Ordering {
        match self.compare_group(other) {
            Ordering::Equal => self.size.cmp(&other.size),
            v => v,
        }
    }
}

struct NameSortKey {
    is_file: bool,
    lower_name: String,
}

impl PartialEq for NameSortKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for NameSortKey {}

impl PartialOrd for NameSortKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NameSortKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.is_file
            .cmp(&other.is_file)
            .then_with(|| alphanumeric_sort::compare_str(&self.lower_name, &other.lower_name))
    }
}

pub(crate) fn sort_paths(paths: &mut [PathItem], sort: SortBy, order: SortOrder) {
    match sort {
        SortBy::Name => paths.sort_by_cached_key(|item| NameSortKey {
            is_file: !item.is_dir(),
            lower_name: item.name.to_lowercase(),
        }),
        SortBy::Mtime => paths.sort_by(|a, b| a.compare_mtime(b)),
        SortBy::Size => paths.sort_by(|a, b| a.compare_size(b)),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn item(name: &str, is_dir: bool) -> PathItem {
        PathItem {
            path_type: if is_dir {
                PathType::Dir
            } else {
                PathType::File
            },
            name: name.to_string(),
            mtime: 0,
            size: 0,
            etag: None,
            allow_upload: false,
            allow_delete: false,
            readonly_descendant: false,
        }
    }

    fn names(paths: &[PathItem]) -> Vec<&str> {
        paths.iter().map(|item| item.name.as_str()).collect()
    }

    #[test]
    fn sort_paths_name_is_case_insensitive_and_alphanumeric() {
        let mut paths = vec![
            item("file10", false),
            item("Beta", false),
            item("dir2", true),
            item("alpha", false),
            item("Alpha", false),
            item("file2", false),
            item("Dir10", true),
            item("dir1", true),
        ];
        sort_paths(&mut paths, SortBy::Name, SortOrder::Asc);
        assert_eq!(
            names(&paths),
            ["dir1", "dir2", "Dir10", "alpha", "Alpha", "Beta", "file2", "file10"]
        );

        sort_paths(&mut paths, SortBy::Name, SortOrder::Desc);
        assert_eq!(
            names(&paths),
            ["Dir10", "dir2", "dir1", "file10", "file2", "Beta", "Alpha", "alpha"]
        );
    }

    #[test]
    fn sort_paths_name_uses_full_unicode_lowercase() {
        let mut paths = vec![
            item("Äpfel", false),
            item("äpfel", false),
            item("zebra", false),
            item("Σ", false),
            item("ς", false),
            item("β", false),
        ];
        sort_paths(&mut paths, SortBy::Name, SortOrder::Asc);
        // The existing comparator lowercases each name with Unicode `to_lowercase`
        // (which leaves final sigma ς distinct from σ) and then compares
        // alphanumerically, so pin the exact result.
        assert_eq!(names(&paths), ["zebra", "Äpfel", "äpfel", "β", "ς", "Σ"]);
        // Equal lowercased keys keep their relative input order.
        let pos = paths.iter().position(|v| v.name == "Äpfel").unwrap();
        assert_eq!(paths[pos + 1].name, "äpfel");
    }

    #[test]
    fn sort_paths_mtime_and_size_keep_directories_grouped() {
        let mut paths = vec![
            item("a", false),
            item("b", false),
            item("d", true),
            item("c", true),
        ];
        paths[0].size = 2;
        paths[1].size = 1;
        paths[2].size = 4;
        paths[3].size = 3;
        sort_paths(&mut paths, SortBy::Size, SortOrder::Asc);
        assert_eq!(names(&paths), ["c", "d", "b", "a"]);
        sort_paths(&mut paths, SortBy::Size, SortOrder::Desc);
        assert_eq!(names(&paths), ["d", "c", "a", "b"]);
    }
}
