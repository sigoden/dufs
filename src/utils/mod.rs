use anyhow::{anyhow, Result};
use headers::LastModified;
use unicode_casefold::UnicodeCaseFold;
use unicode_normalization::UnicodeNormalization;

#[cfg(feature = "tls")]
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{
    borrow::Cow,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod range;
mod text;
#[cfg(feature = "tls")]
mod tls;

pub(crate) use self::range::*;
pub(crate) use self::text::*;
#[cfg(feature = "tls")]
pub(crate) use self::tls::*;

pub fn unix_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}
/// `LastModified::from` panics outside 1970..10000, so skip such times.
pub fn to_last_modified(mtime: SystemTime) -> Option<LastModified> {
    let secs = mtime.duration_since(UNIX_EPOCH).ok()?.as_secs();
    (secs < 253_402_300_800).then(|| LastModified::from(mtime))
}
pub fn join_within(base: &Path, relative: &str) -> Option<PathBuf> {
    if Path::new(relative)
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return None;
    }
    let path = base.join(relative);
    path.starts_with(base).then_some(path)
}
pub fn is_ipv6_available() -> bool {
    std::net::TcpListener::bind("[::]:0").is_ok() && std::net::TcpListener::bind("[::1]:0").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_join_within() {
        let base = if cfg!(windows) {
            Path::new(r"C:\srv\assets")
        } else {
            Path::new("/srv/assets")
        };
        assert_eq!(join_within(base, "index.js"), Some(base.join("index.js")));
        assert_eq!(
            join_within(base, "css/index.css"),
            Some(base.join("css/index.css"))
        );
        // An operand that `Path::join` treats as replacing the base is refused.
        let escape = if cfg!(windows) {
            "C:secret"
        } else {
            "/etc/passwd"
        };
        assert_eq!(join_within(base, escape), None);
        // `starts_with` is lexical, so `..` must be rejected explicitly.
        assert_eq!(join_within(base, ".."), None);
        assert_eq!(join_within(base, "a/../secret"), None);
        assert_eq!(join_within(base, "a/../../secret"), None);
    }

    #[test]
    fn test_to_last_modified_out_of_range() {
        assert!(to_last_modified(UNIX_EPOCH).is_some());
        assert!(to_last_modified(UNIX_EPOCH - Duration::from_secs(1)).is_none());
        assert!(to_last_modified(UNIX_EPOCH + Duration::from_secs(253_402_300_799)).is_some());
        assert!(to_last_modified(UNIX_EPOCH + Duration::from_secs(253_402_300_800)).is_none());
    }
}
