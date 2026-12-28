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
mod tests;
