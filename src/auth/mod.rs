#[cfg(test)]
use crate::cli::DEFAULT_DIGEST_AUTH_TIMEOUT;
use crate::{
    cli::Args,
    fs::{is_symlink_entry, path_identity, resolve_target_rel, ResolvedTarget},
    server::Response,
    utils::{
        contains_ntfs_stream_syntax, is_valid_new_component, name_collision_key, names_conflict,
        unix_now,
    },
};

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{ed25519::signature::Signer, Signature, SigningKey};
use headers::HeaderValue;
use hyper::{header::WWW_AUTHENTICATE, Method};
use indexmap::IndexMap;
use md5::Context;
use sha2::{Digest, Sha256};
use sha_crypt::PasswordVerifier;
use std::{
    collections::HashMap,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

mod access_control;
mod access_paths;
mod credential;
mod secrets;

pub(crate) use self::access_control::*;
pub(crate) use self::access_paths::*;
pub(crate) use self::credential::*;
pub(crate) use self::secrets::*;

#[cfg(test)]
mod tests;
