use anyhow::{anyhow, bail, Context, Result};
use async_deflate_zip::CompressionLevel;
use clap::builder::{PossibleValue, PossibleValuesParser};
use clap::{value_parser, Arg, ArgAction, ArgMatches, Command, ValueEnum};
use clap_complete::{generate, Generator, Shell};
use serde::{Deserialize, Deserializer, Serialize};
use smart_default::SmartDefault;
use std::env;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::auth::AccessControl;
use crate::http_logger::HttpLogger;
use crate::utils::{encode_uri, is_ipv6_available};

mod args;
mod command;
mod serde_util;
mod settings;

pub(crate) use self::args::*;
pub(crate) use self::command::*;
pub(crate) use self::serde_util::*;
pub(crate) use self::settings::*;

#[cfg(test)]
mod tests;
