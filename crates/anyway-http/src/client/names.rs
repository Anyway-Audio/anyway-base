// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Host names turned into addresses, by who the program says.

use std::boxed::Box;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::prelude::rust_2024::*;

/// Why a host name has no address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameFault {
    /// There is none.
    Unknown,
    /// It is a `.local` name, which only multicast DNS knows, and whoever
    /// was asked does not ask it.
    LocalNotYet,
    /// This client was given nobody to ask ([`super::Client::with_names`]).
    NoLookUp,
}

impl fmt::Display for NameFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameFault::Unknown => "its name is not known",
            NameFault::LocalNotYet => "its name can't be looked up yet (.local)",
            NameFault::NoLookUp => "names are not looked up here",
        })
    }
}

/// The addresses of a host name.
pub type Addresses<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, NameFault>> + Send + 'a>>;

/// Who looks host names up. Each address goes through the client's own
/// filter after this, and the first eight are looked at.
pub trait Names: Send + Sync {
    /// The addresses of `host` (lower case), each with `port`. Dropped
    /// when the call's time is over.
    fn addresses<'a>(&'a self, host: &'a str, port: u16) -> Addresses<'a>;
}

/// The system's look-up (its hosts file and its DNS servers). `.local`
/// names are refused: systems differ in whether they ask multicast DNS,
/// and one that does not sends them to a DNS server, where anybody may
/// answer.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemNames;

impl Names for SystemNames {
    fn addresses<'a>(&'a self, host: &'a str, port: u16) -> Addresses<'a> {
        Box::pin(async move {
            if is_local(host) {
                return Err(NameFault::LocalNotYet);
            }
            match tokio::net::lookup_host((host, port)).await {
                Ok(found) => {
                    let found: Vec<SocketAddr> = found.take(super::MAX_ADDRESSES).collect();
                    (!found.is_empty())
                        .then_some(found)
                        .ok_or(NameFault::Unknown)
                }
                Err(_) => Err(NameFault::Unknown),
            }
        })
    }
}

/// Whether multicast DNS is who knows a name (RFC 6762 section 3).
pub(super) fn is_local(host: &str) -> bool {
    host == "local" || host.ends_with(".local")
}
