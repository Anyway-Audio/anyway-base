// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg_attr(not(windows), forbid(unsafe_code))]
// (One socket option in client::interface, which no crate here offers.)
#![cfg_attr(windows, deny(unsafe_code))]
#![deny(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
#[macro_use]
extern crate std;

#[cfg(any(feature = "client", feature = "auth"))]
mod answer;
#[cfg(feature = "tokio")]
pub mod api;
#[cfg(feature = "auth")]
pub mod auth;
pub mod authority;
#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "tokio")]
pub mod conn;
#[cfg(feature = "tokio")]
pub mod goodbye;
pub mod guard;
#[cfg(feature = "tokio")]
mod handlers;
pub mod head;
#[cfg(feature = "tokio")]
pub mod hosts;
#[cfg(feature = "tokio")]
pub mod io;
#[cfg(feature = "tokio")]
mod limits;
#[cfg(feature = "tokio")]
pub mod page;
#[cfg(feature = "tokio")]
pub mod peers;
#[cfg(feature = "tokio")]
mod places;
pub mod prefix;
#[cfg(feature = "tokio")]
mod queue;
pub mod seats;
#[cfg(feature = "self-signed")]
pub mod self_signed;
#[cfg(all(test, feature = "tls"))]
mod test_keys;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "tls")]
mod turns;
