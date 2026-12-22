// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

#![doc = include_str!("../README.md")]
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
#[macro_use]
extern crate std;

#[cfg(feature = "tokio")]
pub mod api;
pub mod authority;
pub mod guard;
pub mod head;
#[cfg(feature = "tokio")]
pub mod hosts;
#[cfg(feature = "tokio")]
pub mod io;
#[cfg(feature = "tokio")]
pub mod page;
#[cfg(feature = "tokio")]
pub mod peers;
pub mod prefix;
pub mod seats;
