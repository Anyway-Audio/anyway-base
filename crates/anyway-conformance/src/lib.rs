// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Anyway's conformance switch: one setting, "a global with individual
//! overrides", for every Anyway product (docs/design/conformance.md).
//!
//! * [`registry`]: every departure from a standard, with its clauses
//!   (numbers only), our default, the standard's and the reason
//!   ([`DEPARTURES`]).
//! * [`Spec`]: the setting's text, `strict,ptp.serve-hold=on`, parsed
//!   and printed ([`Spec::parse`], `Display`).
//! * [`Setting`]: the spec from each source (built-in default, the
//!   product's file, old flags, the command line, a change at run time),
//!   merged by the design's precedence.
//! * [`resolve`]: the departures in force for a product ([`Resolved`]),
//!   or the flags strict refuses ([`Refused`]).
//! * [`ptp`]: the PTP parameter constraints of each strict standard, and
//!   the conflicts between two of them on one PTP instance.
//! * [`identity`]: clockIdentity from an IEEE 802-2024 8.4 Administrator
//!   CID (an ELI-48 plus two octets, IEEE 1588-2019 7.5.2.2.2.2).
//! * `statement` (feature `statement`, which needs `std`): the
//!   conformance statement of a product for a standard, written from the
//!   registry and the product's facts, and checked in CI.
//!
//! ```
//! use anyway_conformance::{DepartureSet, Product, Setting, Source, Spec, id, resolve};
//!
//! let spec = Spec::parse("strict,ptp.serve-hold=on").unwrap();
//! let setting = Setting::from_spec(Source::CommandLine, &spec);
//! let resolved = resolve(&setting, Product::Stream, DepartureSet::EMPTY).unwrap();
//! assert!(resolved.active().contains(id("ptp.serve-hold")));
//! assert!(resolved.residual().contains(id("sap.ttl")));
//! ```
//!
//! No I/O, no allocation, no dependencies; `no_std` (but for the feature
//! `statement`). Phase 1 of the
//! design: nothing in the products uses it yet, so it changes no
//! behaviour.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(any(test, feature = "statement"))]
extern crate std;

pub mod identity;
pub mod ptp;
pub mod registry;
mod resolve;
mod setting;
mod siphash;
mod spec;
pub mod standard;
#[cfg(feature = "statement")]
pub mod statement;

pub use registry::{
    Clause, DEPARTURE_COUNT, DEPARTURES, Departure, DepartureSet, Id, Kind, Status, Strength, id,
};
pub use resolve::{Effective, Origin, Refusal, Refused, Resolved, resolve};
pub use setting::{Setting, SettingRefused, Source};
pub use spec::{ParseError, ParseErrorKind, Spec};
pub use standard::{Level, Product, Products, STANDARD_COUNT, Standard};
