// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The conformance statement generator (design 5): from the registry and
//! a product's facts, the statement for each standard, as Markdown.
//!
//! A statement is produced, never written, so it cannot go stale: the
//! product commits its facts (`conformance/*.toml`) and the output, and
//! its CI runs [`Job::check`], which fails when the two differ, when a
//! fact contradicts the registry, or when a test named as evidence is
//! gone.
//!
//! The claim's wording is decided here and nowhere else ([`Claim`]):
//! "implements ..., with these departures", and "conforms to" only when
//! no departure, residual or shortfall is left *and* every statement of
//! the standard's own form ([`forms`]) is answered, *and* every
//! requirement was answered yes on evidence that is there to look at. A
//! standard with no facts gets no claim: an empty registry is not
//! evidence.
//!
//! The facts hold clause numbers and our own words, never a standard's
//! text.

mod facts;
pub mod forms;
mod names;
mod render;
mod run;
mod workflow;

pub use facts::{Answer, Evidence, Facts, Level, Optional, ProductFacts, Section, Statement};
pub use render::{Claim, Mode, registry_only, render, render_index};
pub use run::{Job, Sources, printed_lines, printed_settings};
