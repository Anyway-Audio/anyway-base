// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What each standard's own form asks: its statements' numbers, their
//! requirement levels and where it takes "not applicable". Numbers only,
//! never its text.
//!
//! "Conforms to" is only said when every one of these is answered. A
//! standard with no form here can therefore never get that word: its
//! statement says "implements".

use super::facts::Level;
use crate::standard::Standard;

/// Whether "not applicable" is an answer to a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotApplicable {
    /// The form offers it.
    Offered,
    /// The form does not offer it, but limits the statement to some
    /// devices, and has such items left out for the others (AES67-2023
    /// G.2.1).
    Excused,
    /// It is not an answer.
    No,
}

use Level::{Information, May, Shall, Should};
use NotApplicable::{Excused, No, Offered};

/// One statement of a form: its number, its level, and [`NotApplicable`].
pub type Asked = (&'static str, Level, NotApplicable);

/// The statements a standard's form asks, in its order, or `None` when
/// none has been written down here.
pub const fn form(standard: Standard) -> Option<&'static [Asked]> {
    match standard {
        Standard::Aes67 => Some(AES67_2023),
        _ => None,
    }
}

/// Whether a statement asks for a document, so that one shows it. Any
/// other is about what the device does, and a document only says so.
pub fn asks_for_a_document(standard: Standard, id: &str) -> bool {
    matches!((standard, id), (Standard::Aes67, "7.2.0-5"))
}

/// AES67-2023 Annex G (G.3), read 2026-12-22. Left out: the numbers it
/// deprecates, moves or skips. It numbers two statements A.2.2-11; the
/// second, on announceReceiptTimeout, is A.2.2-13 here. `7` has no level
/// there: it asks whether the device sends and receives.
#[rustfmt::skip]
const AES67_2023: &[Asked] = &[
    ("4.0-1", Shall, No),
    ("4.0-2", Shall, Offered),
    ("4.0-3", Shall, No),
    ("4.1-1", Should, No),
    ("4.1-2", Information, No),
    ("4.3-1", May, Offered),
    ("5-1, 5-5", Shall, No),
    ("5-2, 5-3, 5-5", Shall, No),
    ("5-6", Shall, No),
    ("5-X1", Shall, No),
    ("5-7", Shall, No),
    ("6.1-1", Shall, No),
    ("6.1-X1", Shall, No),
    ("6.1-X2", Shall, No),
    ("6.1-2", Shall, Offered),
    ("6.1-3", May, No),
    ("6.1-4", Should, No),
    ("6.1-5", Shall, No),
    ("6.1-10", Shall, No),
    ("6.1-11", Shall, No),
    ("6.2-1", Shall, No),
    ("6.2-2", Shall, No),
    ("6.2-3", Shall, No),
    ("6.2-4", Should, No),
    ("6.2-5", May, No),
    ("6.2-6", Shall, Offered),
    ("6.2-7", May, Offered),
    ("6.2-8", May, No),
    ("6.2-9", Should, Offered),
    ("6.2-10", Should, Offered),
    ("6.2-11", Shall, No),
    ("6.3-1", Shall, No),
    ("6.3-2", Shall, No),
    ("6.3-3a", Shall, No),
    ("6.3-3b", Should, No),
    ("6.3-4a", Shall, Offered),
    ("6.3-4b", Should, Offered),
    ("6.3-5a", May, Offered),
    ("6.3-5b", Should, Offered),
    ("6.3-6", Shall, No),
    ("6.3-X1", Shall, No),
    ("6.3-7", Shall, No),
    ("6.3-8", Should, No),
    ("6.3-9", Should, No),
    ("6.3-10", Shall, No),
    ("6.3-10a", Shall, Offered),
    ("6.3-11", Should, No),
    ("6.3-12", Should, Offered),
    ("6.3-13", Should, No),
    ("6.3-14", Information, No),
    ("7", Information, No),
    ("7.1-8", May, No),
    ("7.1-9", May, No),
    ("7.2.0-1", Shall, Offered),
    ("7.2.0-2", May, Offered),
    ("7.2.0-3", Should, Offered),
    ("7.2.0-5", Shall, No),
    ("7.2.1-7", May, No),
    ("7.2.1-8", May, No),
    ("G.4-1", Shall, Offered),
    ("G.4-2", Should, Offered),
    ("G.4-3", May, Offered),
    ("G.4-4", Shall, Offered),
    ("G.4-5", Should, Offered),
    ("G.4-6", May, Offered),
    ("7.4-1", Shall, No),
    ("7.4-2", Should, No),
    ("7.4-3", Should, Offered),
    ("7.5-1", Shall, No),
    ("7.5-2", Should, No),
    ("7.5-3", Information, No),
    ("7.5-4", Should, No),
    ("7.5-5", Shall, No),
    ("7.5-6", Information, No),
    ("8.0-1", Shall, No),
    ("8.1-1", Shall, No),
    ("8.1-2", Shall, No),
    ("8.1-3", Shall, No),
    ("8.1-4", Shall, No),
    ("8.1-5", Shall, No),
    ("8.1-6", Shall, Offered),
    ("8.1-7", May, Offered),
    ("8.1-8", Should, Offered),
    ("8.2-1", Shall, No),
    ("8.2-1a", Shall, No),
    ("8.2-2", Shall, No),
    ("8.2-3", Should, No),
    ("8.2-3a", Should, No),
    ("8.2-4", Should, No),
    ("8.2-5", May, No),
    ("8.2-6", Should, No),
    ("8.2-8", Should, No),
    ("8.2-9", Information, No),
    ("8.2-9a", Should, Offered),
    ("8.2-9b", Should, Offered),
    ("8.2-10", Information, No),
    ("8.2-10a", Should, Offered),
    ("8.2-10b", Should, Offered),
    ("8.2-11", Information, No),
    ("8.2-12", Should, Offered),
    ("8.3-1", Shall, No),
    ("8.4-1", Shall, No),
    ("9-1", May, No),
    ("10.1-1", Should, No),
    ("10.1-2", May, No),
    ("10.1.1-1", Shall, Excused),
    ("10.1.1-2", Information, Excused),
    ("10.1.2-1", Shall, Excused),
    ("10.1.2-2", Shall, Excused),
    ("10.1.3-1", Should, Excused),
    ("10.1.4-1", Shall, Excused),
    ("10.2-1", May, No),
    ("10.2-2", Shall, No),
    ("10.2-3", Should, No),
    ("10.2-4", Shall, Offered),
    ("10.2-5", May, Offered),
    ("10.2-6", Shall, No),
    ("A.0-1", May, No),
    ("A.2.1-1", Shall, Offered),
    ("A.2.2-1", Shall, No),
    ("A.2.2-2", May, No),
    ("A.2.2-3", Shall, No),
    ("A.2.2-4", Shall, No),
    ("A.2.2-5", Shall, No),
    ("A.2.2-6", Shall, No),
    ("A.2.2-7", Shall, No),
    ("A.2.2-8", Shall, No),
    ("A.2.2-9", Shall, No),
    ("A.2.2-10", Shall, No),
    ("A.2.2-11", Shall, No),
    ("A.2.2-12", Shall, No),
    ("A.2.2-13", Shall, No),
    ("A.2.2-14", Shall, No),
    ("A.2.2-15", Shall, No),
    ("A.2.2-16", Shall, No),
    ("A.2.2-17", Shall, Excused),
    ("A.2.2-18", Shall, Excused),
    ("A.2.2-19", Shall, No),
    ("A.2.2-20", Information, No),
    ("A.2.2-21", Information, Offered),
    ("A.2.2-22", Information, Offered),
    ("A.2.2-23", Information, Offered),
    ("A.2.2-24", Information, Offered),
    ("A.2.2-25", Information, Offered),
    ("A.2.2-26", Information, Offered),
    ("A.2.2-27", Information, Offered),
    ("A.2.2-28", Information, Offered),
    ("A.2.2-29", Information, Offered),
    ("A.2.2-30", Information, Offered),
    ("A.2.2-31", Information, Offered),
    ("A.2.2-32", Information, Offered),
    ("A.2.2-33", Information, Offered),
    ("A.2.2-34", Information, Offered),
    ("A.2.2-35", Information, Offered),
    ("A.2.3-1", May, No),
    ("A.2.3-2", May, No),
    ("A.2.3-3", Shall, No),
    ("A.2.3-4", Shall, No),
    ("A.2.3-5", Shall, No),
    ("A.2.3-6", Shall, No),
    ("A.2.3-7", Should, No),
    ("A.2.4-1", Shall, No),
    ("A.2.4-2", May, No),
];
