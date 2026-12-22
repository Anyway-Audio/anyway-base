// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A strict reader and writer for the small binary messages: fixed fields,
//! lengths checked, nothing left over.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Why bytes from the other side were not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    /// They end too early, or carry more than the message.
    Length,
    /// Another message, or a version this build does not know.
    Kind,
    /// A field holds a value it may not.
    Value,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WireError::Length => "the message is cut short or too long",
            WireError::Kind => "not this message, or a version this program does not know",
            WireError::Value => "a field of the message holds a value it may not",
        })
    }
}

impl core::error::Error for WireError {}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(WireError::Length)?;
        self.0 = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        self.take(N)?.try_into().map_err(|_| WireError::Length)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// The message's kind byte and version 1.
    pub(crate) fn head(&mut self, kind: u8) -> Result<(), WireError> {
        if self.array::<2>()? == [kind, VERSION] {
            Ok(())
        } else {
            Err(WireError::Kind)
        }
    }

    /// Text behind a length byte.
    pub(crate) fn text(&mut self) -> Result<String, WireError> {
        let n = usize::from(self.u8()?);
        let text = core::str::from_utf8(self.take(n)?).map_err(|_| WireError::Value)?;
        Ok(String::from(text))
    }

    /// Text that is a name ([`crate::name_ok`]).
    pub(crate) fn name(&mut self) -> Result<String, WireError> {
        Some(self.text()?)
            .filter(|n| crate::name_ok(n))
            .ok_or(WireError::Value)
    }

    pub(crate) fn end(self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::Length)
        }
    }
}

/// The version of every message here.
pub(crate) const VERSION: u8 = 1;

/// Appends text behind its length byte; the caller has checked its length
/// (names and hosts are at most 255 bytes).
pub(crate) fn put_text(out: &mut Vec<u8>, text: &str) {
    debug_assert!(text.len() <= 255);
    out.push(text.len() as u8);
    out.extend_from_slice(text.as_bytes());
}
