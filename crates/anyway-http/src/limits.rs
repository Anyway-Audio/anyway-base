// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What an API's server may hold at once ([`Limits`]), all of it set at its
//! start, so that a program can keep it to a memory budget.
//!
//! **The bodies of requests share so many bytes** ([`Limits::bodies`]). A
//! body is charged for what its buffer takes as it arrives, not for the
//! length it announces. **Answers being sent share so many**
//! ([`Limits::answers`]), of which a part is for the answers to requests
//! that change something, so that nobody's reading keeps a change out.
//!
//! In each of the three, who finds no room waits a second for some (two, for
//! a change) and is then told 503. While there is room one host may have all
//! of it. When there is not:
//!
//! - what a client takes or sends at less than 16 KiB a second gives way,
//!   once it is two seconds behind that; what went quickly before pays for up
//!   to four more seconds of an answer;
//! - what frees goes first to a host that has no more than a quarter, and
//!   when such a one has waited half a second, the latest answer or body of
//!   the host that has the most gives way, if that has more than a quarter;
//! - four hosts that have a quarter each and are not slow keep others out.
//!
//! An IPv6 /64 counts as 16 hosts. A body that gives way is told 503; an
//! answer is cut, which is counted ([`crate::api::Counts::cut`]) and told
//! ([`crate::api::Server::lost_answers`]). A body that is whole gives way to
//! nobody. With room for all, an answer is cut only when its client is five
//! seconds behind the same rate.
//!
//! **A 503 never hides a change.** Before the service is asked for anything
//! but a `GET`, `HEAD` or `OPTIONS`, room is taken for the longest answer it
//! says it may give ([`crate::api::Service::longest_answer`]); when there is
//! none, the client is told 503 and the service is not asked, so to ask
//! again does nothing twice. The answer gives way to nobody until its
//! status and first piece are sent. The answer to a read is worked out
//! first, and one of up to 1 KiB is always sent.

use std::time::Duration;

use crate::api::{
    LOOPBACK_HANDSHAKES, MAX_HANDLERS, MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS, MAX_REFUSALS,
};
use crate::head::MAX_BODY_BYTES;
use crate::pot::Pot;
use crate::seats::SeatLimits;

/// What one connection with a seat takes, in bytes, at most, its request's
/// body and its answer apart. Measured on x86-64 under TLS: 18.8 kB when it
/// waits, 72.4 kB with a request of 8 kB that waits for its turn, more in
/// the same TLS record, and all but the end of a next one. The TLS library
/// keeps a record until it is whole (up to 32 KiB of buffer) and then opens
/// all of it (16 KiB): nothing here can have it keep less.
const SEAT_BYTES: usize = 73_000;
/// What one connection takes that waits for its TLS handshake, or does it:
/// its first message half read, as long as it may be (measured: 28.2 kB).
/// One that has not had its turn takes less, so with the usual limit on
/// turns all of them never come to this.
const WAITING_BYTES: usize = 29_000;
/// What a server takes beside its connections: keys, tables, counts.
const SERVER_BYTES: usize = 100_000;

/// An answer that is no longer is put in one piece with its head.
pub(crate) const ONE_PIECE_BYTES: usize = 16 * 1024;
/// How long what the system's buffers took at once pays for an answer.
const CREDIT: Duration = Duration::from_secs(4);
/// An answer that takes no more is sent whatever others take: to refuse it
/// would take as much.
pub(crate) const FREE_ANSWER_BYTES: usize = 1024;

/// How many connections at once are told that there is no seat for them: fewer
/// where there are few seats.
pub(crate) fn refusals(seats: &SeatLimits) -> usize {
    (seats.total / 4).clamp(4, MAX_REFUSALS)
}

/// What an API's server may hold at once ([`crate::api::Server::limits`]).
/// The defaults are for a machine with some 80 MB to spare for it, and a
/// site of hundreds of devices; [`crate::api::Server::memory`] says what a
/// set of them comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The connections with a seat; `None`, the default: as
    /// [`crate::api::ApiOptions::seats`] says.
    pub seats: Option<SeatLimits>,
    /// How many answers of the service are worked out at once, at least 1
    /// ([`crate::api::Server::handlers`], where it is given, goes before
    /// this).
    pub handlers: usize,
    /// The connections whose TLS handshake is not done, those that wait for
    /// their turn among them.
    pub waiting: usize,
    /// The most of them from one address.
    pub waiting_per_address: usize,
    /// The places among them that only loopback gets, beside
    /// [`Limits::waiting`].
    pub waiting_loopback: usize,
    /// The longest body of a request, in bytes; a longer one is 413
    /// (default [`crate::head::MAX_BODY_BYTES`]).
    pub body: usize,
    /// What the bodies of all requests together may take, from their first
    /// byte until the service has answered (at least one
    /// [`Limits::body`]).
    pub bodies: usize,
    /// The longest answer of the service, its head and body, in bytes. A
    /// longer one is not sent: the client is told 500, and the program by
    /// [`crate::api::Server::lost_answers`].
    pub answer: usize,
    /// The longest answer, head and body, to a request that may change
    /// something: any but a `GET`, `HEAD` or `OPTIONS` (default 64 KiB; never
    /// more than [`Limits::answer`]). So much is held before the service is
    /// asked, and what the answer does not need given back. A service that
    /// knows better for a request says so
    /// ([`crate::api::Service::longest_answer`]). Of a longer one the client
    /// gets the status and no body, as the change was made.
    pub answer_to_change: usize,
    /// What the answers being sent may take together. A quarter, and at
    /// least one [`Limits::answer`] and one [`Limits::answer_to_change`] for
    /// each handler, is for the answers to changes; the rest, and at least
    /// one [`Limits::answer`], for those to reads.
    pub answers: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            seats: None,
            handlers: MAX_HANDLERS,
            waiting: MAX_HANDSHAKES,
            waiting_per_address: MAX_HANDSHAKES_PER_ADDRESS,
            waiting_loopback: LOOPBACK_HANDSHAKES,
            body: MAX_BODY_BYTES,
            bodies: 8_000_000,
            answer: 1_000_000,
            answer_to_change: 64 * 1024,
            answers: 6_000_000,
        }
    }
}

impl Limits {
    /// The longest answer to a change that says nothing of its own.
    pub(crate) fn change_answer(&self) -> usize {
        self.answer_to_change.min(self.answer)
    }

    /// What the answers to changes may take: never less than the service's
    /// calls that run need.
    fn changes(&self) -> usize {
        let calls = self.handlers.max(1).saturating_mul(self.change_answer());
        (self.answers / 4).max(calls).max(self.answer)
    }

    fn reads(&self) -> usize {
        self.answers.saturating_sub(self.changes()).max(self.answer)
    }

    pub(crate) fn bodies_pot(&self) -> Pot {
        let total = self.bodies.max(self.body);
        Pot::new(total, (total / 4).max(self.body), Duration::ZERO)
    }

    pub(crate) fn reads_pot(&self) -> Pot {
        let total = self.reads();
        Pot::new(total, (total / 4).max(self.answer), CREDIT)
    }

    pub(crate) fn changes_pot(&self) -> Pot {
        let total = self.changes();
        Pot::new(total, (total / 4).max(self.change_answer()), CREDIT)
    }

    /// [`crate::api::Server::memory`], with these seats.
    pub(crate) fn memory(&self, seats: &SeatLimits) -> usize {
        let sums = [
            (1, SERVER_BYTES),
            (seats.total.saturating_add(refusals(seats)), SEAT_BYTES),
            (
                self.waiting.saturating_add(self.waiting_loopback),
                WAITING_BYTES,
            ),
            (1, self.bodies.max(self.body)),
            (1, self.reads()),
            (1, self.changes()),
            (self.handlers.max(1), self.answer),
        ];
        sums.iter().fold(0, |all, (n, each)| {
            all.saturating_add(n.saturating_mul(*each))
        })
    }
}
