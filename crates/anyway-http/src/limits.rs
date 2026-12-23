// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What an API's server may hold at once ([`Limits`]), all of it set at its
//! start, so that a program can keep it to a memory budget.

use std::time::Duration;

use crate::api::{
    LOOPBACK_HANDSHAKES, MAX_HANDLERS, MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS, MAX_REFUSALS,
};
use crate::head::MAX_BODY_BYTES;
use crate::queue::Rules;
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
/// How many connections at once are told that there is no seat for them: fewer
/// where there are few seats.
pub(crate) fn refusals(seats: &SeatLimits) -> usize {
    (seats.total / 4).clamp(4, MAX_REFUSALS)
}

/// What an API's server may hold at once ([`crate::api::Server::limits`]).
/// The defaults are for a machine with some 80 MB to spare for it, and a
/// site of hundreds of devices; [`crate::api::Server::memory`] says what a
/// set of them comes to.
///
/// A request waits for memory twice at most: for its body, all of it before
/// it is read, and once for its call of the service, where it needs a place among
/// [`Limits::handlers`] **and** room for the longest answer it may get
/// ([`crate::api::Service::longest_answer`]). It gets both together, before
/// the service is asked, and gives back what the answer did not need. So a
/// 503 always means that nothing was done.
///
/// There is one queue for the bodies and one for the calls, with one rule:
///
/// - **addresses take turns** (an IPv6 /64 counts as 16), the oldest request
///   of an address first, and nobody overtakes. An address that has more than
///   a quarter of all comes after the others; and a change does not wait
///   behind a read that finds no room: reads get at most three quarters of
///   the room for answers;
/// - **who is slow gives way** when another waits: a body that comes, or an
///   answer that is taken, at less than 16 KiB a second, once it is 2 s behind
///   that. What an answer moved at once pays for up to 4 s more. After half a
///   second the host that has the most gives its latest up too, where that is
///   more than a quarter of what is full;
/// - **who has waited 2 s for room** is told 503, whether or not a place is
///   free meanwhile. For a place a request waits as long as calls end.
///
/// A body that gives way is told 503; an answer is cut, which is counted
/// ([`crate::api::Counts::cut`]) and told
/// ([`crate::api::Server::lost_answers`]). With nobody waiting, an answer is
/// cut only when its client is 5 s behind the same rate.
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
    /// What the bodies of all requests together may take: each the length it
    /// is said to have, from before it is read until the service has answered
    /// (at least one [`Limits::body`]).
    pub bodies: usize,
    /// The longest answer of the service, its head and body, in bytes. So
    /// much is held for a request that changes nothing (a `GET`, `HEAD` or
    /// `OPTIONS`) before the service is asked, where that does not say how
    /// long the answer may be ([`crate::api::Service::longest_answer`]).
    pub answer: usize,
    /// The same for a request that may change something: any other (default
    /// 64 KiB; never more than [`Limits::answer`]).
    pub answer_to_change: usize,
    /// What all answers may take together, from before the service is asked
    /// for one until it is sent. Reads get at most three quarters of it,
    /// and at least one [`Limits::answer`].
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
            answers: 22_000_000,
        }
    }
}

impl Limits {
    /// The longest answer where the service says nothing.
    pub(crate) fn longest(&self, read: bool) -> usize {
        match read {
            true => self.answer,
            false => self.answer_to_change.min(self.answer),
        }
    }

    /// Never less than a read of the longest takes of the reads' part.
    fn all_answers(&self) -> usize {
        self.answers
            .max(self.answer.saturating_add(self.answer.div_ceil(3)))
    }

    /// The queue of the bodies.
    pub(crate) fn uploads(&self) -> Rules {
        let total = self.bodies.max(self.body);
        Rules {
            total,
            reads: total,
            places: usize::MAX,
            credit: Duration::ZERO,
        }
    }

    /// The queue of the service's calls.
    pub(crate) fn calls(&self) -> Rules {
        let total = self.all_answers();
        Rules {
            total,
            reads: total - total / 4,
            places: self.handlers.max(1),
            credit: CREDIT,
        }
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
            (1, self.all_answers()),
        ];
        sums.iter().fold(0, |all, (n, each)| {
            all.saturating_add(n.saturating_mul(*each))
        })
    }
}
