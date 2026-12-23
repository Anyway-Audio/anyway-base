// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What an API's server may hold at once ([`Limits`]), all of it set at its
//! start, so that a program can keep it to a memory budget.
//!
//! **The bodies of requests share so many bytes** ([`Limits::bodies`]). A
//! body is charged for what its buffer takes as it arrives, not for the
//! length it announces. One host may have a quarter of them (an IPv6 /64
//! counts as 16 hosts), and one body at least. When there are no more, a
//! body that comes slowly gives way: first one of which nothing came for a
//! second, then one that has taken over two, of the host that has the most
//! (and no less than the newcomer's).
//! Its request is told 503. When none is slow, the newcomer is. One that is
//! whole gives way to nobody: its answer is being worked out.
//!
//! **Answers being sent share so many** ([`Limits::answers`]) by the same
//! rule: a client that reads slowly gives way, and its answer is cut. One
//! that finds no room is not sent, and its client told 503.
//!
//! **A 503 never hides a change.** Before the service is asked for anything
//! but a `GET`, `HEAD` or `OPTIONS`, room is taken for the longest answer it
//! may give ([`Limits::answer_to_change`]); when there is none, the client
//! is told 503 and the service is not asked, so to ask again does nothing
//! twice. That answer then gives way to nobody. The answer to a read is
//! worked out first, and one of up to 1 KiB is always sent.

use crate::api::{LOOPBACK_HANDSHAKES, MAX_HANDLERS, MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS};
use crate::head::MAX_BODY_BYTES;
use crate::seats::SeatLimits;

/// What one connection with a seat takes, in bytes, at most: under TLS,
/// with a head half read. Its request's body and its answer are apart.
/// Measured on x86-64 (31.1 kB), and a little over.
const SEAT_BYTES: usize = 32 * 1024;
/// What one connection takes that waits for its TLS handshake, or does it:
/// its first message half read, as long as it may be (measured: 32.2 kB).
/// One that has not had its turn takes less, so with the usual limit on
/// turns all of them never come to this.
const WAITING_BYTES: usize = 34 * 1024;

/// The most of an answer that is put together with its head, so that they go
/// in one write.
pub(crate) const FIRST_PIECE_BYTES: usize = 16 * 1024;
/// An answer that takes no more is sent whatever others take: to refuse it
/// would take as much.
pub(crate) const FREE_ANSWER_BYTES: usize = 1024;

/// What an API's server may hold at once ([`crate::api::Server::limits`]).
/// The defaults are for a machine with some 50 MB to spare for it, and a
/// site of hundreds of devices; [`Limits::memory`] says what a set of them
/// comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The connections with a seat; `None`, the default: as
    /// [`crate::api::ApiOptions::seats`] says.
    pub seats: Option<SeatLimits>,
    /// How many answers of the service are worked out at once, at least 1
    /// ([`crate::api::Server::handlers`] sets the same).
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
    /// [`crate::api::Server::long_answers`].
    pub answer: usize,
    /// The longest answer to a request that may change something: any but a
    /// `GET`, `HEAD` or `OPTIONS` (default 64 KiB; never more than
    /// [`Limits::answer`]). So much of [`Limits::answers`] is taken before
    /// the service is asked, and what the answer does not need is given
    /// back. A longer one is told as a longer answer is: the client gets
    /// 500, **though the change was made**, so set it to the longest that
    /// the service gives.
    pub answer_to_change: usize,
    /// What the answers being sent may take together (at least one
    /// [`Limits::answer`]).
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
    /// What one answer being sent may take: its first piece is a copy.
    pub(crate) fn one_answer(&self) -> usize {
        self.answer.saturating_add(FIRST_PIECE_BYTES)
    }

    /// The most memory these limits let the server hold, in bytes, with
    /// TLS; without it, somewhat less. Worked out from what a connection
    /// was measured to take on a 64-bit machine. **Not in it**: the stacks
    /// of the threads the service runs on, the system's socket buffers,
    /// what a WebSocket's program queues, and what the service holds beside
    /// the answers it gives: a buffer that grows while an answer is written
    /// into it takes up to three times the answer for a moment.
    pub fn memory(&self) -> usize {
        let seats = self.seats.unwrap_or_default().total;
        let waiting = self.waiting.saturating_add(self.waiting_loopback);
        let sums = [
            (seats, SEAT_BYTES),
            (waiting, WAITING_BYTES),
            (1, self.bodies.max(self.body)),
            (1, self.answers.max(self.one_answer())),
            (self.handlers.max(1), self.answer),
        ];
        sums.iter().fold(0, |all, (n, each)| {
            all.saturating_add(n.saturating_mul(*each))
        })
    }
}
