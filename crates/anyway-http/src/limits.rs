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

use crate::api::{LOOPBACK_HANDSHAKES, MAX_HANDLERS, MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS};
use crate::head::MAX_BODY_BYTES;
use crate::seats::SeatLimits;

/// What one connection with a seat takes, in bytes, at most: under TLS,
/// with a head half read. Its request's body and its answer are apart.
/// Measured on x86-64 (29.3 kB), and a little over.
const SEAT_BYTES: usize = 32 * 1024;
/// What one connection takes that waits for its TLS handshake, or does it.
const WAITING_BYTES: usize = 24 * 1024;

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
        }
    }
}

impl Limits {
    /// The most memory these limits let the server hold, in bytes, with
    /// TLS; without it, somewhat less. Worked out from what a connection
    /// was measured to take on a 64-bit machine. **Not in it**: the stacks
    /// of the threads the service runs on, the system's socket buffers,
    /// what a WebSocket's program queues, and what the service holds beside
    /// the answers it gives.
    pub fn memory(&self) -> usize {
        let seats = self.seats.unwrap_or_default().total;
        let waiting = self.waiting.saturating_add(self.waiting_loopback);
        let sums = [
            (seats, SEAT_BYTES),
            (waiting, WAITING_BYTES),
            (1, self.bodies.max(self.body)),
        ];
        sums.iter().fold(0, |all, (n, each)| {
            all.saturating_add(n.saturating_mul(*each))
        })
    }
}
