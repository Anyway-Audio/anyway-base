// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A DNS-SD service browser over multicast DNS, as a state machine with
//! no I/O and no clock (RFC 6762, RFC 6763).
//!
//! The caller owns the sockets and the time. Time is a `u64` of
//! monotonic milliseconds, passed in; a time earlier than one already
//! seen is taken as that one. Times saturate at `u64::MAX`, and no
//! query is sent at it.
//!
//! * Packets received on port 5353 go to [`Browser::handle`], with the
//!   interface they arrived on and their source.
//! * [`Browser::poll_transmit`] runs the timers and gives each query to
//!   send.
//! * [`Browser::poll_event`] gives what was found, changed or lost.
//! * [`Browser::next_deadline`] says when to call `poll_transmit` again
//!   if no packet comes first.
//!
//! # What the caller (the driver) must do
//!
//! Each is a rule of RFC 6762 the browser relies on and cannot see:
//!
//! * Send each [`Transmit`] from UDP port 5353 (§5.2) with an IP TTL of
//!   255 (§11), on its interface.
//! * Keep multicast loopback on (`IP_MULTICAST_LOOP`, on by default on
//!   Linux and macOS), so that responders on the same machine (the
//!   system's, or this crate's in the same process) hear the queries and
//!   their answers reach this browser. The browser's own queries come
//!   back to it too; they are queries, so it ignores them.
//! * Pass only packets sent to 224.0.0.251. This browser never asks for
//!   a unicast answer (it never sets the QU bit, §5.4), so §6 says every
//!   unicast response is to be ignored. A packet sent to the group is
//!   from the local link whatever its source address (§11).
//! * Say which interface a packet arrived on (`IP_PKTINFO` or the like),
//!   so that what is found on one link is not mixed with another (§14).
//!
//! What the browser checks itself, before any other work: that the
//! source port is 5353 (§6), that the source is IPv4 (only IPv4 is
//! browsed, for now), that the interface is up, and that the message is
//! a response (records in a query's known-answer list are not cached,
//! §7.1) with opcode 0 (§18.3) and response code 0 (§18.11) holding at
//! least one PTR, SRV, TXT or A record of class IN. Questions in a
//! response are ignored (§6).
//!
//! # Hostile input
//!
//! Every packet is taken as hostile. All that grows with what arrives is
//! bounded by [`BrowseLimits`], which states the worst case in bytes;
//! what is dropped at a bound is counted in [`Browser::dropped`]. Only
//! records for an instance of a browsed type are kept: the PTR naming
//! it, its SRV and TXT, and the A records of the hosts its SRV records
//! name. No TTL is held longer than 75 minutes (4500 s, the DNS-SD
//! default; RFC 6762 §5.2 leaves the cache to the querier), so a forged
//! long TTL holds its place no longer than that.
//!
//! Multicast DNS has no authentication. Anyone on the link can withdraw
//! or replace a record within a second (a goodbye, §10.1, or a cache
//! flush, §10.2), and complete sets of forged records are found like
//! real ones and fill the table until their TTL ends. An instance that
//! resolves is never displaced by a new one. One that has not resolved
//! for 10 s is, when there is no room otherwise; if it did
//! resolve once, only by one that says how it is reached (see
//! [`BrowseLimits::max_instances`], also for what is left).
//!
//! # Not done
//!
//! Duplicate question suppression (§7.3) and passive observation of
//! failures (§10.5), both SHOULDs; reconfirmation on failure (§10.4);
//! IPv6; SRV weights (RFC 6763 §5: one SRV is reported); more than one
//! TXT record per instance (RFC 6763 §6.8: the latest is reported);
//! service type and domain enumeration (RFC 6763 §9, §11).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::{Ordering, Reverse};
use core::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::message::{
    Message, Question, Record, RecordData, Txt, CLASS_IN, TYPE_A, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
use crate::name::Name;
pub use crate::sd::{IfIndex, ServiceType, Transmit};
use crate::sd::{MDNS_GROUP_V4, MDNS_PORT};

/// The first query of a series waits 20-120 ms (RFC 6762 §5.2).
const FIRST_DELAY_MIN: u64 = 20;
const FIRST_DELAY_SPAN: u64 = 101;
/// At least one second between the first two queries, then at least
/// twice as long each time (RFC 6762 §5.2).
const FIRST_INTERVAL: u64 = 1_000;
/// "a querier MAY cap the interval to a maximum of 60 minutes"
/// (RFC 6762 §5.2).
const MAX_INTERVAL: u64 = 3_600_000;
/// Refresh queries at 80, 85, 90 and 95 % of a record's lifetime, each
/// with up to 2 % more at random (RFC 6762 §5.2).
const REFRESH_PERCENT: [u64; 4] = [80, 85, 90, 95];
const REFRESH_JITTER_PERCENT: u64 = 2;
/// A goodbye (TTL 0) leaves a record one second (RFC 6762 §10.1); so does
/// a cache flush, to records received more than one second before it
/// (§10.2).
const GRACE: u64 = 1_000;
/// The longest TTL held, in seconds: 75 minutes, the DNS-SD default
/// (RFC 6762 §10).
const MAX_TTL: u32 = 4_500;
/// Resolution queries an instance may send without an answer before it
/// gives up its place; one second after the last, it does.
const RESOLVE_ATTEMPTS: u8 = 4;
/// Phases a place may have: the first, and at most one more each time
/// an answer fills a set the instance had none of (its first SRV, its
/// first TXT, its host's first address).
const PHASES: u8 = 4;
/// The longest one phase lasts: 20-120 ms, 1 s, 2 s and 4 s between its
/// four queries, then a second for the last answer.
const PHASE_MAX: u64 = 120 + 1_000 + 2_000 + 4_000 + GRACE;
/// The longest an instance holds a place, whatever arrives: 32.48 s.
const PLACE_BUDGET: u64 = PHASES as u64 * PHASE_MAX;
/// A parked instance tries again after 20 s, then twice as long each
/// time, up to an hour, behind every instance that has not had a place.
const RETRY_FIRST: u64 = 20_000;
const RETRY_MAX: u64 = 3_600_000;
/// After an instance was refused for want of room, or gave its place, the
/// browse questions are asked again while there is room: at once, 10 s
/// later, then after 20 s, 40 s and so on up to 5 minutes.
const AGAIN_FIRST: u64 = 10_000;
const AGAIN_MAX: u64 = 300_000;
/// Refresh queries due within this many ms join a packet being sent on
/// the same interface, never before 80 (85, 90, 95) % of the TTL.
const BATCH_WINDOW: u64 = 100;
/// Times saturate here: anything put off this far never happens.
const NEVER: u64 = u64::MAX;

/// A service instance found on one interface, with all it takes to reach
/// it: its SRV record's host and port, that host's addresses, and its TXT
/// record (RFC 6763 §5, §6).
///
/// Non-exhaustive, so that fields can be added without breaking callers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceInfo {
    /// The instance's full name, `amp-1._oca._tcp.local`: what tells
    /// instances apart (without regard to ASCII case).
    pub name: Name,
    /// The instance's own label, `amp-1`, as text. RFC 6763 §4.1.1 asks
    /// for UTF-8; bytes that are not are shown as U+FFFD, so two names
    /// may show alike: tell them apart by [`ServiceInfo::name`].
    pub instance: String,
    /// The type it was found by browsing for.
    pub service: ServiceType,
    /// The interface it was seen on. An instance seen on two is reported
    /// once for each.
    pub interface: IfIndex,
    /// The host its SRV record names.
    pub host: Name,
    /// The host's IPv4 addresses on this interface, in ascending order;
    /// never empty when reported.
    pub addresses: Vec<IpAddr>,
    /// The port its SRV record names.
    pub port: u16,
    /// Its TXT record.
    pub txt: Txt,
}

impl ServiceInfo {
    /// An instance with no addresses and an empty TXT record; set the
    /// fields after.
    pub fn new(
        name: Name,
        service: ServiceType,
        interface: IfIndex,
        host: Name,
        port: u16,
    ) -> Self {
        ServiceInfo {
            instance: label_text(&name),
            name,
            service,
            interface,
            host,
            addresses: Vec::new(),
            port,
            txt: Txt::default(),
        }
    }
}

fn label_text(name: &Name) -> String {
    String::from_utf8_lossy(name.first_label().unwrap_or(&[])).into_owned()
}

/// What the browser has learned.
///
/// Events are made when polled, from what is held then: an instance
/// that changes twice before [`Browser::poll_event`] is reported once,
/// as it is by then, and one found and lost again in between is not
/// reported at all. So a queued event holds no copy of a TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BrowseEvent {
    /// An instance can now be reached: its PTR, SRV, TXT and at least one
    /// address are known.
    Found(ServiceInfo),
    /// Something of an instance already found changed: host, port,
    /// addresses or TXT.
    Updated(ServiceInfo),
    /// An instance found before can no longer be reached: its PTR expired
    /// or was withdrawn, or its SRV, TXT or every address expired, or its
    /// interface went down. If its records come back, it is found again.
    #[non_exhaustive]
    Lost {
        /// The instance's full name.
        name: Name,
        /// Its label as text, as in [`ServiceInfo::instance`].
        instance: String,
        /// The type it was found by.
        service: ServiceType,
        /// The interface it was lost on.
        interface: IfIndex,
    },
}

/// How long, in ms, an instance must have been without what it takes to
/// reach it (its SRV or TXT expired, or its last address) before a new
/// one may take its place: 10 s, for a device that restarts, or whose
/// records another host withdrew, to answer again.
///
/// A device that loses its power says nothing. Its SRV and A records
/// live 120 s, its PTR and TXT 75 minutes (RFC 6762 §10): so it is lost
/// after two minutes, having been asked for four times, and without this
/// it would hold its place for more than an hour after.
const QUIET_MS: u64 = 10_000;

// What a thing held takes at most, in bytes, beside its names and its
// TXT: the parts of the reckoning at `BrowseLimits`, which the test
// `browser_bytes` holds against an allocator that counts.
const INSTANCE_BYTES: usize = 320;
/// A place in the table of instances, taken or empty, with its share of the
/// queues beside it.
const SLOT_BYTES: usize = size_of::<Option<Instance>>() * 5 / 4 + 200;
const SRV_BYTES: usize = 230;
const TXT_BYTES: usize = 100;
const ADDRESS_BYTES: usize = 72;
/// What a device usually takes: whether there is room for one.
const USUAL_BYTES: usize = 1_500;

fn instance_bytes(name: &Name) -> usize {
    INSTANCE_BYTES + 2 * name.wire_len()
}

fn srv_bytes(srv: &Srv) -> usize {
    SRV_BYTES + 2 * srv.target.wire_len()
}

fn txt_bytes(txt: &Txt) -> usize {
    TXT_BYTES + txt_len(txt)
}

/// The bounds on what the browser holds. Each says what is dropped when
/// it is reached; [`Browser::dropped`] counts it.
///
/// # Bytes
///
/// What the browser holds is at most, in bytes (names of up to 255
/// bytes; measured by the test `browser_bytes`, which builds the worst
/// case):
///
/// * tables: 4096, plus 1000 per service type (`max_services`), 64 per
///   interface (`max_interfaces`), and per instance (`max_instances`, and
///   a quarter of `max_resolving` beside them) 1100 plus, per SRV and TXT pair (`max_records_per_set`), 840 +
///   `max_txt_len` + 72 per address (`max_addresses_per_host`). An SRV
///   record's host, and its name, are held once however many addresses
///   it has and however many instances name it.
/// * queues: 300 per `Lost` event (`max_events`; events for instances
///   still held are a few bytes each, one per instance, and carry no
///   copy of their records: see [`BrowseEvent`]), and `max_message_len`
///   + 64 per packet (`max_transmits`).
///
/// At the defaults: tables 3 195 616 (measured 3 091 669, without the
/// eight beside), queues 356 352, so 3.55 MB in all. Each call to [`Browser::handle`] also
/// sets aside, for the time of the call, what reading the message takes
/// (see [`Message::parse`]: at most 604 160 bytes plus 16 per byte, 748
/// KB for a 9000-byte packet). [`BrowseLimits::small`] is sized for a
/// microcontroller.
///
/// Real devices take far less than the worst case: about 1.5 KB an
/// instance with names of 30 bytes, one SRV, one TXT of 80 bytes and
/// one address (measured). So for a browser of many instances, `max_bytes` bounds
/// what a hostile host can make it hold, where the counts alone would
/// allow `max_instances` times 12 KB.
///
/// Non-exhaustive: start from `BrowseLimits::default()` or
/// [`BrowseLimits::small`] and set fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BrowseLimits {
    /// Interfaces browsed at once. Default 16. Past it,
    /// [`Browser::interface_up`] does nothing.
    pub max_interfaces: usize,
    /// Service types browsed. Default 32. Types past it given to
    /// [`Browser::new`] are left out (repeats are left out first).
    pub max_services: usize,
    /// Instances held, over all interfaces and types. Default 256. Past
    /// it, a PTR for a new instance takes the place of, in this order:
    ///
    /// * the one that has not resolved for longest, and for 10 s at
    ///   least, of those that never did;
    /// * likewise of those that did once (a device that is gone without a
    ///   goodbye, or cut off), but only if the packet with the PTR also
    ///   holds the new one's SRV record and its host's address. A name
    ///   alone is asked for these beside the table, of which there are at
    ///   most a quarter of `max_resolving` more, and takes the place once
    ///   it resolves;
    /// * the one first seen longest ago among those holding nothing but
    ///   their PTR: no SRV, no TXT, never reported found.
    ///
    /// An instance that resolves is never displaced. If none gives way,
    /// the new PTR is dropped.
    ///
    /// For up to 75 minutes after one was dropped or gave its place, the
    /// browse questions are asked again as soon as there is a place, 10 s
    /// after that, then at intervals doubling to 5 minutes: a device that
    /// was not taken says nothing until it is asked.
    ///
    /// So devices cut off for some minutes keep their places, whatever
    /// names come up meanwhile. **Two limits remain**, in a table that is
    /// full:
    ///
    /// * a host that forges whole devices, addresses and all, takes the
    ///   places of those that are silent, and holds them while its records
    ///   live: 1024 of them during an outage of three minutes take all
    ///   256;
    /// * newcomers that say their name first and the rest only when asked
    ///   replace silent devices as many at a time as are asked beside the
    ///   table. By default (8) 8 are found within 5 s, 30 within 77 s and
    ///   100 within 29 minutes, and a host that sends 10 half-made names a
    ///   second can delay one of them by 29 minutes. One that says all in
    ///   one packet, as RFC 6763 §12.1 recommends, is found at once.
    pub max_instances: usize,
    /// Bytes held in the tables for instances and their records, by the
    /// reckoning above with the names and texts as long as they are.
    /// Default `usize::MAX`: only the counts bound it. Past it, a new
    /// instance is taken as past `max_instances` (one asked beside the
    /// table needs room too), and a new record likewise makes others give
    /// way or is dropped. A record with the cache-flush bit replaces the
    /// older ones at once then, not after their last second, and only what
    /// it is longer needs room: a device that moves is followed. Where a
    /// longer TXT record finds no room, the old one is kept instead.
    ///
    /// What is really held stays below it by the allocator's count (the
    /// test `browser_bytes`), the tables' unused room included. Not in it:
    /// the queues above, about 4 KB and what the types take, and what is
    /// set aside while a call lasts: reading a packet as above, and, when
    /// questions are sent, the packets with all known answers (measured
    /// 132 KB for 4 389 instances with short names).
    pub max_bytes: usize,
    /// SRV records kept for one instance, and TXT records likewise.
    /// Default 4 (one is usual). Past it, a new record is dropped, unless
    /// one already held has been flushed or withdrawn and is in its last
    /// second: that one goes first.
    pub max_records_per_set: usize,
    /// A records kept for one host on one interface. Default 8. Past it,
    /// as for `max_records_per_set`: a new address is dropped unless one
    /// held is in its last second; live addresses are not displaced.
    pub max_addresses_per_host: usize,
    /// The longest TXT record kept, in bytes of record data. Default
    /// 1300, what RFC 6763 §6.2 says fits one Ethernet packet. Longer
    /// ones are dropped, so the instance is not found.
    pub max_txt_len: usize,
    /// Instances being resolved at once: asking for their missing SRV,
    /// TXT or A records. Default 32.
    ///
    /// The others wait. Places go first to instances that have never
    /// had one, then to those trying again, each in the order they
    /// began to wait.
    ///
    /// A place has phases of at most four queries (at 20-120 ms, then
    /// 1, 2 and 4 s later), each phase ending a second after its fourth
    /// query, so at most 8.12 s. An answer that fills a set the instance
    /// had none of (its first SRV, its first TXT, its host's first
    /// address) starts a new phase. There are at most four phases. No
    /// packet extends a place past 32.48 s (4 × 8.12 s) from when it was
    /// given; this cap is what ends a place when the caller runs the
    /// browser late and its phases stretch.
    ///
    /// So a burst of W names never seen before, placed just before a
    /// real device, delays it once by about ceil(W / `max_resolving`)
    /// × 32.48 s (the reviewer measured 29.4 s for 64 fakes, 59.4 s for
    /// 128, 104 s for 254, at the default 32). It cannot be kept up:
    /// once the fakes have had a place they are retries, behind every
    /// name not yet tried.
    ///
    /// An instance that gives up its place unresolved is parked. It
    /// waits for a place again as soon as any record for it arrives,
    /// and in any case after a back-off: 20 s the first time, doubling
    /// each time up to an hour, and reset once it resolves.
    pub max_resolving: usize,
    /// Packets waiting for [`Browser::poll_transmit`]. Default 32. Past
    /// it, the queries of an interface wait, due, until there is room,
    /// and are sent then; interfaces take turns. One interface's queries
    /// that take more packets than this on their own are cut to it, the
    /// last known answers left out.
    pub max_transmits: usize,
    /// Events for instances that are gone (`Lost` after the instance was
    /// dropped) waiting for [`Browser::poll_event`]. Default 1024. Past
    /// it, such an event is dropped. Events for instances still held
    /// take no place of their own (at most one per instance is queued).
    /// [`Browser::instances`] tells what is found, whatever was dropped.
    pub max_events: usize,
    /// The longest query sent, in bytes. Default 1472: a 1500-byte
    /// Ethernet packet less the IPv4 and UDP headers (RFC 6762 §17).
    /// Known answers that do not fit go in further packets (§7.2).
    pub max_message_len: usize,
}

impl Default for BrowseLimits {
    fn default() -> Self {
        BrowseLimits {
            max_interfaces: 16,
            max_services: 32,
            max_instances: 256,
            max_bytes: usize::MAX,
            max_records_per_set: 4,
            max_addresses_per_host: 8,
            max_txt_len: 1300,
            max_resolving: 32,
            max_transmits: 32,
            max_events: 1024,
            max_message_len: 1472,
        }
    }
}

impl BrowseLimits {
    /// Places beside the table for instances that never resolved: see
    /// [`BrowseLimits::max_instances`].
    fn spare(&self) -> usize {
        (self.max_resolving / 4).max(1)
    }

    /// Limits for a microcontroller: one interface, two service types,
    /// 16 instances with one SRV and one TXT of up to 400 bytes each
    /// (RFC 6763 §6.2's size for a 512-byte message), two addresses per
    /// host, four resolving at once, two packets of 1472 bytes and 16
    /// `Lost` events queued. By the formula of [`BrowseLimits`]: tables
    /// 48 388 bytes (measured 43 563 with 255-byte names), queues 7 872,
    /// so 56.3 KB, plus what reading one packet takes (for a packet of
    /// 1500 bytes, at most 628 KB by [`Message::parse`]'s bound; the
    /// driver may refuse longer packets before reading them).
    pub fn small() -> Self {
        BrowseLimits {
            max_interfaces: 1,
            max_services: 2,
            max_instances: 16,
            max_bytes: usize::MAX,
            max_records_per_set: 1,
            max_addresses_per_host: 2,
            max_txt_len: 400,
            max_resolving: 4,
            max_transmits: 2,
            max_events: 16,
            max_message_len: 1472,
        }
    }
}

/// What has been dropped, or made to wait, at each bound of
/// [`BrowseLimits`] since the browser was made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dropped {
    /// Interfaces not browsed: past `max_interfaces`.
    pub interfaces: u64,
    /// Service types left out: past `max_services`, or repeated.
    pub services: u64,
    /// Instances displaced that held nothing but their PTR, or not taken:
    /// past `max_instances` or `max_bytes`. One that is asked for again and
    /// refused again counts each time.
    pub instances: u64,
    /// Records not kept: past `max_records_per_set`,
    /// `max_addresses_per_host` or `max_txt_len`.
    pub records: u64,
    /// Times an instance had to wait for a place among `max_resolving`:
    /// once each time it begins to wait, however long it waits.
    pub deferred: u64,
    /// Of `instances`, those not taken: each time one was named that had
    /// no place and got none. While this rises, instances on the network
    /// are missing from what is found.
    pub refused: u64,
    /// Instances that had not resolved for 10 s and gave their
    /// place to others. Not in `instances`.
    pub gave_way: u64,
    /// Packets not queued: one interface's queries past `max_transmits`.
    pub transmits: u64,
    /// `Lost` events not queued: past `max_events`.
    pub events: u64,
}

/// A name ordered without regard to ASCII case, for maps; holds the name
/// once.
#[derive(Debug, Clone)]
struct NameKey(Name);

impl Ord for NameKey {
    fn cmp(&self, other: &Self) -> Ordering {
        let (a, b) = (self.0.as_wire(), other.0.as_wire());
        a.iter()
            .map(u8::to_ascii_lowercase)
            .cmp(b.iter().map(u8::to_ascii_lowercase))
    }
}

impl PartialOrd for NameKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for NameKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for NameKey {}

/// A record held: its data and its clock.
#[derive(Debug, Clone)]
struct Rec<T> {
    data: T,
    /// The TTL it came with (at most [`MAX_TTL`]), in ms.
    ttl_ms: u64,
    received: u64,
    expires: u64,
    /// When to ask for it again (RFC 6762 §5.2), if at all.
    refresh: Option<u64>,
    /// How many of the four refresh times have passed.
    stage: usize,
    /// Withdrawn (TTL 0) or flushed: in its last second, not refreshed,
    /// not given as a known answer.
    doomed: bool,
    /// Tells records apart for events: each record taken with data not
    /// held before gets the next number; renewing keeps it.
    serial: u64,
    /// The order it was last received in, among all records: taken or
    /// renewed, it gets the next number. Breaks ties between records
    /// received in the same millisecond.
    arrival: u64,
}

fn ttl_ms(ttl: u32) -> u64 {
    u64::from(ttl.min(MAX_TTL)) * 1000
}

impl<T> Rec<T> {
    fn new(data: T, ttl: u32, now: u64, rng: &mut Rng) -> Self {
        rng.serial += 1;
        let mut rec = Rec {
            data,
            ttl_ms: 0,
            received: 0,
            expires: 0,
            refresh: None,
            stage: 0,
            doomed: false,
            serial: rng.serial,
            arrival: 0,
        };
        rec.renew(ttl, now, rng);
        rec
    }

    fn renew(&mut self, ttl: u32, now: u64, rng: &mut Rng) {
        self.ttl_ms = ttl_ms(ttl);
        self.received = now;
        rng.arrival += 1;
        self.arrival = rng.arrival;
        self.expires = now.saturating_add(self.ttl_ms);
        self.doomed = false;
        self.stage = 0;
        self.schedule(rng);
    }

    /// When refresh stage `stage` begins: 80 (85, 90, 95) % of the TTL.
    fn stage_start(&self, stage: usize) -> Option<u64> {
        let percent = REFRESH_PERCENT.get(stage)?;
        Some(self.received.saturating_add(self.ttl_ms * percent / 100))
    }

    fn schedule(&mut self, rng: &mut Rng) {
        self.refresh = match self.stage_start(self.stage) {
            Some(start) if !self.doomed => {
                let jitter = rng.below(self.ttl_ms * REFRESH_JITTER_PERCENT / 100 + 1);
                Some(start.saturating_add(jitter))
            }
            _ => None,
        };
    }

    /// Whether to ask for it again in a packet sent at `now`: its time
    /// has come, or comes within [`BATCH_WINDOW`] and its stage has
    /// begun.
    fn refresh_due(&self, now: u64) -> bool {
        let Some(at) = self.refresh else {
            return false;
        };
        at != NEVER
            && (at <= now
                || (at <= now.saturating_add(BATCH_WINDOW)
                    && self.stage_start(self.stage).is_some_and(|s| s <= now)))
    }

    /// After a refresh query: on to the next stage not yet begun.
    fn refreshed(&mut self, now: u64, rng: &mut Rng) {
        loop {
            self.stage += 1;
            self.schedule(rng);
            if self.refresh.is_none_or(|at| at > now) {
                break;
            }
        }
    }

    /// Puts it in its last second.
    fn doom(&mut self, now: u64) {
        self.expires = self.expires.min(now.saturating_add(GRACE));
        self.doomed = true;
        self.refresh = None;
    }

    /// The TTL to give it as a known answer in a query sent at `now`, if
    /// it is to be one: not in its last second, more than half its TTL
    /// left (RFC 6762 §7.1), and at least a second (a TTL of 0 would be a
    /// goodbye).
    fn known_ttl(&self, now: u64) -> Option<u32> {
        let left = self.expires.saturating_sub(now);
        (!self.doomed && left.saturating_mul(2) > self.ttl_ms && left >= 1000)
            .then(|| u32::try_from(left / 1000).unwrap_or(u32::MAX))
    }

    /// The times it may need the browser to wake at.
    fn times(&self) -> impl Iterator<Item = u64> {
        core::iter::once(self.expires).chain(self.refresh)
    }
}

/// What an [`upsert`] did.
struct Upserted<T> {
    /// Stored or renewed; false if dropped at the bound.
    kept: bool,
    /// Its data were not held before.
    new: bool,
    /// What made room for it.
    evicted: Option<T>,
}

/// Takes a record with `data` into `set`, of at most `cap` records.
fn upsert<T: PartialEq>(
    set: &mut Vec<Rec<T>>,
    data: T,
    ttl: u32,
    flush: bool,
    cap: usize,
    now: u64,
    rng: &mut Rng,
) -> Upserted<T> {
    let mut done = Upserted {
        kept: true,
        new: false,
        evicted: None,
    };
    if ttl == 0 {
        // RFC 6762 §10.1: one second left.
        for rec in set.iter_mut().filter(|r| r.data == data) {
            rec.doom(now);
        }
        return done;
    }
    if flush {
        // §10.2: the others, received more than a second ago, have one
        // second left.
        for rec in set.iter_mut() {
            if rec.data != data && now.saturating_sub(rec.received) > GRACE {
                rec.doom(now);
            }
        }
    }
    if let Some(rec) = set.iter_mut().find(|r| r.data == data) {
        rec.renew(ttl, now, rng);
        return done;
    }
    if set.len() >= cap {
        // Only a record in its last second gives way.
        let last = set
            .iter()
            .enumerate()
            .filter(|(_, r)| r.doomed)
            .min_by_key(|(_, r)| r.expires)
            .map(|(at, _)| at);
        match last {
            Some(at) => done.evicted = Some(set.remove(at).data),
            None => {
                done.kept = false;
                return done;
            }
        }
    }
    // Grown one at a time: a set of one takes room for one.
    set.reserve_exact(1);
    set.push(Rec::new(data, ttl, now, rng));
    done.new = true;
    done
}

/// Whether an entry of [`Browser::arrived`] is of an instance that holds
/// only its PTR.
fn still_bare(slots: &[Option<Instance>], slot: usize, generation: u64) -> bool {
    let held = slots.get(slot).and_then(Option::as_ref);
    held.is_some_and(|i| i.generation == generation && i.holds_nothing())
}

/// Whether an entry of [`Browser::silent`] still says what is so.
fn still_silent(slots: &[Option<Instance>], entry: &(usize, u64, u64)) -> bool {
    let &(slot, generation, since) = entry;
    let held = slots.get(slot).and_then(Option::as_ref);
    held.is_some_and(|i| i.generation == generation && i.quiet == Some(since) && i.now.is_none())
}

/// The instances that `records` give an SRV record and its host's address.
fn whole_of(records: &[&Record]) -> BTreeSet<NameKey> {
    let live = || records.iter().filter(|r| r.ttl > 0);
    let hosts: BTreeSet<NameKey> = live()
        .filter(|r| matches!(r.data, RecordData::A(_)))
        .map(|r| NameKey(r.name.clone()))
        .collect();
    live()
        .filter(|r| match &r.data {
            RecordData::Srv { target, .. } => hosts.contains(&NameKey(target.clone())),
            _ => false,
        })
        .map(|r| NameKey(r.name.clone()))
        .collect()
}

/// Whether a cache flush at `now` takes the place of `rec`, unless it holds
/// the same data: it was received more than a second ago (RFC 6762 §10.2).
fn is_old<T>(rec: &Rec<T>, now: u64) -> bool {
    now.saturating_sub(rec.received) > GRACE
}

/// The bytes of what `record`, an SRV or TXT record with the cache-flush bit
/// that is new to `instance`, replaces there.
fn old_bytes(instance: &Instance, record: &Record, now: u64) -> usize {
    match record.data {
        RecordData::Srv { .. } => {
            let old = instance.srv.iter().filter(|r| is_old(r, now));
            old.map(|r| srv_bytes(&r.data)).sum()
        }
        RecordData::Txt(_) => {
            let old = instance.txt.iter().filter(|r| is_old(r, now));
            old.map(|r| txt_bytes(&r.data)).sum()
        }
        _ => 0,
    }
}

/// Takes those of `set` out whose place a cache flush by `data` gives to it
/// (RFC 6762 §10.2) at once, without their last second.
fn flushed<T: PartialEq>(set: &mut Vec<Rec<T>>, data: &T, now: u64) -> Vec<T> {
    let (old, kept) = core::mem::take(set)
        .into_iter()
        .partition(|r| r.data != *data && is_old(r, now));
    *set = kept;
    let old: Vec<Rec<T>> = old;
    old.into_iter().map(|r| r.data).collect()
}

/// What `record`, an SRV or TXT record, adds to `instance` in bytes;
/// `None` when it is held already, or withdrawn.
fn new_bytes(instance: &Instance, record: &Record) -> Option<usize> {
    if record.ttl == 0 {
        return None;
    }
    match &record.data {
        RecordData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            let held = instance.srv.iter().any(|r| {
                (r.data.priority, r.data.weight, r.data.port) == (*priority, *weight, *port)
                    && r.data.target == *target
            });
            (!held).then(|| SRV_BYTES + 2 * target.wire_len())
        }
        RecordData::Txt(txt) => {
            let held = instance.txt.iter().any(|r| r.data == *txt);
            (!held).then(|| txt_bytes(txt))
        }
        _ => None,
    }
}

/// An SRV record's data (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Srv {
    priority: u16,
    weight: u16,
    port: u16,
    target: Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolve {
    /// Resolved: nothing to ask.
    Done,
    /// Waiting for a place among `max_resolving`, since `since`.
    Waiting { since: u64, counted: bool },
    /// Asking, the next time at `next_at`, in phase `phase` of its
    /// place, which it gives up at `until` whatever arrives.
    Asking {
        next_at: u64,
        interval: u64,
        sent: u8,
        phase: u8,
        until: u64,
    },
    /// Gave up its place; waits again from `retry_at`, or as soon as a
    /// record for it arrives.
    Parked { retry_at: u64 },
}

#[derive(Debug)]
struct Instance {
    interface: IfIndex,
    ty: usize,
    name: Name,
    /// Tells this instance from one held in the same slot before.
    generation: u64,

    ptr: Rec<()>,
    srv: Vec<Rec<Srv>>,
    txt: Vec<Rec<Txt>>,
    resolve: Resolve,
    /// Whether it has had a place: those that have not go first.
    tried: bool,
    /// How long it waits, parked, before it tries again.
    retry: u64,
    /// What it resolves to now, if it resolves.
    now: Option<State>,
    /// What was last reported to the caller, if it was reported found
    /// and not lost since.
    told: Option<State>,
    /// An event is queued for it.
    queued: bool,
    /// Changed: to be looked at again before the call ends.
    dirty: bool,
    /// Since when it does not resolve: from when it stopped, or, if it
    /// never did, from when it was first asked for in vain.
    quiet: Option<u64>,
    /// It resolved once.
    once: bool,
}

impl Instance {
    /// Its bytes and its records', by the reckoning at [`BrowseLimits`].
    fn bytes(&self) -> usize {
        let srv = self.srv.iter().map(|r| srv_bytes(&r.data));
        let txt = self.txt.iter().map(|r| txt_bytes(&r.data));
        instance_bytes(&self.name) + srv.sum::<usize>() + txt.sum::<usize>()
    }

    fn holds_nothing(&self) -> bool {
        self.srv.is_empty() && self.txt.is_empty() && self.told.is_none() && self.now.is_none()
    }

    fn times(&self) -> impl Iterator<Item = u64> + '_ {
        let asking = match self.resolve {
            Resolve::Asking { next_at, .. } => Some(next_at),
            Resolve::Parked { retry_at } => Some(retry_at),
            _ => None,
        };
        self.ptr
            .times()
            .chain(self.srv.iter().flat_map(Rec::times))
            .chain(self.txt.iter().flat_map(Rec::times))
            .chain(asking)
    }
}

/// A host an SRV record names, on one interface: its addresses, held
/// once however many instances name it.
#[derive(Debug, Default)]
struct Host {
    addresses: Vec<Rec<Ipv4Addr>>,
    /// The instances (slots) whose SRV records name it.
    users: Vec<usize>,
}

#[derive(Debug)]
struct Interface {
    /// The browse questions of every type, asked together.
    next_at: u64,
    interval: u64,
    /// When they were last asked.
    asked: Option<u64>,
    /// Until when an instance may be missing here that was refused for want
    /// of room, or gave its place: its PTR's longest life.
    missing_until: u64,
    /// The browse questions once more, beside their schedule, since there
    /// is room for what is missing.
    again_at: Option<u64>,
    /// When that was last done, and how long after it is done next.
    again_last: Option<u64>,
    again_wait: u64,
}

#[derive(Debug)]
enum Pending {
    /// Look at the instance in `slot` when polled.
    Change { slot: usize, generation: u64 },
    /// An instance reported found and since dropped.
    Lost {
        interface: IfIndex,
        ty: usize,
        name: Name,
    },
}

/// What is due on one interface: what to ask, and what to move on after.
#[derive(Default)]
struct Due {
    browse: bool,
    asking: Vec<usize>,
    refresh: Vec<Refresh>,
    questions: BTreeSet<(u16, NameKey)>,
}

enum Refresh {
    Ptr(usize),
    Srv(usize, usize),
    Txt(usize, usize),
    A(NameKey, usize),
}

/// A small generator for the random delays RFC 6762 asks for, so that
/// queriers started together do not stay together. Not for secrets.
#[derive(Debug)]
struct Rng {
    state: u64,
    /// The last record serial given (see `Rec::serial`); kept here
    /// because every record is made with the generator at hand.
    serial: u64,
    /// The last arrival number given (see `Rec::arrival`).
    arrival: u64,
}

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*.
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next() % bound
        }
    }

    fn first_delay(&mut self) -> u64 {
        FIRST_DELAY_MIN + self.below(FIRST_DELAY_SPAN)
    }

    fn mix(&mut self, value: u64) {
        self.state = (self.state ^ value).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    }
}

/// A DNS-SD browser for some service types on some interfaces.
///
/// On each interface it asks for every type's PTR records together,
/// first after 20-120 ms and then at intervals doubling from one second
/// to at most an hour, with what it already knows as known answers
/// (RFC 6762 §5.2, §7.1). For each instance a PTR names it asks for the
/// SRV and TXT records that are missing, then the A records of the SRV
/// record's host (see [`BrowseLimits::max_resolving`]); and it asks again
/// for every record it holds at 80, 85, 90 and 95 % of its TTL. It
/// reports an instance once it has all of them.
///
/// # CPU
///
/// Measured on an x86-64 desktop, release build, at the default limits
/// with all 256 instances held (each with 4 SRV records and 8 addresses
/// per host), by the ignored test `browser_cpu` (`cargo test --release
/// -p anyway-dns --test browser_bench -- --ignored --nocapture`).
/// Each figure is the worst of 3 runs; the reviewer's figures on another
/// machine are given where they are higher:
///
/// - a packet rejected before any table work (wrong port, garbage, an
///   empty response): under 3.2 µs;
/// - [`Browser::poll_transmit`] with nothing due: under 0.8 µs here,
///   1.3 µs for the reviewer;
/// - 90 A records for held hosts: 78 µs here; median 47 µs for the
///   reviewer;
/// - 90 new bare PTRs into a full table: 134 µs here, 188 µs for the
///   reviewer; 265-417 µs for the reviewer under load, displacing
///   instances: the worst accepted packet measured;
/// - all 256 instances expiring in one call: 167 µs here, 291 µs for
///   the reviewer;
/// - all 9 216 SRV and A records of the 256 instances expiring in one
///   call (1 024 hosts emptied, 256 instances waiting again): 1.47 ms,
///   the worst timer work measured.
#[derive(Debug)]
pub struct Browser {
    types: Vec<ServiceType>,
    limits: BrowseLimits,
    interfaces: BTreeMap<IfIndex, Interface>,
    slots: Vec<Option<Instance>>,
    /// The empty ones among `slots`, never its last ([`Browser::trim`]).
    free: BTreeSet<usize>,
    generation: u64,
    by_name: BTreeMap<(IfIndex, NameKey), Vec<usize>>,
    hosts: BTreeMap<(IfIndex, NameKey), Host>,
    asking: usize,
    waiting: usize,
    events: VecDeque<Pending>,
    lost_queued: usize,
    transmits: VecDeque<Transmit>,
    rng: Rng,
    now: u64,
    /// No timer is due before this (it may be early, never late).
    wake: u64,
    /// No record expires before this (it may be early, never late).
    next_expiry: u64,
    /// An interface whose queries wait for room in the queue: it goes
    /// first next time.
    turn: Option<IfIndex>,
    /// The delay of resolution queries started by the packet at hand.
    delay: u64,
    dirty: Vec<usize>,
    dropped: Dropped,
    /// What is held in bytes, by the reckoning at [`BrowseLimits`]: kept as
    /// each thing comes and goes.
    bytes: usize,
    /// The instances as they were first taken, by slot and generation, the
    /// oldest in front: where to look for one that holds only its PTR
    /// without a walk over the table. One found to hold more, or gone, is
    /// taken off.
    arrived: VecDeque<(usize, u64)>,
    /// Likewise those that do not resolve, with since when
    /// ([`Instance::quiet`]), the longest in front: first those that never
    /// did, then those that did once.
    silent: [VecDeque<(usize, u64, u64)>; 2],
    /// The instances that the packet at hand gives an SRV record and its
    /// host's address, once looked for.
    whole: Option<BTreeSet<NameKey>>,
    /// There was room for a new instance when last looked.
    had_room: bool,
}

/// What a browser holds now ([`Browser::held`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Held {
    /// Instances, resolved or not: of [`BrowseLimits::max_instances`].
    pub instances: usize,
    /// Their bytes, and their records': of [`BrowseLimits::max_bytes`].
    pub bytes: usize,
}

impl Browser {
    /// A browser for `types`, on no interface yet: see
    /// [`Browser::interface_up`].
    pub fn new(types: Vec<ServiceType>, limits: BrowseLimits) -> Self {
        let mut dropped = Dropped::default();
        let mut kept: Vec<ServiceType> = Vec::new();
        for service in types {
            if kept.len() >= limits.max_services
                || kept
                    .iter()
                    .any(|t| t.browse_name() == service.browse_name())
            {
                dropped.services += 1;
            } else {
                kept.push(service);
            }
        }
        Browser {
            types: kept,
            limits,
            interfaces: BTreeMap::new(),
            slots: Vec::new(),
            free: BTreeSet::new(),
            generation: 0,
            by_name: BTreeMap::new(),
            hosts: BTreeMap::new(),
            asking: 0,
            waiting: 0,
            events: VecDeque::new(),
            lost_queued: 0,
            transmits: VecDeque::new(),
            rng: Rng {
                state: 0x853c_49e6_748f_ea9b,
                serial: 0,
                arrival: 0,
            },
            now: 0,
            wake: NEVER,
            next_expiry: NEVER,
            turn: None,
            delay: 0,
            dirty: Vec::new(),
            dropped,
            bytes: 0,
            arrived: VecDeque::new(),
            silent: [VecDeque::new(), VecDeque::new()],
            whole: None,
            had_room: true,
        }
    }

    /// The types browsed for.
    pub fn types(&self) -> &[ServiceType] {
        &self.types
    }

    /// Starts browsing on `interface`: the first query, asking for every
    /// type, goes 20-120 ms later. `addresses` are the interface's own;
    /// the browser only stirs them into its random delays, so that hosts
    /// started together query apart. Bringing up an interface already up
    /// changes nothing else.
    pub fn interface_up(&mut self, interface: IfIndex, addresses: &[Ipv4Addr], now: u64) {
        let now = self.clock(now);
        self.rng.mix(u64::from(interface.0));
        for address in addresses {
            self.rng.mix(u64::from(u32::from(*address)));
        }
        self.rng.mix(now);
        if self.interfaces.contains_key(&interface) {
            return;
        }
        if self.interfaces.len() >= self.limits.max_interfaces {
            self.dropped.interfaces += 1;
            return;
        }
        let next_at = now.saturating_add(self.rng.first_delay());
        self.interfaces.insert(
            interface,
            Interface {
                next_at,
                interval: FIRST_INTERVAL,
                asked: None,
                missing_until: 0,
                again_at: None,
                again_last: None,
                again_wait: AGAIN_FIRST,
            },
        );
        self.wake = self.wake.min(next_at);
    }

    /// Stops browsing on `interface` and forgets what was learned there
    /// at once (RFC 6762 §10.3): each instance found on it is reported
    /// lost.
    pub fn interface_down(&mut self, interface: IfIndex, now: u64) {
        self.clock(now);
        if self.interfaces.remove(&interface).is_none() {
            return;
        }
        let gone: Vec<usize> = self
            .live()
            .filter(|(_, i)| i.interface == interface)
            .map(|(slot, _)| slot)
            .collect();
        for slot in gone {
            self.remove_instance(slot);
        }
        self.hosts.retain(|(at, _), _| *at != interface);
        if self.turn == Some(interface) {
            self.turn = None;
        }
        self.grant(self.now);
    }

    /// Takes a packet received on `interface` from `from`. See the
    /// module's documentation for what is checked here and what the
    /// caller must check. A packet refused costs no more than reading it.
    pub fn handle(&mut self, interface: IfIndex, from: SocketAddr, bytes: &[u8], now: u64) {
        // RFC 6762 §6: "MUST silently ignore any Multicast DNS responses
        // they receive where the source UDP port is not 5353".
        if from.port() != MDNS_PORT || !from.is_ipv4() || !self.interfaces.contains_key(&interface)
        {
            return;
        }
        let Ok(message) = Message::parse(bytes) else {
            return;
        };
        // §7.1: a query's known answers are not to be cached; §18.3,
        // §18.11: other opcodes and response codes are ignored.
        if !message.response || message.opcode != 0 || message.rcode != 0 {
            return;
        }
        // Answers and additional records alike (RFC 6763 §12; the
        // authority section holds only what probes propose).
        let records: Vec<&Record> = message
            .answers
            .iter()
            .chain(&message.additionals)
            .filter(|r| {
                r.class == CLASS_IN
                    && matches!(
                        r.data,
                        RecordData::Ptr(_)
                            | RecordData::Srv { .. }
                            | RecordData::Txt(_)
                            | RecordData::A(_)
                    )
            })
            .collect();
        if records.is_empty() {
            return;
        }

        let now = self.clock(now);
        if now >= self.next_expiry {
            self.expire(now);
        }
        self.delay = self.rng.first_delay();
        self.whole = None;
        // PTRs first, so that the SRV and TXT records after them are for
        // a known instance; SRVs before As, likewise.
        for record in &records {
            if let RecordData::Ptr(target) = &record.data {
                self.take_ptr(interface, record, target, &records, now);
            }
        }
        for record in &records {
            if matches!(record.data, RecordData::Srv { .. } | RecordData::Txt(_)) {
                self.take_instance_record(interface, record, &records, now);
            }
        }
        for record in &records {
            if let RecordData::A(address) = record.data {
                self.take_address(interface, record, address, now);
            }
        }
        self.whole = None;
        self.settle(now);
        self.ask_again(now);
    }

    /// Runs the timers up to `now`: records whose time is up are
    /// dropped, instances they leave unreachable are reported lost, and
    /// the queries due are queued. [`Browser::poll_transmit`] does this
    /// first itself. With nothing due it does nothing.
    pub fn handle_timeout(&mut self, now: u64) {
        let now = self.clock(now);
        if now < self.wake {
            return;
        }
        if now >= self.next_expiry {
            self.expire(now);
        }
        self.wake_parked(now);
        self.settle(now);
        let waits = self.send_due(now);
        self.grant(now);
        self.recompute_wake(now, waits);
        self.ask_again(now);
    }

    /// The next packet to send, after running the timers up to `now`
    /// ([`Browser::handle_timeout`]). Call until it gives `None`.
    pub fn poll_transmit(&mut self, now: u64) -> Option<Transmit> {
        self.handle_timeout(now);
        self.transmits.pop_front()
    }

    /// The next event, if any. See [`BrowseEvent`] for how events are
    /// made.
    pub fn poll_event(&mut self) -> Option<BrowseEvent> {
        while let Some(pending) = self.events.pop_front() {
            match pending {
                Pending::Lost {
                    interface,
                    ty,
                    name,
                } => {
                    self.lost_queued -= 1;
                    let Some(service) = self.types.get(ty) else {
                        continue;
                    };
                    return Some(BrowseEvent::Lost {
                        instance: label_text(&name),
                        name,
                        service: service.clone(),
                        interface,
                    });
                }
                Pending::Change { slot, generation } => {
                    let Some(Some(instance)) = self.slots.get_mut(slot) else {
                        continue;
                    };
                    if instance.generation != generation {
                        continue;
                    }
                    instance.queued = false;
                    let event = match (&instance.told, &instance.now) {
                        (None, Some(now)) => {
                            instance.told = Some(now.clone());
                            BrowseEvent::Found
                        }
                        (Some(told), Some(now)) if told != now => {
                            instance.told = Some(now.clone());
                            BrowseEvent::Updated
                        }
                        (Some(_), None) => {
                            instance.told = None;
                            let (name, interface) = (instance.name.clone(), instance.interface);
                            let Some(service) = self.types.get(instance.ty) else {
                                continue;
                            };
                            return Some(BrowseEvent::Lost {
                                instance: label_text(&name),
                                name,
                                service: service.clone(),
                                interface,
                            });
                        }
                        _ => continue,
                    };
                    if let Some(info) = self.info(slot) {
                        return Some(event(info));
                    }
                }
            }
        }
        None
    }

    /// When to call [`Browser::poll_transmit`] next if no packet comes
    /// first: now, if packets are waiting; otherwise the next query,
    /// refresh or expiry (or a little before it). `None` if there is
    /// nothing to wait for.
    pub fn next_deadline(&self) -> Option<u64> {
        if !self.transmits.is_empty() {
            return Some(self.now);
        }
        (self.wake != NEVER).then_some(self.wake)
    }

    /// Every instance that resolves now, as it is now (which may be ahead
    /// of the events not yet polled).
    pub fn instances(&self) -> impl Iterator<Item = ServiceInfo> + '_ {
        (0..self.slots.len()).filter_map(|slot| self.info(slot))
    }

    /// The addresses held of `host`, a host that an SRV record of an
    /// instance names, at `now`: each with its interface, and how long ago
    /// it was last received, in ms. Without those withdrawn or replaced (in
    /// their last second).
    pub fn addresses_of(&self, host: &Name, now: u64) -> Vec<(IfIndex, Ipv4Addr, u64)> {
        let name = NameKey(host.clone());
        let on = |interface: &IfIndex| {
            let held = self.hosts.get(&(*interface, name.clone()));
            let live = held.map(|h| h.addresses.iter()).into_iter().flatten();
            let live = live.filter(|r| !r.doomed && r.expires > now);
            live.map(|r| (*interface, r.data, now.saturating_sub(r.received)))
                .collect::<Vec<_>>()
        };
        let mut told: Vec<_> = self.interfaces.keys().flat_map(on).collect();
        told.sort_unstable();
        told
    }

    /// What has been dropped at the bounds of [`BrowseLimits`].
    pub fn dropped(&self) -> Dropped {
        self.dropped
    }

    /// How much is held now, against [`BrowseLimits::max_instances`] and
    /// [`BrowseLimits::max_bytes`].
    pub fn held(&self) -> Held {
        Held {
            instances: self.slots.len() - self.free.len(),
            bytes: self.bytes_held(),
        }
    }

    /// What is held in all, by the reckoning at [`BrowseLimits`].
    fn bytes_held(&self) -> usize {
        self.bytes + self.slots.len() * SLOT_BYTES
    }

    /// Whether `bytes` more fit, of a record, or (`new`) of an instance: it
    /// takes an empty slot, or else one more.
    fn fits(&self, bytes: usize, new: bool) -> bool {
        let slot = if new && self.free.is_empty() {
            SLOT_BYTES
        } else {
            0
        };
        let more = bytes.saturating_add(slot);
        self.bytes_held().saturating_add(more) <= self.limits.max_bytes
    }

    /// Makes room for `bytes` more, of a new instance (`slot` is `None`) or
    /// of the one in `slot`. False if there is none. For `whole`, see
    /// [`Browser::displace_one`].
    fn room_for(&mut self, bytes: usize, slot: Option<usize>, whole: bool, now: u64) -> bool {
        while !self.fits(bytes, slot.is_none()) {
            if !self.displace_one(slot, whole, now) {
                return false;
            }
        }
        true
    }

    /// Since when the instance in `slot` does not resolve: `now`.
    fn hush(&mut self, slot: usize, now: u64) {
        let Some(instance) = self.instance(slot) else {
            return;
        };
        instance.quiet = Some(now);
        let entry = (slot, instance.generation, now);
        let once = usize::from(instance.once);
        let slots = &self.slots;
        let Some(silent) = self.silent.get_mut(once) else {
            return;
        };
        if silent.len() > 2 * slots.len() + 16 {
            silent.retain(|entry| still_silent(slots, entry));
        }
        silent.push_back(entry);
    }

    /// The instance silent for longest but the one in `but`, of those that
    /// never resolved, or (`once`) of those that did; and since when.
    fn longest_silent(&mut self, once: bool, but: Option<usize>) -> Option<(usize, u64)> {
        let slots = &self.slots;
        let silent = self.silent.get_mut(usize::from(once))?;
        while silent.front().is_some_and(|e| !still_silent(slots, e)) {
            silent.pop_front();
        }
        silent
            .iter()
            .find(|entry| Some(entry.0) != but && still_silent(slots, entry))
            .map(|&(slot, _, since)| (slot, since))
    }

    /// The one of [`Browser::longest_silent`], if for [`QUIET_MS`].
    fn long_silent(&mut self, once: bool, but: Option<usize>, now: u64) -> Option<usize> {
        let silent = self.longest_silent(once, but);
        silent
            .filter(|(_, since)| now.saturating_sub(*since) >= QUIET_MS)
            .map(|(slot, _)| slot)
    }

    /// An instance on `interface` may be missing from now on: it was
    /// refused, or gave its place. It says nothing more until it is asked.
    fn missing(&mut self, interface: IfIndex, now: u64) {
        if let Some(state) = self.interfaces.get_mut(&interface) {
            state.missing_until = now.saturating_add(ttl_ms(MAX_TTL));
        }
    }

    /// While instances may be missing and there is a place for one, the
    /// browse questions are asked again. What is held is given as known, so
    /// only the others answer.
    fn ask_again(&mut self, now: u64) {
        if self.interfaces.values().all(|i| i.missing_until <= now) {
            return;
        }
        let free = self.slots.len() - self.free.len() < self.limits.max_instances
            && self.fits(USUAL_BYTES, true);
        if !free {
            let silent = [false, true].map(|once| self.longest_silent(once, None));
            let Some(since) = silent.iter().flatten().map(|(_, since)| *since).min() else {
                self.had_room = false;
                return;
            };
            let room_at = since.saturating_add(QUIET_MS);
            if room_at > now {
                self.had_room = false;
                self.wake = self.wake.min(room_at);
                return;
            }
        }
        let fresh = !core::mem::replace(&mut self.had_room, true);
        let delay = self.rng.first_delay();
        for state in self.interfaces.values_mut() {
            if state.missing_until <= now {
                continue;
            }
            if fresh {
                state.again_wait = AGAIN_FIRST;
            }
            let at = state
                .again_last
                .map_or(now, |last| last.saturating_add(state.again_wait));
            if at > now {
                self.wake = self.wake.min(at);
                continue;
            }
            // Not within a second of the last (RFC 6762 §5.2).
            let after = state
                .asked
                .map_or(0, |at| at.saturating_add(FIRST_INTERVAL));
            let again_at = now.saturating_add(delay).max(after);
            state.again_at = Some(again_at);
            // The first comes at once, the second 10 s after it.
            if state.again_last.is_some() {
                state.again_wait = state.again_wait.saturating_mul(2).min(AGAIN_MAX);
            }
            state.again_last = Some(now);
            self.wake = self.wake.min(again_at);
        }
    }

    fn clock(&mut self, now: u64) -> u64 {
        self.now = self.now.max(now);
        self.now
    }

    fn live(&self) -> impl Iterator<Item = (usize, &Instance)> + '_ {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(slot, i)| i.as_ref().map(|i| (slot, i)))
    }

    fn instance(&mut self, slot: usize) -> Option<&mut Instance> {
        self.slots.get_mut(slot).and_then(Option::as_mut)
    }

    fn mark(&mut self, slot: usize) {
        if let Some(instance) = self.instance(slot) {
            if !instance.dirty {
                instance.dirty = true;
                self.dirty.push(slot);
            }
        }
    }

    /// Takes `times` into account for when to wake.
    fn note(&mut self, expires: u64, others: impl IntoIterator<Item = u64>) {
        self.next_expiry = self.next_expiry.min(expires);
        self.wake = others.into_iter().fold(self.wake.min(expires), u64::min);
    }

    fn set_resolve(&mut self, slot: usize, next: Resolve) {
        let Some(instance) = self.instance(slot) else {
            return;
        };
        let before = instance.resolve;
        instance.resolve = next;
        match before {
            Resolve::Asking { .. } => self.asking -= 1,
            Resolve::Waiting { .. } => self.waiting -= 1,
            _ => {}
        }
        match next {
            Resolve::Asking { next_at, .. } => {
                self.asking += 1;
                self.wake = self.wake.min(next_at);
            }
            Resolve::Waiting { .. } => self.waiting += 1,
            _ => {}
        }
    }

    /// A record for the instance in `slot` arrived. If it had given up
    /// its place, it waits for one again at once. If it is asking and the
    /// record fills a set it had none of (`filled`: its first SRV, first
    /// TXT, or its host's first address), it starts a new phase of four
    /// attempts, since what it asks has changed; there are at most
    /// [`PHASES`], and the place ends at its `until` whatever arrives.
    fn progress(&mut self, slot: usize, now: u64, filled: bool) {
        let Some(instance) = self.instance(slot) else {
            return;
        };
        match instance.resolve {
            Resolve::Parked { .. } => self.set_resolve(
                slot,
                Resolve::Waiting {
                    since: now,
                    counted: false,
                },
            ),
            Resolve::Asking { phase, until, .. } if filled && phase + 1 < PHASES => {
                let next_at = now.saturating_add(self.delay).min(until);
                self.set_resolve(
                    slot,
                    Resolve::Asking {
                        next_at,
                        interval: FIRST_INTERVAL,
                        sent: 0,
                        phase: phase + 1,
                        until,
                    },
                );
            }
            _ => {}
        }
        self.mark(slot);
    }

    /// The instance in `slot` gives up its place, and tries again after
    /// its back-off.
    fn park(&mut self, slot: usize, now: u64) {
        let Some(instance) = self.instance(slot) else {
            return;
        };
        let hushed = instance.now.is_none() && instance.quiet.is_none();
        let retry_at = now.saturating_add(instance.retry);
        instance.retry = instance.retry.saturating_mul(2).min(RETRY_MAX);
        if hushed {
            self.hush(slot, now);
        }
        self.set_resolve(slot, Resolve::Parked { retry_at });
    }

    /// Parked instances whose back-off has run out wait again.
    fn wake_parked(&mut self, now: u64) {
        let due: Vec<usize> = self
            .live()
            .filter(|(_, i)| matches!(i.resolve, Resolve::Parked { retry_at } if retry_at <= now))
            .map(|(slot, _)| slot)
            .collect();
        for slot in due {
            self.set_resolve(
                slot,
                Resolve::Waiting {
                    since: now,
                    counted: false,
                },
            );
        }
    }

    /// Whether the instance `name` is given an SRV record and an address by
    /// `records`, the packet at hand.
    fn is_whole(&mut self, name: &Name, records: &[&Record]) -> bool {
        let whole = self.whole.get_or_insert_with(|| whole_of(records));
        whole.contains(&NameKey(name.clone()))
    }

    fn take_ptr(
        &mut self,
        interface: IfIndex,
        record: &Record,
        target: &Name,
        records: &[&Record],
        now: u64,
    ) {
        let Some(ty) = self.types.iter().position(|t| {
            t.browse_name() == &record.name && target.is_instance_of(t.instance_parent())
        }) else {
            return;
        };
        let k = (interface, NameKey(target.clone()));
        let existing = self.by_name.get(&k).and_then(|slots| {
            slots.iter().copied().find(|&s| {
                self.slots
                    .get(s)
                    .and_then(Option::as_ref)
                    .is_some_and(|i| i.ty == ty)
            })
        });
        if record.ttl == 0 {
            if let Some(slot) = existing {
                if let Some(instance) = self.instance(slot) {
                    instance.ptr.doom(now);
                }
                self.note(now.saturating_add(GRACE), []);
            }
            return;
        }
        // A browse PTR is a shared record (RFC 6763 §4.1): the cache-flush
        // bit must never be set on one (RFC 6762 §10.2), and is not obeyed,
        // so one packet cannot flush every other instance.
        if let Some(slot) = existing {
            let Some(instance) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
                return;
            };
            instance.ptr.renew(record.ttl, now, &mut self.rng);
            let (expires, refresh) = (instance.ptr.expires, instance.ptr.refresh);
            self.note(expires, refresh);
            self.progress(slot, now, false);
            return;
        }
        let held = self.slots.len() - self.free.len();
        let bytes = instance_bytes(target);
        let full = held >= self.limits.max_instances;
        let whole = (full || !self.fits(bytes, true)) && self.is_whole(target, records);
        // A bare name does not take the place of a silent device that was
        // reached once. It is asked beside the table, if there is a spare
        // place, and takes that place once it resolves ([`Browser::settle`]).
        let beside = full
            && !whole
            && held
                < self
                    .limits
                    .max_instances
                    .saturating_add(self.limits.spare())
            && self.long_silent(false, None, now).is_none()
            && self.long_silent(true, None, now).is_some();
        if (full && !beside && !self.displace_one(None, whole, now))
            || !self.room_for(bytes, None, whole, now)
        {
            self.dropped.instances += 1;
            self.dropped.refused += 1;
            self.missing(interface, now);
            return;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.generation += 1;
        let ptr = Rec::new((), record.ttl, now, &mut self.rng);
        self.note(ptr.expires, ptr.refresh);
        let instance = Instance {
            interface,
            ty,
            name: target.clone(),
            generation: self.generation,
            ptr,
            srv: Vec::new(),
            txt: Vec::new(),
            resolve: Resolve::Done,
            tried: false,
            retry: RETRY_FIRST,
            now: None,
            told: None,
            queued: false,
            dirty: false,
            quiet: None,
            once: false,
        };
        let slot = match self.free.pop_first() {
            Some(slot) => {
                if let Some(place) = self.slots.get_mut(slot) {
                    *place = Some(instance);
                }
                slot
            }
            None => {
                if self.slots.len() == self.slots.capacity() {
                    // By an eighth, not twofold: `max_bytes` counts it.
                    self.slots.reserve_exact(self.slots.len() / 8 + 4);
                }
                self.slots.push(Some(instance));
                self.slots.len() - 1
            }
        };
        if self.arrived.len() > 2 * self.slots.len() + 16 {
            let slots = &self.slots;
            self.arrived
                .retain(|&(slot, generation)| still_bare(slots, slot, generation));
        }
        self.arrived.push_back((slot, self.generation));
        let slots = self.by_name.entry(k).or_default();
        slots.reserve_exact(1);
        slots.push(slot);
        self.set_resolve(
            slot,
            Resolve::Waiting {
                since: now,
                counted: false,
            },
        );
        self.mark(slot);
    }

    /// Makes room for a new instance, or for a record of the one in `but`.
    /// Drops one that has not resolved for [`QUIET_MS`], the longest first:
    /// one that never did; else, for one that is `whole` (it resolved once,
    /// or the packet at hand says how to reach it), one that did. Else the
    /// one first seen longest ago among those that hold only their PTR.
    /// False if there is none.
    ///
    /// So names alone never take the place of a device that was reached
    /// once and is cut off for a while.
    fn displace_one(&mut self, but: Option<usize>, whole: bool, now: u64) -> bool {
        for once in [false, true] {
            if once && !whole {
                continue;
            }
            if let Some(slot) = self.long_silent(once, but, now) {
                self.dropped.gave_way += 1;
                if let Some(interface) = self.instance(slot).map(|i| i.interface) {
                    self.missing(interface, now);
                }
                self.remove_instance(slot);
                return true;
            }
        }
        while let Some(&(slot, generation)) = self.arrived.front() {
            if still_bare(&self.slots, slot, generation) {
                break;
            }
            self.arrived.pop_front();
        }
        let slots = &self.slots;
        let bare = self
            .arrived
            .iter()
            .find(|&&(slot, generation)| Some(slot) != but && still_bare(slots, slot, generation));
        let Some(&(slot, _)) = bare else {
            return false;
        };
        self.dropped.instances += 1;
        if let Some(interface) = self.instance(slot).map(|i| i.interface) {
            self.missing(interface, now);
        }
        self.remove_instance(slot);
        true
    }

    fn remove_instance(&mut self, slot: usize) {
        let Some(instance) = self.slots.get_mut(slot).and_then(Option::take) else {
            return;
        };
        self.free.insert(slot);
        self.bytes = self.bytes.saturating_sub(instance.bytes());
        match instance.resolve {
            Resolve::Asking { .. } => self.asking -= 1,
            Resolve::Waiting { .. } => self.waiting -= 1,
            _ => {}
        }
        let k = (instance.interface, NameKey(instance.name.clone()));
        if let Some(slots) = self.by_name.get_mut(&k) {
            slots.retain(|&s| s != slot);
            if slots.is_empty() {
                self.by_name.remove(&k);
            }
        }
        for srv in &instance.srv {
            self.unlink(instance.interface, &srv.data.target, slot);
        }
        if instance.told.is_some() {
            if self.lost_queued >= self.limits.max_events {
                self.dropped.events += 1;
            } else {
                self.lost_queued += 1;
                self.events.push_back(Pending::Lost {
                    interface: instance.interface,
                    ty: instance.ty,
                    name: instance.name,
                });
            }
        }
        self.trim();
    }

    /// Takes the empty slots off the end of the table, and gives back the
    /// room of the tables that grew with it, once they are much too large.
    fn trim(&mut self) {
        while matches!(self.slots.last(), Some(None)) {
            self.slots.pop();
            self.free.remove(&self.slots.len());
        }
        let len = self.slots.len();
        if self.slots.capacity() > len + len / 4 + 16 {
            self.slots.shrink_to(len + len / 8 + 4);
        }
        let slots = &self.slots;
        if self.arrived.capacity() > 4 * len + 64 {
            self.arrived
                .retain(|&(slot, generation)| still_bare(slots, slot, generation));
            self.arrived.shrink_to(2 * len + 16);
        }
        for silent in &mut self.silent {
            if silent.capacity() > 4 * len + 64 {
                silent.retain(|entry| still_silent(slots, entry));
                silent.shrink_to(2 * len + 16);
            }
        }
    }

    fn link(&mut self, interface: IfIndex, target: &Name, slot: usize) {
        let host = self
            .hosts
            .entry((interface, NameKey(target.clone())))
            .or_default();
        if !host.users.contains(&slot) {
            host.users.reserve_exact(1);
            host.users.push(slot);
        }
    }

    /// The instance in `slot` no longer names `target` in an SRV record
    /// (if it still does in another, nothing changes).
    fn unlink(&mut self, interface: IfIndex, target: &Name, slot: usize) {
        let still = self
            .slots
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|i| i.srv.iter().any(|r| r.data.target == *target));
        if still {
            return;
        }
        let k = (interface, NameKey(target.clone()));
        if let Some(host) = self.hosts.get_mut(&k) {
            host.users.retain(|&s| s != slot);
            if host.users.is_empty() {
                let bytes = host.addresses.len() * ADDRESS_BYTES;
                self.bytes = self.bytes.saturating_sub(bytes);
                self.hosts.remove(&k);
            }
        }
    }

    fn take_instance_record(
        &mut self,
        interface: IfIndex,
        record: &Record,
        records: &[&Record],
        now: u64,
    ) {
        let Some(slots) = self
            .by_name
            .get(&(interface, NameKey(record.name.clone())))
            .cloned()
        else {
            return;
        };
        if let RecordData::Txt(txt) = &record.data {
            if txt_len(txt) > self.limits.max_txt_len {
                self.dropped.records += 1;
                return;
            }
        }
        let cap = self.limits.max_records_per_set;
        for slot in slots {
            let new_held = self.instance(slot).and_then(|i| new_bytes(i, record));
            let mut unnamed = Vec::new();
            if let Some(bytes) = new_held {
                let fits = self.fits(bytes, false);
                let once = self.instance(slot).is_some_and(|i| i.once);
                let whole = once || (!fits && self.is_whole(&record.name, records));
                if record.cache_flush && !fits {
                    // It replaces what is held: that goes now, not in a
                    // second, or a device that moved would keep its old
                    // records for want of room for the new.
                    let old = self.instance(slot).map_or(0, |i| old_bytes(i, record, now));
                    let more = bytes.saturating_sub(old);
                    let room = self.room_for(more, Some(slot), whole, now);
                    if !room && self.keep_txt(slot, record, now) {
                        self.dropped.records += 1;
                        continue;
                    }
                    unnamed = self.flush_now(slot, record, now);
                }
                if !self.room_for(bytes, Some(slot), whole, now) {
                    self.dropped.records += 1;
                    for target in unnamed {
                        self.unlink(interface, &target, slot);
                    }
                    self.mark(slot);
                    continue;
                }
            }
            let Some(instance) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
                continue;
            };
            let empty = match record.data {
                RecordData::Srv { .. } => instance.srv.is_empty(),
                _ => instance.txt.is_empty(),
            };
            let (kept, new, freed, linked) = match &record.data {
                RecordData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                } => {
                    let srv = Srv {
                        priority: *priority,
                        weight: *weight,
                        port: *port,
                        target: target.clone(),
                    };
                    let done = upsert(
                        &mut instance.srv,
                        srv,
                        record.ttl,
                        record.cache_flush,
                        cap,
                        now,
                        &mut self.rng,
                    );
                    let linked = done.new.then(|| target.clone());
                    let freed = done.evicted.as_ref().map_or(0, srv_bytes);
                    unnamed.extend(done.evicted.map(|s| s.target));
                    (done.kept, done.new, freed, linked)
                }
                RecordData::Txt(txt) => {
                    let done = upsert(
                        &mut instance.txt,
                        txt.clone(),
                        record.ttl,
                        record.cache_flush,
                        cap,
                        now,
                        &mut self.rng,
                    );
                    let freed = done.evicted.as_ref().map_or(0, txt_bytes);
                    (done.kept, done.new, freed, None)
                }
                _ => continue,
            };
            let times: Vec<u64> = instance.times().collect();
            self.note(now.saturating_add(GRACE), times);
            if !kept {
                self.dropped.records += 1;
            } else {
                self.bytes += new_held.unwrap_or(0);
                self.bytes = self.bytes.saturating_sub(freed);
            }
            if let Some(target) = linked {
                self.link(interface, &target, slot);
            }
            // After the new one is linked: it may name the same host.
            for target in unnamed {
                self.unlink(interface, &target, slot);
            }
            if kept {
                self.progress(slot, now, new && empty);
            } else {
                self.mark(slot);
            }
        }
    }

    /// There is no room for `record`, a longer TXT record than the one the
    /// instance in `slot` has: that one stays, and lives on as `record`
    /// would. The device is there and is reached as before, and a text that
    /// is out of date is better than a device that vanishes. (An SRV record
    /// or an address out of date leads to the wrong place: those go.)
    /// False if `record` is no TXT record or the instance has none.
    fn keep_txt(&mut self, slot: usize, record: &Record, now: u64) -> bool {
        if !matches!(record.data, RecordData::Txt(_)) {
            return false;
        }
        let Some(instance) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return false;
        };
        let live = instance.txt.iter_mut().filter(|r| !r.doomed);
        let Some(txt) = live.max_by_key(|r| r.arrival) else {
            return false;
        };
        txt.renew(record.ttl, now, &mut self.rng);
        let (expires, refresh) = (txt.expires, txt.refresh);
        self.note(expires, refresh);
        self.progress(slot, now, false);
        true
    }

    /// Takes out at once what `record`, an SRV or TXT record with the
    /// cache-flush bit, replaces in the instance in `slot`. Returns the
    /// hosts its SRV records named, still to be unlinked.
    fn flush_now(&mut self, slot: usize, record: &Record, now: u64) -> Vec<Name> {
        let Some(instance) = self.instance(slot) else {
            return Vec::new();
        };
        let (freed, unnamed) = match &record.data {
            RecordData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                let srv = Srv {
                    priority: *priority,
                    weight: *weight,
                    port: *port,
                    target: target.clone(),
                };
                let old = flushed(&mut instance.srv, &srv, now);
                let freed = old.iter().map(srv_bytes).sum();
                (freed, old.into_iter().map(|s| s.target).collect())
            }
            RecordData::Txt(txt) => {
                let old = flushed(&mut instance.txt, txt, now);
                (old.iter().map(txt_bytes).sum::<usize>(), Vec::new())
            }
            _ => (0, Vec::new()),
        };
        self.bytes = self.bytes.saturating_sub(freed);
        unnamed
    }

    fn take_address(&mut self, interface: IfIndex, record: &Record, address: Ipv4Addr, now: u64) {
        let fits = self.fits(ADDRESS_BYTES, false);
        let Some(host) = self
            .hosts
            .get_mut(&(interface, NameKey(record.name.clone())))
        else {
            return;
        };
        let empty = host.addresses.is_empty();
        let new = record.ttl > 0 && !host.addresses.iter().any(|r| r.data == address);
        let user = host.users.first().copied();
        if new && record.cache_flush && !fits {
            // As for an SRV or TXT record: the old address goes now.
            let old = flushed(&mut host.addresses, &address, now);
            let freed = old.len() * ADDRESS_BYTES;
            let users = host.users.clone();
            self.bytes = self.bytes.saturating_sub(freed);
            for slot in users {
                self.mark(slot);
            }
        }
        // An address in this packet makes its host's instances whole if
        // their SRV records are held.
        if new && !self.room_for(ADDRESS_BYTES, user, true, now) {
            self.dropped.records += 1;
            return;
        }
        let k = (interface, NameKey(record.name.clone()));
        let Some(host) = self.hosts.get_mut(&k) else {
            return;
        };
        let done = upsert(
            &mut host.addresses,
            address,
            record.ttl,
            record.cache_flush,
            self.limits.max_addresses_per_host,
            now,
            &mut self.rng,
        );
        let times: Vec<u64> = host.addresses.iter().flat_map(Rec::times).collect();
        let users = host.users.clone();
        self.note(now.saturating_add(GRACE), times);
        if !done.kept {
            self.dropped.records += 1;
            return;
        }
        if done.new && done.evicted.is_none() {
            self.bytes += ADDRESS_BYTES;
        }
        for slot in users {
            self.progress(slot, now, done.new && empty);
        }
    }

    /// Drops the records whose time is up: an instance whose PTR goes
    /// goes with it.
    fn expire(&mut self, now: u64) {
        let mut freed = 0;
        let mut gone = Vec::new();
        let mut unlinks = Vec::new();
        let mut changed = Vec::new();
        for (slot, place) in self.slots.iter_mut().enumerate() {
            let Some(instance) = place else {
                continue;
            };
            if instance.ptr.expires <= now {
                gone.push(slot);
                continue;
            }
            let before = instance.srv.len() + instance.txt.len();
            for txt in instance.txt.iter().filter(|r| r.expires <= now) {
                freed += txt_bytes(&txt.data);
            }
            for srv in instance.srv.iter().filter(|r| r.expires <= now) {
                freed += srv_bytes(&srv.data);
                unlinks.push((instance.interface, srv.data.target.clone(), slot));
            }
            instance.srv.retain(|r| r.expires > now);
            instance.txt.retain(|r| r.expires > now);
            if instance.srv.len() + instance.txt.len() != before {
                changed.push(slot);
            }
        }
        for slot in gone {
            self.remove_instance(slot);
        }
        for (interface, target, slot) in unlinks {
            self.unlink(interface, &target, slot);
        }
        for host in self.hosts.values_mut() {
            let before = host.addresses.len();
            host.addresses.retain(|r| r.expires > now);
            if host.addresses.len() != before {
                freed += (before - host.addresses.len()) * ADDRESS_BYTES;
                changed.extend(host.users.iter().copied());
            }
        }
        self.bytes = self.bytes.saturating_sub(freed);
        for slot in changed {
            self.mark(slot);
        }
        self.next_expiry = self
            .live()
            .map(|(_, i)| {
                let ptr = i.ptr.expires;
                let srv = i.srv.iter().map(|r| r.expires);
                let txt = i.txt.iter().map(|r| r.expires);
                core::iter::once(ptr)
                    .chain(srv)
                    .chain(txt)
                    .fold(NEVER, u64::min)
            })
            .chain(
                self.hosts
                    .values()
                    .flat_map(|h| h.addresses.iter().map(|r| r.expires)),
            )
            .fold(NEVER, u64::min);
    }

    /// Looks again at the instances changed: what they resolve to, what
    /// to report, and whether they still need to ask; then gives free
    /// places to those waiting.
    fn settle(&mut self, now: u64) {
        while let Some(slot) = self.dirty.pop() {
            let resolved = self.resolve(slot).map(|r| r.state());
            let held = self.slots.len() - self.free.len();
            if resolved.is_some()
                && held > self.limits.max_instances
                && self.instance(slot).is_some_and(|i| !i.once)
                && !self.displace_one(Some(slot), true, now)
            {
                // It was asked beside the table, and all the devices in it
                // are back meanwhile.
                self.dropped.instances += 1;
                self.dropped.refused += 1;
                if let Some(interface) = self.instance(slot).map(|i| i.interface) {
                    self.missing(interface, now);
                }
                self.remove_instance(slot);
                continue;
            }
            let Some(instance) = self.instance(slot) else {
                continue;
            };
            instance.dirty = false;
            let resolves = resolved.is_some();
            let hushed = !resolves && instance.now.is_some();
            if resolves {
                instance.quiet = None;
                instance.once = true;
            }
            if resolved != instance.now {
                instance.now = resolved;
                if !instance.queued {
                    instance.queued = true;
                    let generation = instance.generation;
                    self.events.push_back(Pending::Change { slot, generation });
                }
            }
            if hushed {
                self.hush(slot, now);
            }
            let Some(instance) = self.instance(slot) else {
                continue;
            };
            match (resolves, instance.resolve) {
                (true, _) => {
                    instance.retry = RETRY_FIRST;
                    self.set_resolve(slot, Resolve::Done);
                }
                (false, Resolve::Done) => self.set_resolve(
                    slot,
                    Resolve::Waiting {
                        since: now,
                        counted: false,
                    },
                ),
                _ => {}
            }
        }
        self.grant(now);
    }

    /// Gives free places among `max_resolving`: first to the instances
    /// that have never had one, then to those trying again, each in the
    /// order they began to wait; counts, once, those that must wait on.
    fn grant(&mut self, now: u64) {
        if self.waiting == 0 {
            return;
        }
        let free = self.limits.max_resolving.saturating_sub(self.asking);
        let mut waiting: Vec<(bool, u64, usize)> = self
            .live()
            .filter_map(|(slot, i)| match i.resolve {
                Resolve::Waiting { since, .. } => Some((i.tried, since, slot)),
                _ => None,
            })
            .collect();
        waiting.sort_unstable();
        let next_at = now.saturating_add(self.rng.first_delay());
        for (index, (_, _, slot)) in waiting.into_iter().enumerate() {
            if index < free {
                if let Some(instance) = self.instance(slot) {
                    instance.tried = true;
                }
                self.set_resolve(
                    slot,
                    Resolve::Asking {
                        next_at,
                        interval: FIRST_INTERVAL,
                        sent: 0,
                        phase: 0,
                        until: now.saturating_add(PLACE_BUDGET),
                    },
                );
            } else if let Some(instance) = self.instance(slot) {
                if let Resolve::Waiting { since, counted } = instance.resolve {
                    if !counted {
                        instance.resolve = Resolve::Waiting {
                            since,
                            counted: true,
                        };
                        self.dropped.deferred += 1;
                    }
                }
            }
        }
    }

    /// Queues what is due on each interface, taking turns. Returns
    /// whether an interface's queries wait for room.
    fn send_due(&mut self, now: u64) -> bool {
        let mut order: Vec<IfIndex> = self.interfaces.keys().copied().collect();
        if let Some(first) = self.turn.and_then(|t| order.iter().position(|&i| i == t)) {
            order.rotate_left(first);
        }
        self.turn = None;
        for (index, interface) in order.iter().copied().enumerate() {
            let due = self.collect_due(interface, now);
            if due.questions.is_empty() && due.asking.is_empty() && !due.browse {
                continue;
            }
            let packets = self.build(interface, &due.questions, now);
            let room = self
                .limits
                .max_transmits
                .saturating_sub(self.transmits.len());
            if packets.len() > room && !self.transmits.is_empty() {
                // Waits, due, for room; goes first then.
                self.turn = Some(interface);
                return true;
            }
            for (sent, bytes) in packets.into_iter().enumerate() {
                if sent >= room {
                    self.dropped.transmits += 1;
                    continue;
                }
                let to = SocketAddr::V4(SocketAddrV4::new(MDNS_GROUP_V4, MDNS_PORT));
                self.transmits
                    .push_back(Transmit::new(interface, to, bytes));
            }
            self.commit(interface, due, now);
            // The next interface goes first next time.
            self.turn = order.get(index + 1).copied();
        }
        false
    }

    /// What is due on `interface` at `now`, and the questions it asks.
    fn collect_due(&self, interface: IfIndex, now: u64) -> Due {
        let mut due = Due::default();
        if let Some(state) = self.interfaces.get(&interface) {
            let again = state.again_at.is_some_and(|at| at <= now);
            if again || (state.next_at <= now && state.next_at != NEVER) {
                due.browse = true;
                for service in &self.types {
                    due.questions
                        .insert((TYPE_PTR, NameKey(service.browse_name().clone())));
                }
            }
        }
        for (slot, instance) in self.live().filter(|(_, i)| i.interface == interface) {
            let name = || NameKey(instance.name.clone());
            if let Resolve::Asking {
                next_at,
                sent,
                until,
                ..
            } = instance.resolve
            {
                if next_at <= now && next_at != NEVER {
                    due.asking.push(slot);
                    if sent < RESOLVE_ATTEMPTS && now < until {
                        if instance.srv.is_empty() {
                            due.questions.insert((TYPE_SRV, name()));
                        }
                        if instance.txt.is_empty() {
                            due.questions.insert((TYPE_TXT, name()));
                        }
                        for srv in &instance.srv {
                            let host = NameKey(srv.data.target.clone());
                            let known = self
                                .hosts
                                .get(&(interface, host.clone()))
                                .is_some_and(|h| !h.addresses.is_empty());
                            if !known {
                                due.questions.insert((TYPE_A, host));
                            }
                        }
                    }
                }
            }
            if instance.ptr.refresh_due(now) {
                due.refresh.push(Refresh::Ptr(slot));
                if let Some(service) = self.types.get(instance.ty) {
                    due.questions
                        .insert((TYPE_PTR, NameKey(service.browse_name().clone())));
                }
            }
            for (index, rec) in instance.srv.iter().enumerate() {
                if rec.refresh_due(now) {
                    due.refresh.push(Refresh::Srv(slot, index));
                    due.questions.insert((TYPE_SRV, name()));
                }
            }
            for (index, rec) in instance.txt.iter().enumerate() {
                if rec.refresh_due(now) {
                    due.refresh.push(Refresh::Txt(slot, index));
                    due.questions.insert((TYPE_TXT, name()));
                }
            }
        }
        for ((at, host), state) in &self.hosts {
            if *at != interface {
                continue;
            }
            for (index, rec) in state.addresses.iter().enumerate() {
                if rec.refresh_due(now) {
                    due.refresh.push(Refresh::A(host.clone(), index));
                    due.questions.insert((TYPE_A, host.clone()));
                }
            }
        }
        due
    }

    /// Moves on what was sent: the browse schedule, each asking
    /// instance's count, each refresh's stage.
    fn commit(&mut self, interface: IfIndex, due: Due, now: u64) {
        if due.browse {
            if let Some(state) = self.interfaces.get_mut(&interface) {
                state.again_at = None;
                state.asked = Some(now);
                // The next as scheduled, but not within a second of this.
                state.next_at = match state.next_at {
                    at if at <= now => at,
                    at => at.max(now.saturating_add(FIRST_INTERVAL)),
                };
                if state.next_at <= now {
                    state.next_at = now.saturating_add(state.interval);
                    state.interval = state.interval.saturating_mul(2).min(MAX_INTERVAL);
                }
            }
        }
        for slot in due.asking {
            let Some(instance) = self.instance(slot) else {
                continue;
            };
            let Resolve::Asking {
                interval,
                sent,
                phase,
                until,
                ..
            } = instance.resolve
            else {
                continue;
            };
            if sent >= RESOLVE_ATTEMPTS || now >= until {
                self.park(slot, now);
                continue;
            }
            let sent = sent + 1;
            // A second after the last attempt, it gives up.
            let wait = if sent >= RESOLVE_ATTEMPTS {
                GRACE
            } else {
                interval
            };
            let next = Resolve::Asking {
                next_at: now.saturating_add(wait).min(until),
                interval: interval.saturating_mul(2),
                sent,
                phase,
                until,
            };
            self.set_resolve(slot, next);
        }
        for refresh in due.refresh {
            let rng = &mut self.rng;
            match refresh {
                Refresh::Ptr(slot) => {
                    if let Some(Some(i)) = self.slots.get_mut(slot) {
                        i.ptr.refreshed(now, rng);
                    }
                }
                Refresh::Srv(slot, index) => {
                    if let Some(rec) = self
                        .slots
                        .get_mut(slot)
                        .and_then(Option::as_mut)
                        .and_then(|i| i.srv.get_mut(index))
                    {
                        rec.refreshed(now, rng);
                    }
                }
                Refresh::Txt(slot, index) => {
                    if let Some(rec) = self
                        .slots
                        .get_mut(slot)
                        .and_then(Option::as_mut)
                        .and_then(|i| i.txt.get_mut(index))
                    {
                        rec.refreshed(now, rng);
                    }
                }
                Refresh::A(host, index) => {
                    if let Some(rec) = self
                        .hosts
                        .get_mut(&(interface, host))
                        .and_then(|h| h.addresses.get_mut(index))
                    {
                        rec.refreshed(now, rng);
                    }
                }
            }
        }
    }

    fn recompute_wake(&mut self, now: u64, waits: bool) {
        if waits {
            self.wake = now;
            return;
        }
        let interfaces = self.interfaces.values();
        let interfaces = interfaces.flat_map(|i| [i.next_at].into_iter().chain(i.again_at));
        let instances = self.live().flat_map(|(_, i)| i.times());
        let hosts = self
            .hosts
            .values()
            .flat_map(|h| h.addresses.iter().flat_map(Rec::times));
        let earliest = interfaces
            .chain(instances)
            .chain(hosts)
            .chain(core::iter::once(self.next_expiry))
            .filter(|&t| t != NEVER)
            .fold(NEVER, u64::min);
        // Everything due at `now` was done; never wake again at it.
        self.wake = if earliest == NEVER {
            NEVER
        } else {
            earliest.max(now.saturating_add(1))
        };
    }

    /// Gives `each` the known answers to one question on `interface`, one
    /// at a time: a large table's are never all copied at once.
    fn known(
        &self,
        interface: IfIndex,
        record_type: u16,
        name: &NameKey,
        now: u64,
        each: &mut dyn FnMut(Record),
    ) {
        match record_type {
            TYPE_PTR => {
                let Some(ty) = self.types.iter().position(|t| *t.browse_name() == name.0) else {
                    return;
                };
                for (_, instance) in self
                    .live()
                    .filter(|(_, i)| i.interface == interface && i.ty == ty)
                {
                    if let Some(ttl) = instance.ptr.known_ttl(now) {
                        each(Record::new(
                            name.0.clone(),
                            ttl,
                            RecordData::Ptr(instance.name.clone()),
                        ));
                    }
                }
            }
            TYPE_SRV | TYPE_TXT => {
                let first = self
                    .by_name
                    .get(&(interface, name.clone()))
                    .and_then(|slots| slots.first())
                    .and_then(|&s| self.slots.get(s))
                    .and_then(Option::as_ref);
                let Some(instance) = first else {
                    return;
                };
                if record_type == TYPE_SRV {
                    for rec in &instance.srv {
                        if let Some(ttl) = rec.known_ttl(now) {
                            let data = RecordData::Srv {
                                priority: rec.data.priority,
                                weight: rec.data.weight,
                                port: rec.data.port,
                                target: rec.data.target.clone(),
                            };
                            each(Record::new(instance.name.clone(), ttl, data));
                        }
                    }
                } else {
                    for rec in &instance.txt {
                        if let Some(ttl) = rec.known_ttl(now) {
                            let data = RecordData::Txt(rec.data.clone());
                            each(Record::new(instance.name.clone(), ttl, data));
                        }
                    }
                }
            }
            TYPE_A => {
                if let Some(host) = self.hosts.get(&(interface, name.clone())) {
                    for rec in &host.addresses {
                        if let Some(ttl) = rec.known_ttl(now) {
                            each(Record::new(name.0.clone(), ttl, RecordData::A(rec.data)));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// The packets asking `questions` on `interface`, with the known
    /// answers to each (RFC 6762 §7.1), never with the cache-flush bit
    /// (§10.2). Questions that do not fit one packet go in another; known
    /// answers that do not fit follow in packets of their own, each but
    /// the last with the TC bit (§7.2).
    fn build(
        &self,
        interface: IfIndex,
        questions: &BTreeSet<(u16, NameKey)>,
        now: u64,
    ) -> Vec<Vec<u8>> {
        let max = self.limits.max_message_len;
        let mut groups: Vec<Vec<&(u16, NameKey)>> = Vec::new();
        let mut probe = Message::query(Vec::new());
        let mut group = Vec::new();
        for question in questions {
            probe
                .questions
                .push(Question::new(question.1 .0.clone(), question.0));
            if size(&probe) > max && !group.is_empty() {
                groups.push(core::mem::take(&mut group));
                probe.questions.clear();
                probe
                    .questions
                    .push(Question::new(question.1 .0.clone(), question.0));
            }
            group.push(question);
        }
        if !group.is_empty() {
            groups.push(group);
        }

        // Written as they are made: the messages are several times larger.
        let mut packets: Vec<Vec<u8>> = Vec::new();
        for group in groups {
            let questions = group
                .iter()
                .map(|(record_type, name)| Question::new(name.0.clone(), *record_type))
                .collect();
            let mut message = Message::query(questions);
            for (record_type, name) in &group {
                self.known(interface, *record_type, name, now, &mut |record| {
                    message.answers.push(record);
                    if size(&message) <= max {
                        return;
                    }
                    let Some(record) = message.answers.pop() else {
                        return;
                    };
                    if message.questions.is_empty() && message.answers.is_empty() {
                        // Too big to send alone: left out.
                        return;
                    }
                    message.truncated = true;
                    packets.extend(message.write().ok());
                    message = Message::query(Vec::new());
                    message.answers.push(record);
                    if size(&message) > max {
                        message.answers.clear();
                    }
                });
            }
            if !message.questions.is_empty() || !message.answers.is_empty() {
                packets.extend(message.write().ok());
            }
        }
        packets
    }

    /// What the instance in `slot` resolves to now.
    fn resolve(&self, slot: usize) -> Option<Resolved<'_>> {
        let instance = self.slots.get(slot)?.as_ref()?;
        let txt = instance.txt.iter().max_by_key(|r| (!r.doomed, r.arrival))?;
        let (_, srv, addresses) = instance
            .srv
            .iter()
            .filter_map(|rec| {
                let host = self
                    .hosts
                    .get(&(instance.interface, NameKey(rec.data.target.clone())))?;
                let mut addresses: Vec<Ipv4Addr> = host.addresses.iter().map(|r| r.data).collect();
                if addresses.is_empty() {
                    return None;
                }
                addresses.sort_unstable();
                addresses.dedup();
                let rank = (rec.doomed, Reverse(rec.arrival));
                Some((rank, rec, addresses))
            })
            .min_by(|a, b| a.0.cmp(&b.0))?;
        Some(Resolved {
            instance,
            srv,
            addresses,
            txt,
        })
    }

    fn info(&self, slot: usize) -> Option<ServiceInfo> {
        let resolved = self.resolve(slot)?;
        let instance = resolved.instance;
        let service = self.types.get(instance.ty)?.clone();
        let mut info = ServiceInfo::new(
            instance.name.clone(),
            service,
            instance.interface,
            resolved.srv.data.target.clone(),
            resolved.srv.data.port,
        );
        info.addresses = resolved.addresses.into_iter().map(IpAddr::V4).collect();
        info.txt = resolved.txt.data.clone();
        Some(info)
    }
}

/// What an instance resolves to: the SRV record whose host has an
/// address, and the TXT record, each by one rule: one not in its last
/// second first, then the one received last, by arrival order (so two
/// received in the same millisecond are told apart); and all that host's
/// addresses (a set, not a choice: a host may have several). This
/// browser reports ONE SRV per instance. RFC 6763 §5 lets an instance
/// have several (exactly one is by far the common case), and a client
/// given several must weigh their priority and weight; over multicast
/// DNS several persist only when sent without the cache-flush bit (a
/// proxy, or a name conflict in progress). Here the latest arrival is
/// chosen and priority and weight are not used, so in that rare case
/// the SRV reported may alternate as the records are refreshed.
struct Resolved<'a> {
    instance: &'a Instance,
    srv: &'a Rec<Srv>,
    addresses: Vec<Ipv4Addr>,
    txt: &'a Rec<Txt>,
}

/// What an instance resolves to, for telling whether it changed: which
/// SRV and TXT records (their serials: a record with data not held
/// before has a serial of its own) and which addresses. Compared in
/// full, so nothing a sender chooses can hide a change; costs 40 bytes
/// and 4 per address. A TXT or SRV record that expires and comes back
/// with the same data, while the instance stays found by another, is
/// reported `Updated` though nothing shows as changed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    srv: u64,
    txt: u64,
    addresses: Vec<Ipv4Addr>,
}

impl Resolved<'_> {
    fn state(&self) -> State {
        State {
            srv: self.srv.serial,
            txt: self.txt.serial,
            addresses: self.addresses.clone(),
        }
    }
}

fn size(message: &Message) -> usize {
    message.write().map_or(usize::MAX, |bytes| bytes.len())
}

fn txt_len(txt: &Txt) -> usize {
    txt.strings().map(|s| s.len() + 1).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    /// What is held, counted afresh.
    fn counted(browser: &Browser) -> usize {
        let instances = browser.live().map(|(_, i)| i.bytes());
        let addresses = browser.hosts.values().map(|h| h.addresses.len());
        instances.sum::<usize>()
            + addresses.sum::<usize>() * ADDRESS_BYTES
            + browser.slots.len() * SLOT_BYTES
    }

    /// The bytes are kept as things come and go. After every packet and
    /// every timer they are what a count gives, whatever comes: records
    /// new, renewed, flushed and withdrawn, hosts shared and changed, short
    /// lives, full sets, a full table and a cap in bytes that is reached.
    #[test]
    fn the_bytes_kept_are_those_counted() {
        let oca = ServiceType::new("_oca._tcp", "local").unwrap();
        let from = SocketAddr::from(([192, 0, 2, 10], MDNS_PORT));
        for (seed, max_bytes) in [(1, usize::MAX), (2, 30_000), (3, 30_000), (4, 12_000)] {
            let limits = BrowseLimits {
                max_instances: 12,
                max_records_per_set: 2,
                max_addresses_per_host: 2,
                max_bytes,
                ..BrowseLimits::default()
            };
            let mut browser = Browser::new(vec![oca.clone()], limits);
            let interfaces = [IfIndex(1), IfIndex(2)];
            let mut rng = Rng {
                state: seed,
                serial: 0,
                arrival: 0,
            };
            let mut now = 0;
            for step in 0..6_000 {
                let interface = interfaces[rng.below(2) as usize];
                if step % 500 == 0 {
                    browser.interface_down(interface, now);
                }
                browser.interface_up(interface, &[], now);
                let mut message = Message::response();
                for _ in 0..1 + rng.below(6) {
                    let label = format!("amp-{}", rng.below(20));
                    let name = Name::instance(&label, oca.instance_parent()).unwrap();
                    let n = rng.below(16);
                    let long = "x".repeat(40 * (n % 2) as usize);
                    let host = Name::new(&format!("host{long}-{n}.example")).unwrap();
                    let ttl = [0, 1, 20, 120, 4_500][rng.below(5) as usize];
                    let (name, data) = match rng.below(4) {
                        0 => (oca.browse_name().clone(), RecordData::Ptr(name)),
                        1 => {
                            let srv = RecordData::Srv {
                                priority: 0,
                                weight: 0,
                                port: 1 + rng.below(3) as u16,
                                target: host,
                            };
                            (name, srv)
                        }
                        2 => {
                            let text = "y".repeat(rng.below(200) as usize);
                            (name, RecordData::Txt(Txt::new([text]).unwrap()))
                        }
                        _ => {
                            let address = Ipv4Addr::new(192, 0, 2, rng.below(4) as u8);
                            (host, RecordData::A(address))
                        }
                    };
                    let mut record = Record::new(name, ttl, data);
                    record.cache_flush = rng.below(2) == 0;
                    message.answers.push(record);
                }
                browser.handle(interface, from, &message.write().unwrap(), now);
                assert_eq!(browser.held().bytes, counted(&browser), "{seed}: {step}");
                assert!(browser.held().bytes <= max_bytes);
                now += [0, 5, 400, 1_100, 9_000][rng.below(5) as usize];
                while browser.poll_transmit(now).is_some() {}
                assert_eq!(
                    browser.held().bytes,
                    counted(&browser),
                    "{seed}: {step} later"
                );
                while browser.poll_event().is_some() {}
            }
            let dropped = browser.dropped();
            assert!(dropped.instances > 0 && dropped.gave_way > 0, "{dropped:?}");
        }
    }
}
