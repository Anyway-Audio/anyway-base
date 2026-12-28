// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The departure registry (design 2): every place where Anyway's default
//! or a flag departs from a standard, each with its clauses (numbers
//! only: the standards are copyrighted, so no text is quoted), our
//! default, the standard's, and the reason.
//!
//! The table is [`DEPARTURES`]. Its order is the order a spec is printed
//! in, and an [`Id`] is an index into it, so rows are only ever added at
//! the end of their kind's group before a first release and never
//! removed: a row that is no longer needed stays, as
//! [`Status::Retired`].

use core::fmt;

use crate::standard::{Product, Products, Standard};

/// What kind of row (design 1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A departure that is on by default.
    D,
    /// An opt-in: a flag turns it on.
    O,
    /// A mode outside any claim.
    X,
    /// A shortfall: not deliberate, and no switch exists.
    G,
    /// Binds only an older edition; inert unless that edition is claimed.
    E,
    /// A choice the standard leaves open; recorded, not a departure.
    S,
}

impl Kind {
    /// The letter the design uses.
    pub const fn letter(self) -> &'static str {
        match self {
            Kind::D => "D",
            Kind::O => "O",
            Kind::X => "X",
            Kind::G => "G",
            Kind::E => "E",
            Kind::S => "S",
        }
    }
}

/// How strongly the clause binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Strength {
    /// A "shall" (or MUST).
    Shall,
    /// A "should" (or SHOULD).
    Should,
    /// A "may".
    May,
    /// A definition, not a requirement.
    Definition,
    /// Not yet read for its strength. Kept apart so that a statement
    /// never claims a strength nobody checked.
    Unrated,
}

impl Strength {
    /// The word.
    pub const fn word(self) -> &'static str {
        match self {
            Strength::Shall => "shall",
            Strength::Should => "should",
            Strength::May => "may",
            Strength::Definition => "definition",
            Strength::Unrated => "unrated",
        }
    }
}

/// One clause a row departs from. Numbers only, never the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Clause {
    /// The override key the clause belongs to.
    pub standard: Standard,
    /// The document and edition, for example `AES67-2023`.
    pub document: &'static str,
    /// The clause number, for example `A.2.2`. Empty only when `row`
    /// names the place instead.
    pub clause: &'static str,
    /// The audit row, when there is one (for example `8.2-4` or `M5`).
    pub row: Option<&'static str>,
    /// How strongly it binds.
    pub strength: Strength,
}

impl fmt::Display for Clause {
    /// `AES67-2023 A.2.2`, or `AES70-3-2024 (row R74)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.document)?;
        if !self.clause.is_empty() {
            write!(f, " {}", self.clause)?;
        }
        if let Some(row) = self.row {
            write!(f, " (row {row})")?;
        }
        Ok(())
    }
}

/// Whether a row is in force, for one product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// In force.
    Live,
    /// No longer needed; the ID stays parseable and is never reused.
    Retired {
        /// The release that retired it.
        release: &'static str,
    },
}

/// One row of the registry (design 2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Departure {
    /// The stable ID: `<standard>.<short-name>`, lower case.
    pub id: &'static str,
    /// The compliance scorecard's 3.2 row labels it came from.
    pub was: &'static str,
    /// The kind.
    pub kind: Kind,
    /// The clauses it departs from: one or more.
    pub clauses: &'static [Clause],
    /// Our default, in a few words.
    pub ours: &'static str,
    /// The standard's default or rule, in a few words.
    pub theirs: &'static str,
    /// Why, in one sentence.
    pub why: &'static str,
    /// The products that have it.
    pub products: Products,
    /// For O and X rows: the products in which it is in use with no flag
    /// (Route's private page listener; the phone, which never runs PTP).
    pub default_on: Products,
    /// The flag or setting that turns it off (D) or on (O, X) today, or
    /// `None`. A D row with none cannot be turned off yet: under strict it
    /// is residual. It says what the setting reaches once a product reads
    /// it; Stream does, and the others do not yet.
    pub switch: Option<&'static str>,
    /// True only for an operator's list or choice that the standard
    /// permits: allowed under strict, and declared.
    pub strict_ok: bool,
    /// The products that no longer depart so, each with the release that
    /// carried it out; the rest still do ([`Departure::status`]).
    pub retired: &'static [(Product, &'static str)],
    /// What is not yet verified about the row, if anything.
    pub note: Option<&'static str>,
}

impl Departure {
    /// Whether the row applies to `product`.
    pub const fn applies_to(&self, product: Product) -> bool {
        self.products.contains(product)
    }

    /// Whether the row is in force for `product`: a row is retired where
    /// it was carried out and nowhere else, since the products take a
    /// change at different releases.
    pub fn status(&self, product: Product) -> Status {
        match self.retired.iter().find(|(p, _)| *p == product) {
            Some(&(_, release)) => Status::Retired { release },
            None => Status::Live,
        }
    }

    /// Whether `product` has the row now: it applies and is not retired
    /// there.
    pub fn is_live(&self, product: Product) -> bool {
        self.applies_to(product) && self.status(product) == Status::Live
    }

    /// The standards it touches, one per clause (a standard may repeat).
    pub fn standards(&self) -> impl Iterator<Item = Standard> + '_ {
        self.clauses.iter().map(|c| c.standard)
    }
}

/// IDs that were renamed, as (old spelling, ID now). [`Id::from_name`]
/// reads the old spelling; nothing writes it.
pub const OLD_NAMES: &[(&str, &str)] = &[("aes67.master-ranges", "aes67.leader-ranges")];

/// A departure's ID, as an index into [`DEPARTURES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id(u8);

impl Id {
    /// The ID with this text, if the registry has one (retired IDs
    /// included).
    ///
    /// A spelling an earlier release used (see [`OLD_NAMES`]) is read as
    /// the ID that replaced it, so a statement written before the change
    /// still resolves.
    pub fn from_name(name: &str) -> Option<Id> {
        let name = OLD_NAMES
            .iter()
            .find(|(old, _)| *old == name)
            .map_or(name, |(_, new)| new);
        DEPARTURES
            .iter()
            .position(|d| d.id == name)
            .map(|i| Id(i as u8))
    }

    /// The ID at an index of [`DEPARTURES`].
    pub const fn from_index(i: usize) -> Option<Id> {
        if i < DEPARTURE_COUNT {
            Some(Id(i as u8))
        } else {
            None
        }
    }

    /// Its index in [`DEPARTURES`].
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    /// Its row.
    pub const fn departure(self) -> &'static Departure {
        &DEPARTURES[self.0 as usize]
    }

    /// Its text.
    pub const fn name(self) -> &'static str {
        DEPARTURES[self.0 as usize].id
    }

    /// Every ID, in registry order.
    pub fn all() -> impl Iterator<Item = Id> {
        (0..DEPARTURE_COUNT).map(|i| Id(i as u8))
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A set of departures, by ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct DepartureSet(u128);

const _: () = assert!(DEPARTURE_COUNT <= 128, "DepartureSet holds 128 rows");

impl DepartureSet {
    /// The empty set.
    pub const EMPTY: DepartureSet = DepartureSet(0);

    /// The set with these IDs.
    pub fn of(ids: &[Id]) -> DepartureSet {
        let mut s = DepartureSet::EMPTY;
        for &id in ids {
            s.insert(id);
        }
        s
    }

    /// Adds an ID.
    pub fn insert(&mut self, id: Id) {
        self.0 |= 1 << id.0;
    }

    /// Removes an ID.
    pub fn remove(&mut self, id: Id) {
        self.0 &= !(1 << id.0);
    }

    /// Whether it holds `id`.
    pub const fn contains(self, id: Id) -> bool {
        self.0 & (1 << id.0) != 0
    }

    /// Whether it is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// How many IDs it holds.
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// Whether every ID of `self` is in `other`.
    pub const fn is_subset(self, other: DepartureSet) -> bool {
        self.0 & !other.0 == 0
    }

    /// The IDs, in registry order.
    pub fn iter(self) -> impl Iterator<Item = Id> {
        Id::all().filter(move |&id| self.contains(id))
    }
}

impl fmt::Display for DepartureSet {
    /// The IDs, separated by ", "; "none" when empty.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        for (i, id) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(id.name())?;
        }
        Ok(())
    }
}

/// The ID with this text. For tests and for tables written by hand;
/// panics on an unknown name, by design. Text from outside (a file, the
/// network, a user) goes through [`Id::from_name`], which does not.
pub fn id(name: &str) -> Id {
    match Id::from_name(name) {
        Some(id) => id,
        None => panic!("no departure named {name}"),
    }
}

// --- The data -----------------------------------------------------------

const fn cl(
    standard: Standard,
    document: &'static str,
    clause: &'static str,
    strength: Strength,
) -> Clause {
    Clause {
        standard,
        document,
        clause,
        row: None,
        strength,
    }
}

const fn row(
    standard: Standard,
    document: &'static str,
    clause: &'static str,
    row: &'static str,
    strength: Strength,
) -> Clause {
    Clause {
        standard,
        document,
        clause,
        row: Some(row),
        strength,
    }
}

use Standard as St;
use Strength::{Definition, May, Shall, Should, Unrated};

const AES67: &str = "AES67-2023";
const PTP: &str = "IEEE 1588-2019";
const ST2059: &str = "ST 2059-2:2021";
const ST2110_10: &str = "ST 2110-10:2022";
const ST2110_31: &str = "ST 2110-31:2022";
const RFC2974: &str = "RFC 2974";
const IS04: &str = "AMWA IS-04 v1.3";
const IS05: &str = "AMWA IS-05 v1.1, v1.2";
const IS08: &str = "AMWA IS-08 v1.0";
const IS09: &str = "AMWA IS-09 v1.0";
const MS05: &str = "AMWA MS-05-02 v1.0";
const BCP008_1: &str = "AMWA BCP-008-01 v1.0";
const BCP008_2: &str = "AMWA BCP-008-02 v1.0";
const AES70_1: &str = "AES70-1-2024";
const AES70_2: &str = "AES70-2-2024";
const AES70_3: &str = "AES70-3-2024";

const STREAM: Products = Products::STREAM;
const CLOCK: Products = Products::CLOCK;
const CONTROL: Products = Products::CONTROL;
const ROUTE: Products = Products::ROUTE;
const PHONE: Products = Products::PHONE;
const NONE: Products = Products::NONE;

// One argument per column of the design's tables.
#[allow(clippy::too_many_arguments)]
const fn d(
    id: &'static str,
    was: &'static str,
    kind: Kind,
    products: Products,
    clauses: &'static [Clause],
    ours: &'static str,
    theirs: &'static str,
    why: &'static str,
    switch: Option<&'static str>,
) -> Departure {
    Departure {
        id,
        was,
        kind,
        clauses,
        ours,
        theirs,
        why,
        products,
        default_on: NONE,
        switch,
        strict_ok: false,
        retired: &[],
        note: None,
    }
}

const fn noted(mut row: Departure, note: &'static str) -> Departure {
    row.note = Some(note);
    row
}

/// Phase 2: Anyway Stream alone, from its next release after 0.1.0-beta.7.
/// Route follows when it pins that release, Clock when it renders its own
/// identity: each is added here then.
const STREAM_PHASE_2: &[(Product, &str)] = &[(Product::Stream, "0.1.0-beta.8")];

/// The same where Anyway Route has it too, from 0.1.0-beta.4: it runs
/// Stream's PTP service, there of 0.1.0-beta.9 or later.
const STREAM_PHASE_2_AND_ROUTE: &[(Product, &str)] = &[
    (Product::Stream, "0.1.0-beta.8"),
    (Product::Route, "0.1.0-beta.4"),
];

const fn retired_in_route_too(mut row: Departure) -> Departure {
    row.retired = STREAM_PHASE_2_AND_ROUTE;
    row
}

const fn retired(mut row: Departure) -> Departure {
    row.retired = STREAM_PHASE_2;
    row
}

const fn strict_ok(mut row: Departure) -> Departure {
    row.strict_ok = true;
    row
}

const fn default_on(mut row: Departure, products: Products) -> Departure {
    row.default_on = products;
    row
}

/// Anyway Stream alone, from the release after 0.1.0-beta.10.
const STREAM_GAPS: &[(Product, &str)] = &[(Product::Stream, "0.1.0-beta.11")];

/// The rows of NMOS channel mapping and status monitoring.
const NMOS_NEXT: &str = "From the Anyway Route release that has IS-08 and IS-12";

/// How many rows the registry has.
pub const DEPARTURE_COUNT: usize = DEPARTURES.len();

/// The registry. Design 2.2: 41 D, 9 O and 2 X rows against the current
/// editions (the 52 departures), 5 E rows, 19 G rows, and the S rows that
/// have IDs.
pub const DEPARTURES: &[Departure] = &[
    // --- On by default (D): 41 ---
    d(
        "aes67.priority1",
        "S1, K2",
        Kind::D,
        STREAM.with(CLOCK).with(ROUTE),
        &[cl(St::Aes67, AES67, "A.2.2", Shall)],
        "priority1 250: Stream when serving by quality; Clock with an XO",
        "priority1 128",
        "A computer or an XO gives way to a better grandmaster without set-up",
        Some("--conformance, --priority1; Clock: priority1 ="),
    ),
    d(
        "aes67.announce-interval",
        "S2, K1",
        Kind::D,
        STREAM.with(CLOCK).with(ROUTE),
        &[cl(St::Aes67, AES67, "A.2.2", Shall)],
        "logAnnounceInterval 0 (1/s)",
        "logAnnounceInterval 1",
        "A faster change-over when a leader goes",
        Some(
            "--conformance (with aes67.priority1 and aes67.announce-timeout); Clock: timing = \"aes67\"",
        ),
    ),
    d(
        "aes67.delay-req-interval",
        "K1",
        Kind::D,
        CLOCK,
        &[cl(St::Aes67, AES67, "A.2.2", Shall)],
        "logMinDelayReqInterval -3 (8/s)",
        "logMinDelayReqInterval 0",
        "A tighter delay figure",
        Some("Clock: timing = \"aes67\""),
    ),
    d(
        "aes67.announce-timeout",
        "S3",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Aes67, AES67, "A.2.2", Shall)],
        "announceReceiptTimeout 4, with a 6 s floor",
        "announceReceiptTimeout 3",
        "No false loss on lossy links",
        Some("--conformance (with aes67.priority1 and aes67.announce-interval)"),
    ),
    d(
        "ptp.foreign-window-floor",
        "S4",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Ptp, PTP, "9.3.2.4.5", Shall)],
        "a 4 s floor on the foreign-leader window",
        "four announce intervals",
        "Slow leaders qualify the same way as fast ones",
        Some("--conformance"),
    ),
    d(
        "ptp.follow-then-take-over",
        "S5",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Ptp, PTP, "9.3.3", Shall)],
        "a better clock follows the current leader, then takes over",
        "the state decision applies at once",
        "No time step when a clock joins",
        Some("--conformance (each election row on its own)"),
    ),
    d(
        "ptp.serve-hold",
        "S6",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Ptp, PTP, "9.2.6.12", Shall)],
        "after a better leader goes, waits four of its largest recent Announce gaps \
         (each at most 16 s; 6 s at least; 48 s while fewer than two are known) before serving",
        "serves when the receipt timeout expires",
        "No two leaders when a lost leader comes back",
        Some("--conformance (each election row on its own)"),
    ),
    d(
        "ptp.two-worse-announces",
        "S7",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Ptp, PTP, "9.3.3", Shall)],
        "takes over at the second worse Announce",
        "takes over at the first",
        "One bad Announce cannot move the network (ER 1009 5.11)",
        Some("--conformance (each election row on its own)"),
    ),
    retired_in_route_too(noted(
        d(
            "ptp.clock-identity",
            "S9, K6",
            Kind::D,
            STREAM.with(CLOCK).with(ROUTE),
            &[
                cl(St::Ptp, PTP, "7.5.2.2.1", Shall),
                cl(St::Ptp, PTP, "7.5.2.2.2.2", Shall),
            ],
            "the 2008 EUI-64 form from the MAC (FF-FE in the middle); random with no MAC; \
             on Clock, ptp4l's own",
            "an NUI-48 plus two octets, or an NUI-64; the first three octets an OUI or a CID",
            "The old form; the local-plan identity (the identity module) replaces it",
            None,
        ),
        "Retired in Stream's phase 2: the local-plan identity applies in every mode \
         there (owner, 2026-12-22, Q4), and in Route with it from 0.1.0-beta.4. Clock has \
         the old form until it takes it up; --clock-id gives one by hand, and nothing gives the standard form by \
         itself",
    )),
    d(
        "ptp.manufacturer-identity",
        "S11",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Ptp, PTP, "8.2.5.2", Shall)],
        "manufacturerIdentity 00-00-00",
        "an OUI or a CID the manufacturer owns",
        "None is owned, and an Administrator CID is not owned (IEEE 802-2024 8.4.4.1)",
        None,
    ),
    // Retired in Stream's phase 2: 2019's in PTP 2.1, 2008's in 2.0.
    retired_in_route_too(d(
        "ptp.profile-identifier",
        "S11a",
        Kind::D,
        STREAM.with(ROUTE),
        &[
            cl(St::Ptp, PTP, "I.3.1", Shall),
            cl(St::Ptp, PTP, "I.4.1", Shall),
        ],
        "reports the default profiles' identifiers of IEEE 1588-2008 (J.3.1, J.4.1) in \
         CLOCK_DESCRIPTION",
        "the 1588-2019 identifiers of I.3.1 and I.4.1",
        "Not changed yet: fixed with the identifiers in phase 2",
        None,
    )),
    d(
        "aes67.sync-fallback",
        "S13",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Aes67, AES67, "4.0", Shall)],
        "falls back to stream timing after 15 s without a lock",
        "time from PTP",
        "Keeps playing",
        Some("--sync-failure"),
    ),
    d(
        "aes67.domain-mismatch",
        "S14",
        Kind::D,
        STREAM.with(ROUTE),
        &[row(St::Aes67, AES67, "8.2", "8.2-4", Should)],
        "a receiver joins the stream's PTP domain",
        "does not connect",
        "Works with no set-up",
        None,
    ),
    d(
        "aes67.rtcp",
        "S17",
        Kind::D,
        STREAM.with(ROUTE),
        &[row(St::Aes67, AES67, "6.3", "6.3-11/12", Should)],
        "RTCP on unicast streams only, none on multicast ones",
        "RTCP per RFC 3550 clause 6 on every stream",
        "On multicast every receiver would report to the whole group; a device that runs many streams pays for it, and nothing here needs it",
        None,
    ),
    d(
        "aes67.unicast-keepalive",
        "S17",
        Kind::D,
        STREAM,
        &[row(St::Aes67, AES67, "6.3", "6.3-13", Should)],
        "a unicast send whose receiver never gave a sign of life goes on, with a standing warning; so does one to a machine that is there but never says that a port is closed, also under strict",
        "stops within 60 s",
        "A firewall that drops every answer looks the same as a device that is not there, and a right receiver must not go silent",
        Some("--conformance"),
    ),
    d(
        "aes67.late-burst",
        "S29",
        Kind::D,
        STREAM.with(ROUTE),
        &[
            row(St::Aes67, AES67, "7.5", "7.5-5", Shall),
            cl(St::St2110_31, ST2110_31, "5.6", Shall),
        ],
        "a sender woken late sends every packet that is due, up to 100 ms late",
        "a packet later than 17 packet times, or 17 ms if less, is skipped",
        "A receiver whose buffer is deep enough loses nothing; a skip is a gap for every one",
        Some("--conformance"),
    ),
    d(
        "st2110-10.tsmode",
        "S16",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::St2110_10, ST2110_10, "8.7", Should)],
        "TSMODE and TSDELAY not written",
        "written",
        "Older readers",
        Some("--timestamp-mode"),
    ),
    d(
        "st2110-10.ipv4-only",
        "S19",
        Kind::D,
        Products::ALL,
        &[cl(St::St2110_10, ST2110_10, "6.1", Should)],
        "IPv4 only",
        "IPv6 too",
        "Not built",
        None,
    ),
    d(
        "sap.interval",
        "S15",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Sap, RFC2974, "3.1", Should)],
        "1, 2, 4, 8, 16 s, then every 30 s",
        "from the bandwidth, at least 300 s",
        "As AES67 devices do",
        None,
    ),
    noted(
        d(
            "sap.hold-cap",
            "S15",
            Kind::D,
            STREAM.with(ROUTE),
            &[cl(St::Sap, RFC2974, "4", Unrated)],
            "a session is held at most one hour",
            "ten announcement intervals or one hour, whichever is greater",
            "Sessions that have gone drop off",
            None,
        ),
        "The design cited RFC 2974 3.2, which does not exist; the implicit timeout is in \
         clause 4 (read 2026-12-22)",
    ),
    noted(
        d(
            "sap.ttl",
            "S15",
            Kind::D,
            STREAM.with(ROUTE),
            &[cl(St::Sap, RFC2974, "3", Should)],
            "announcements sent with the stream's TTL",
            "TTL 255",
            "The SAP scope matches the stream's",
            None,
        ),
        "Clause confirmed 2026-12-22: RFC 2974 clause 3",
    ),
    d(
        "mdns.conflict-hold",
        "S18",
        Kind::D,
        STREAM.with(CONTROL).with(ROUTE).with(PHONE),
        &[cl(St::Mdns, "RFC 6762", "9", Unrated)],
        "keeps the held name while it checks a conflict",
        "the conflict handling of clause 9",
        "No rename on a glitch",
        None,
    ),
    d(
        "st2059-2.sm-tlv-off",
        "K3",
        Kind::D,
        CLOCK,
        &[cl(St::St2059_2, ST2059, "6.12", Shall)],
        "the SM TLV is not sent",
        "the SM TLV is sent",
        "linuxptp followers answer each one with a multicast error",
        Some("Clock: [st2059] sm_tlv"),
    ),
    d(
        "ptp.management-filtered",
        "K5",
        Kind::D,
        CLOCK,
        &[cl(St::Aes67, AES67, "A.2.3", Shall)],
        "the firewall drops PTP management except from PTP_MANAGERS",
        "management reachable",
        "ER 1009 hardening",
        Some("Clock: the PTP_MANAGERS list"),
    ),
    noted(
        d(
            "aes70.lock-managers",
            "C1",
            Kind::D,
            CONTROL.with(ROUTE),
            &[
                row(St::Aes70, AES70_2, "B.3.1", "M5", Unrated),
                cl(St::Aes70, AES70_1, "26 (rule 10)", Shall),
            ],
            "the device manager, subscription manager and root are not lockable",
            "lockable; locking the device manager locks the device",
            "One controller cannot lock the whole device",
            Some("FaceOptions::lock_everything"),
        ),
        "Whether AES70-2-2024 B.3.1 reaches these objects is UNVERIFIED; AES70-1-2024 \
         clause 26 rule 10 (read 2026-12-22) covers the device manager",
    ),
    noted(
        d(
            "ptp.sync-required",
            "(none)",
            Kind::D,
            STREAM.with(ROUTE),
            &[
                cl(St::Ptp, PTP, "9.3.2.3", Shall),
                cl(St::Ptp, PTP, "9.3.3", Shall),
            ],
            "a better leader that has qualified is followed at its first Sync, not before; one that announces and sends no Sync is left out for 10 to 60 s while another is known",
            "every qualified leader is weighed, and the state decision applies at once",
            "A leader with no Syncs gives no time, and the lock on the one before is kept",
            Some("--conformance"),
        ),
        "Off under strict in Stream from 0.1.0-beta.10",
    ),
    noted(
        d(
            "ptp.records-kept",
            "(none)",
            Kind::D,
            STREAM.with(ROUTE),
            &[
                cl(St::Ptp, PTP, "9.3.2.3", Shall),
                cl(St::Ptp, PTP, "9.5.3", Shall),
            ],
            "leaders weighed and not chosen are remembered, 16 at most and for 64 s; when the leader is lost the best of them is followed, and a new one takes the place of the oldest not yet qualified",
            "the records not chosen are deleted, and an Announce from a new leader is discarded when the list is full",
            "The next best leader is followed with no wait, and a flood of names does not fill the list for good",
            Some("--conformance"),
        ),
        "Off under strict in Stream from 0.1.0-beta.11",
    ),
    noted(
        d(
            "ptp.stated-interval",
            "(none)",
            Kind::D,
            STREAM.with(ROUTE),
            &[
                cl(St::Ptp, PTP, "I.3.3", Shall),
                cl(St::Ptp, PTP, "I.4.3", Shall),
                cl(St::Ptp, PTP, "9.2.6.12", Shall),
            ],
            "the receipt timeout and the foreign-leader window are counted in the interval the leader states: the option of 17.8, always on",
            "the clock's own logAnnounceInterval, and the option off until asked for",
            "A leader at another rate is neither dropped early nor kept late",
            Some("--conformance"),
        ),
        "Off under strict in Stream from 0.1.0-beta.11",
    ),
    noted(
        d(
            "ptp.listen-floor",
            "(none)",
            Kind::D,
            STREAM.with(ROUTE),
            &[cl(St::Ptp, PTP, "9.2.6.12", Shall)],
            "a clock that starts listens for 6 s at least before it serves",
            "it serves when its receipt timeout expires",
            "One lost Announce is not enough to serve beside a real leader",
            Some("--conformance"),
        ),
        "Off under strict in Stream from 0.1.0-beta.11",
    ),
    noted(
        d(
            "ptp.first-delay-req",
            "(none)",
            Kind::D,
            STREAM.with(ROUTE),
            &[cl(St::Ptp, PTP, "9.5.11.2", Shall)],
            "a Delay_Req every second until a first path delay is held, also to a leader that allows fewer",
            "no more often, on average, than the leader allows",
            "A lost first answer does not hold the lock up, for 32 s at the slowest",
            Some("--conformance"),
        ),
        "Off under strict in Stream from 0.1.0-beta.11",
    ),
    Departure {
        retired: &[
            (Product::Stream, "0.1.0-beta.10"),
            (Product::Route, "0.1.0-beta.4"),
        ],
        ..d(
            "ptp.follower-priority",
            "(none)",
            Kind::D,
            STREAM.with(ROUTE),
            &[
                cl(St::Ptp, PTP, "I.3.2", Shall),
                cl(St::St2059_2, ST2059, "6.5.2", Shall),
                cl(St::Aes67, AES67, "A.2.2", Shall),
            ],
            "a clock that only follows reports priority1 and priority2 255",
            "128 unless set",
            "The value of a clock of last resort; it weighs nothing while the clock does not serve",
            None,
        )
    },
    d(
        "ptp.management-read-only",
        "(none)",
        Kind::D,
        STREAM.with(ROUTE),
        &[cl(St::Ptp, PTP, "8.1.4.4", Shall)],
        "management messages read the data sets and set none of them",
        "what can be configured can be written",
        "ER 1009 5.14 and 5.15: no host on the network changes a clock over PTP",
        None,
    ),
    noted(
        d(
            "st2110-10.fragments",
            "(none)",
            Kind::D,
            STREAM.with(ROUTE),
            &[cl(St::St2110_10, ST2110_10, "6.3", Shall)],
            "a stream whose packets are larger than its interface takes (a VPN's 1,420 bytes, say) is sent in fragments, with a warning",
            "no fragment leaves a sender",
            "Many receivers put fragments together, and such a stream plays today",
            Some("--conformance"),
        ),
        "Refused under strict in Stream from 0.1.0-beta.11; before that it was sent with no warning",
    ),
    d(
        "nmos.no-reapply",
        "(none)",
        Kind::D,
        ROUTE,
        &[row(St::Nmos, IS05, "Behaviour", "5-BE-b", Shall)],
        "an activation that changes nothing starts the stream again, bounded: one in 30 s at most, and while it plays only the first of a run less than 30 s apart; one held back is answered 200 too",
        "every activation applies the settings again",
        "A controller that repeats itself does not keep a stream down",
        None,
    ),
    d(
        "nmos.sends-left-out",
        "(none)",
        Kind::D,
        ROUTE,
        &[row(St::Nmos, IS04, "Data Model", "4-DM-b", Shall)],
        "a send to a unicast address, or of an encoding other than L16 and L24, is not in the Node API",
        "every Source and Flow is advertised",
        "The Senders are multicast RTP, and their Flows raw audio of a stated bit depth",
        None,
    ),
    d(
        "nmos.dns-registry-first",
        "(none)",
        Kind::D,
        CONTROL,
        &[
            row(St::Nmos, IS04, "Discovery", "4-UM-d", Should),
            row(St::Nmos, IS04, "Discovery", "4-UM-e", Should),
        ],
        "registries that the DNS server names come before those found by multicast, whatever their priority; and multicast is browsed too while none that it names responds or can be used",
        "all that were found in one order of priority, and no multicast browse once there was a unicast response, whether what it names responds or not",
        "Anyone in the room can announce a registry of priority 0 by multicast, and nobody there may take the site's own away",
        Some("--conformance"),
    ),
    noted(
        d(
            "nmos.cors-listed",
            "(none)",
            Kind::D,
            ROUTE,
            &[
                row(St::Nmos, IS04, "APIs", "4-API-d", Shall),
                row(St::Nmos, IS04, "APIs", "4-API-f", Shall),
                row(St::Nmos, IS05, "APIs", "5-API-d", Shall),
                row(St::Nmos, IS08, "APIs", "8-API-d", Shall),
            ],
            "a web page is answered, with CORS headers, only if its origin is listed; any other gets 403",
            "every answer has CORS headers, for any page",
            "With no authorization (IS-10), a page allowed in can change the node: with '*', any web \
             page open in a browser that reaches the node may start, stop and re-route its streams",
            Some("--nmos-allow-origin '*'"),
        ),
        "Strict never opens the node to every page by itself: under it Route is to keep the safe \
         default and report this row as residual, unless the operator gives the flag. Route \
         does not read the conformance setting yet, and resolve() does not list a row that has a \
         switch as residual: Route has to add it",
    ),
    noted(
        d(
            "nmos.map-sends-routed",
            "(none)",
            Kind::D,
            ROUTE,
            &[row(St::Nmos, IS08, "Behaviour", "8-BE-a", Should)],
            "each channel of a new send carries one of the card's inputs, always; a map that asks for \
             none there is answered 400",
            "the channels of a new Output are not routed",
            "A send is made of the inputs a person or controller picks, 1 to 8 of them; the patch has no \
             empty channel, and one would change the patch file, AES70 and the page",
            None,
        ),
        NMOS_NEXT,
    ),
    noted(
        d(
            "nmos.map-answered-early",
            "(none)",
            Kind::D,
            ROUTE,
            &[row(St::Nmos, IS08, "Behaviour", "8-BE-b", Should)],
            "an immediate change of the channel map is answered once it is taken and saved; the sound \
             follows, and activation_time is when it was taken",
            "it is answered once it is applied to the audio, and activation_time is when that was",
            "A 200 says that the change is saved, not that it is heard yet: the sound may have to wait \
             for a stream to be joined",
            None,
        ),
        NMOS_NEXT,
    ),
    noted(
        d(
            "nmos.monitor-new-start",
            "(none)",
            Kind::D,
            ROUTE,
            &[
                row(St::Nmos, BCP008_1, "Overview", "8-01-a", Shall),
                row(St::Nmos, BCP008_1, "Overview", "8-01-b", Shall),
                row(St::Nmos, BCP008_1, "Overview", "8-01-c", Shall),
                row(St::Nmos, BCP008_2, "Overview", "8-02-a", Shall),
                row(St::Nmos, BCP008_2, "Overview", "8-02-b", Shall),
                row(St::Nmos, BCP008_2, "Overview", "8-02-c", Shall),
            ],
            "while it is on, or off for less than a second, an activation that changes nothing, or \
             that comes with no packet received or sent since the last, reads healthy anew once in \
             30 s at most; between, what is true stays shown and nothing is reset",
            "every activation reads healthy for the reporting delay, and resets counters and messages",
            "A controller that repeats itself every few seconds would show a dead stream as healthy for \
             good, and nobody watching would learn that there is no sound",
            None,
        ),
        NMOS_NEXT,
    ),
    noted(
        d(
            "nmos.monitor-not-measured",
            "(none)",
            Kind::D,
            ROUTE,
            &[
                row(St::Nmos, BCP008_1, "Overview", "8-01-d", Shall),
                row(St::Nmos, BCP008_1, "Overview", "8-01-e", Shall),
                row(St::Nmos, BCP008_1, "Overview", "8-01-f", Shall),
                row(St::Nmos, BCP008_1, "Overview", "8-01-g", Shall),
                row(St::Nmos, BCP008_2, "Overview", "8-02-d", Shall),
                row(St::Nmos, BCP008_2, "Overview", "8-02-e", Shall),
                row(St::Nmos, BCP008_2, "Overview", "8-02-f", Shall),
                row(St::Nmos, BCP008_2, "Overview", "8-02-g", Shall),
            ],
            "a status that cannot be told reads partially healthy (for the link: some down), with a \
             message that starts \"Not measured:\"",
            "those values stand for something seen, and there is none for \"not known\", but that a \
             Sender whose essence cannot be checked reads healthy if it has essence to send",
            "Healthy would be a claim nobody checked; the message says what it is",
            None,
        ),
        "From the Anyway Route release that has IS-12. The link is read on Linux; on macOS and \
         Windows only from packets that come in, or an address that has gone",
    ),
    // --- Opt-in (O): 9 ---
    d(
        "ptp.management-off",
        "S20",
        Kind::O,
        STREAM,
        &[
            cl(St::Aes67, AES67, "A.2.3", Shall),
            cl(St::St2059_2, ST2059, "6.3", Shall),
        ],
        "no management answers",
        "the management mechanism answers",
        "For a network that wants no remote PTP management",
        Some("--ptp-management off"),
    ),
    noted(
        d(
            "ptp.step-guard",
            "S21, R7",
            Kind::O,
            STREAM.with(ROUTE),
            &[cl(St::Ptp, PTP, "11.2", Unrated)],
            "refuses a time step larger than the limit",
            "follows the leader's time",
            "ER 1009 hardening against a false leader",
            Some("--ptp-max-step"),
        ),
        "The clause is our reading (following the leader's offset); to confirm",
    ),
    d(
        "ptp.leader-allow-list",
        "S21",
        Kind::O,
        STREAM.with(ROUTE),
        &[
            cl(St::Ptp, PTP, "9.3", Shall),
            cl(St::Ptp, PTP, "17.5", May),
        ],
        "follows only listed grandmasters",
        "follows the leader the BMCA picks",
        "An operator's list. The standard's own option, the acceptable time transmitter table (17.5), \
         filters by the sending port, not by grandmaster identity, so this is not it: \
         refused under strict",
        Some("PtpConfig::allowed_grandmasters"),
    ),
    d(
        "st2110-10.no-traceable",
        "S22",
        Kind::O,
        STREAM,
        &[cl(St::St2110_10, ST2110_10, "8.2", Unrated)],
        "the grandmaster named, with no traceable line",
        "the traceable form",
        "For receivers that check the grandmaster",
        Some("--name-grandmaster"),
    ),
    noted(
        strict_ok(d(
            "aes67.delay-mechanism-p2p",
            "S24",
            Kind::O,
            STREAM,
            &[cl(St::Aes67, AES67, "A.2.3", Should)],
            "the peer delay mechanism under the media profile",
            "delay request-response by default; peer delay recommended too",
            "For networks of peer-to-peer transparent clocks",
            Some("--ptp-delay-mechanism p2p"),
        )),
        "A.2.3 re-read 2026-12-22: peer delay is the option the clause expects, so strict \
         allows the flag and declares it",
    ),
    d(
        "aes70.lock-silence-off",
        "C5",
        Kind::O,
        CONTROL,
        &[cl(St::Aes70, AES70_1, "26 (rule 9)", Shall)],
        "a silent controller's locks are never released",
        "the device removes a lost controller's locks",
        "A library choice; the default releases them after 5 min",
        Some("Limits::lock_silence_ms = None"),
    ),
    d(
        "aes70.roles-not-unique",
        "C6",
        Kind::O,
        CONTROL,
        &[cl(St::Aes70, AES70_1, "8.3.1", Should)],
        "duplicate roles in a block",
        "unique roles",
        "For tests",
        Some("Limits::unique_roles = false"),
    ),
    d(
        "aes70.lightweight-off",
        "C7",
        Kind::O,
        CONTROL,
        &[cl(St::Aes70, AES70_3, "6.1", Unrated)],
        "no lightweight notifications",
        "lightweight notifications offered",
        "A library choice for a server that cannot afford them",
        Some("ServerBuilder::lightweight(false)"),
    ),
    default_on(
        d(
            "aes70.private-listener",
            "C8, R2",
            Kind::O,
            CONTROL.with(ROUTE),
            &[cl(St::Aes70, AES70_3, "8.4.3.4.1", Unrated)],
            "a listener outside the port rules, not announced; on by default in Route \
             (the page on 8080)",
            "listeners on the port rules, announced",
            "The page's own connection",
            Some("WebOptions::private()"),
        ),
        ROUTE,
    ),
    // --- Outside any claim (X): 2 ---
    default_on(
        d(
            "aes67.no-ptp",
            "S26, R6",
            Kind::X,
            STREAM.with(ROUTE).with(PHONE),
            &[cl(St::Aes67, AES67, "4.0", Shall)],
            "no PTP: ts-refclk:local, stream timing, the device's own clock",
            "time from PTP",
            "Plays where there is no PTP; the phone never runs PTP",
            Some(
                "--stream-clock, --free-run; Route: --ptp never, --send-own-clock; the phone always",
            ),
        ),
        PHONE,
    ),
    d(
        "ptp.sys-no-management",
        "S27",
        Kind::X,
        STREAM,
        &[
            cl(St::Aes67, AES67, "A.2.3", Shall),
            cl(St::St2059_2, ST2059, "6.3", Shall),
        ],
        "`anyway ptp sys` follows only, with no management answers",
        "management answers",
        "A follower for the system clock only",
        Some("anyway ptp sys"),
    ),
    // --- Older editions only (E): 5 ---
    noted(
        d(
            "ptp-2008.transport-specific",
            "S10",
            Kind::E,
            STREAM,
            &[cl(St::Ptp2008, "IEEE 1588-2008", "D.4", Unrated)],
            "a message with transportSpecific bit 0 set is dropped",
            "the bit is read as Annex D gives it (1588-2019: the C.4.2 option)",
            "Not built",
            None,
        ),
        "The design wrote this ID as ptp2008.transport-specific; renamed so that its \
         prefix is the override key ptp-2008",
    ),
    d(
        "aes67-2018.ptp-version",
        "S12",
        Kind::E,
        STREAM,
        &[cl(St::Aes67_2018, "AES67-2018", "4.0", Shall)],
        "PTP version 2.1 sent",
        "IEEE 1588-2008 only",
        "The 1588-2019 basis (owner, 2026-12-22)",
        Some("--ptp-minor-version 0"),
    ),
    d(
        "aes70-2018.media-transport-network",
        "C9",
        Kind::E,
        CONTROL,
        &[cl(St::Aes70_2018, "AES70-2-2018", "B.3.5", Unrated)],
        "OcaMediaTransportNetwork not served",
        "served",
        "Not built",
        None,
    ),
    noted(
        d(
            "aes70-2018.control-network-layout",
            "C10",
            Kind::E,
            CONTROL,
            &[cl(St::Aes70_2018, "AES70-1-2018", "7.3.1", Unrated)],
            "the control network descriptor as two blobs, as OCA Micro lays it out",
            "the model's one blob",
            "Matches the controllers seen so far",
            None,
        ),
        "The clause is to confirm; unverified against a controller",
    ),
    d(
        "aes70-2018.control-network-empty",
        "R3",
        Kind::E,
        ROUTE,
        &[cl(St::Aes70_2018, "AES70-1-2018", "7.3.1", Unrated)],
        "the default Host::control_network: port 0, no interface",
        "the device's control network",
        "Not built. AES70-2024 deprecates OcaControlNetwork (AES70-1-2024 Annex H.4), so \
         the row is against the 2018 edition only",
        None,
    ),
    // --- Shortfalls (G): 19, one of them retired for Stream ---
    retired(d(
        "aes67.leader-ranges",
        "S8",
        Kind::G,
        STREAM.with(ROUTE),
        &[cl(St::Aes67, AES67, "A.2.2", Shall)],
        "interval ranges are fixed when serving under the AES67 profiles",
        "the configurable ranges",
        "Built in phase 2: the --ptp-*-interval flags take the A.2.2 ranges",
        None,
    )),
    d(
        "ptp.port-states",
        "A2",
        Kind::G,
        STREAM.with(ROUTE),
        &[row(St::Ptp, PTP, "9.2.5", "A2", Unrated)],
        "no FAULTY and no DISABLED state: a port whose network is gone sends nothing and tries again; no PASSIVE state, which only a clock of class 1 to 127 needs (figure 33): no command makes one, and a program that uses the library can",
        "the full state machine",
        "Not built",
        None,
    ),
    noted(
        d(
            "ptp.time-source",
            "A27, A29",
            Kind::G,
            STREAM.with(ROUTE),
            &[
                row(St::Ptp, PTP, "7.6.2.8", "A27", Unrated),
                row(St::Ptp, PTP, "8.2.4.3", "A29", Unrated),
            ],
            "timeSource 0xA0 unless the program using the library says otherwise, also when \
         NTP keeps the clock; currentUtcOffsetValid asks that NTP keeps it and, since phase \
         2, that the offset is known",
            "taken from the real source",
            "Not built",
            None,
        ),
        "Stream takes the system's time once, at the start, and no time service keeps it from then on, so NTP would be wrong; that a clock set so is INTERNAL_OSCILLATOR is our own reading of 1588-2019 Table 6",
    ),
    d(
        "aes67.p2p-profile",
        "K4",
        Kind::G,
        CLOCK,
        &[
            cl(St::Aes67, AES67, "4.0", Shall),
            cl(St::Ptp, PTP, "I.4", Unrated),
        ],
        "ptp4l is rendered end-to-end only",
        "the peer-to-peer default profile too",
        "Not built",
        None,
    ),
    d(
        "aes67.gmid-eui64",
        "(none)",
        Kind::G,
        STREAM.with(CLOCK).with(ROUTE),
        &[
            cl(St::Aes67, AES67, "3.19", Definition),
            cl(St::Aes67, AES67, "3.20", Definition),
        ],
        "the grandmaster ID is an ELI-48 plus two octets, not an EUI-64, from the release that \
         retires ptp.clock-identity for the product",
        "the grandmaster ID defined as an EUI-64",
        "AES67-2023 4.0 lets the 1588-2019 basis stand",
        None,
    ),
    d(
        "aes70.exception-events",
        "R26, M27",
        Kind::G,
        CONTROL,
        &[
            row(St::Aes70, AES70_3, "6.2.4.6", "R26", Unrated),
            row(St::Aes70, AES70_3, "", "M27", Unrated),
        ],
        "no exception notification",
        "an exception notification before a subscription ends",
        "Not built",
        None,
    ),
    d(
        "aes70.no-listener",
        "R74",
        Kind::G,
        CONTROL,
        &[row(St::Aes70, AES70_3, "", "R74", Unrated)],
        "a server with no listener is allowed",
        "a listener",
        "Not built",
        None,
    ),
    d(
        "aes70.client-version",
        "(none)",
        Kind::G,
        CONTROL.with(PHONE),
        &[row(St::Aes70, AES70_3, "", "C7", Unrated)],
        "the client does not read GetOcaVersion or ClassVersion",
        "read",
        "Not built",
        None,
    ),
    d(
        "nmos.bcp-003-01",
        "R4",
        Kind::G,
        ROUTE,
        &[cl(St::Nmos, "AMWA BCP-003-01", "(whole)", Unrated)],
        "no TLS",
        "TLS",
        "Not built (F4 secure control)",
        None,
    ),
    d(
        "nmos.is-10",
        "R4",
        Kind::G,
        ROUTE,
        &[cl(St::Nmos, "AMWA IS-10", "(whole)", Unrated)],
        "no authorization",
        "authorization",
        "Not built (F4 secure control)",
        None,
    ),
    noted(
        d(
            "stream.card-profile",
            "S28",
            Kind::G,
            STREAM,
            &[
                cl(St::Aes67, AES67, "A.2.2", Shall),
                cl(St::St2059_2, ST2059, "6.5", Unrated),
            ],
            "`card` refuses --aes67-defaults and ST 2059-2",
            "the strict profile offered",
            "Not built",
            None,
        ),
        "Its prefix is the product, as the design names it: no single clause is departed from",
    ),
    Departure {
        retired: STREAM_GAPS,
        ..noted(
            d(
                "ptp.leap-flags",
                "(none)",
                Kind::G,
                STREAM.with(ROUTE),
                &[cl(St::Ptp, PTP, "9.4", Shall)],
                "on its own time a clock says leap59 and leap61 FALSE; a leap second the system's time \
         service knows of is not read",
                "a leap second that is known is announced ahead",
                "Not built",
                None,
            ),
            "Stream from 0.1.0-beta.10 announces the leap second of a leader it has lost while it \
         carries that leader's time on; before, none in any case",
        )
    },
    Departure {
        retired: STREAM_GAPS,
        ..d(
            "ptp.priority2-fixed",
            "(none)",
            Kind::G,
            STREAM.with(ROUTE),
            &[cl(St::Ptp, PTP, "7.6.2.4", Shall)],
            "priority2 is 128 when serving, and cannot be set",
            "any value from 0 to 255",
            "Not built",
            None,
        )
    },
    Departure {
        retired: STREAM_GAPS,
        ..d(
            "st2059-2.fixed-values",
            "(none)",
            Kind::G,
            STREAM,
            &[cl(St::St2059_2, ST2059, "6.5.2", Shall)],
            "logAnnounceInterval, logSyncInterval, priority1 and priority2 cannot be set under the profile",
            "each can be set within its range",
            "Not built: the flags are refused, as this clock only follows there",
            None,
        )
    },
    Departure {
        retired: STREAM_GAPS,
        ..noted(
            d(
                "st2059-2.pdelay-interval",
                "(none)",
                Kind::G,
                STREAM,
                &[cl(St::St2059_2, ST2059, "6.5.2", Shall)],
                "with peer delay, a Pdelay_Req every second unless set, and no faster",
                "at the Sync interval unless set, up to 32 times slower",
                "Not built",
                None,
            ),
            "Peer delay is itself an option under the profile (6.4)",
        )
    },
    Departure {
        retired: &[(Product::Route, "0.1.0-beta.4")],
        ..d(
            "nmos.second-leg",
            "(none)",
            Kind::G,
            ROUTE,
            &[row(St::Nmos, IS05, "RTP Transport", "5-RTP-f", Shall)],
            "a Receiver's second leg is shown, and accepted when set, and nothing is received on it",
            "every parameter shown is used",
            "Not built",
            None,
        )
    },
    d(
        "nmos.source-port",
        "(none)",
        Kind::G,
        ROUTE,
        &[row(St::Nmos, IS05, "RTP Transport", "5-RTP-a", Shall)],
        "a Sender's source_port is accepted and shown, and the system picks the port",
        "the port asked for",
        "Not built",
        None,
    ),
    d(
        "nmos.unicast-dns-sd",
        "(none)",
        Kind::G,
        ROUTE,
        &[
            row(St::Nmos, IS04, "Discovery", "4-RO-b", Should),
            row(St::Nmos, IS09, "Discovery", "9-DI-a", Should),
        ],
        "registries are looked for by multicast DNS only, or given by hand",
        "unicast DNS-SD first",
        "Not built",
        None,
    ),
    noted(
        d(
            "nmos.leap-seconds-built-in",
            "(none)",
            Kind::G,
            ROUTE,
            &[row(St::Nmos, IS08, "Behaviour", "8-BE-c", Shall)],
            "the offset between TAI and UTC is built into the program on Windows, and mostly on macOS: \
             37 s, right today, renewed with a release. On Linux it comes from the kernel or the \
             system's leap second list, and is the built-in one where neither has it",
            "a device that takes its time from UTC keeps an up-to-date knowledge of leap seconds",
            "Not built for those systems",
            None,
        ),
        NMOS_NEXT,
    ),
    // --- Choices (S): recorded, not departures ---
    d(
        "aes70.oca-version",
        "C3",
        Kind::S,
        CONTROL,
        &[row(St::Aes70, AES70_3, "", "M10", Unrated)],
        "OcaVersion 3",
        "the edition's version",
        "A choice",
        None,
    ),
    d(
        "aes70.pdu-lenient",
        "C4",
        Kind::S,
        CONTROL,
        &[row(St::Aes70, AES70_3, "", "M21", Unrated)],
        "any PDU version from 1 accepted; extra parameters ignored",
        "left open",
        "A choice",
        None,
    ),
    d(
        "aes70.no-tls-udp",
        "C12",
        Kind::S,
        CONTROL,
        &[cl(St::Aes70, AES70_3, "8.4.1", May)],
        "no TLS or UDP transports",
        "optional transports",
        "A choice the clause leaves open",
        None,
    ),
    noted(
        d(
            "aes70.authority",
            "C2",
            Kind::S,
            CONTROL,
            &[cl(St::Aes70, AES70_1, "6.2.2.5.4", Definition)],
            "authority 00 00 00, the clause's undefined authority",
            "the authority's own CID or OUI, or the undefined authority",
            "Owner, 2026-12-22 (Q1): stays 00 00 00; class IDs do not change",
            None,
        ),
        "Not a departure: the clause itself defines the value",
    ),
    noted(
        d(
            "ptp.degraded-class",
            "K7",
            Kind::S,
            CLOCK,
            &[
                cl(St::Ptp, PTP, "7.6.2.5", Definition),
                cl(St::Aes67, AES67, "A.2.2", Definition),
            ],
            "clockClass 187 after holdover, or the AES67 values",
            "the values of 1588-2019 Table 4 and AES67-2023 Table A.2",
            "A choice between the tables' values",
            Some("Clock: degraded_class"),
        ),
        "The design named it clock.degraded-class; renamed so that its prefix is a standard key",
    ),
    noted(
        d(
            "nmos.labels-refused",
            "(none)",
            Kind::S,
            ROUTE,
            &[row(St::Nmos, MS05, "NcObject", "MS-NC-a", Definition)],
            "a controller cannot set an object's user label over IS-12: 401",
            "a property that is not marked read-only may still be refused, with an error",
            "An NMOS controller has an operator's rights, and over AES70 a label needs an \
             administrator",
            None,
        ),
        "Not a departure: the clause leaves it to the device. Strict changes nothing here. AMWA's \
         nmos-testing sets labels in its suite IS-12-01, and gives 26 fails for this one refusal",
    ),
];
