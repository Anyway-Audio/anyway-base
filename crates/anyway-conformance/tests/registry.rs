// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Registry hygiene (design 6.1, last row) and the counts of design 2.2.

use anyway_conformance::{
    DEPARTURES, DepartureSet, Id, Kind, Product, Products, Setting, Source, Spec, Standard, Status,
    id, resolve,
};

fn count(kind: Kind) -> usize {
    DEPARTURES
        .iter()
        .filter(|d| d.kind == kind && d.status == Status::Live)
        .count()
}

#[test]
fn the_counts_of_the_design() {
    // 37 departures against the current editions: 26 D, 9 O and 2 X.
    assert_eq!(count(Kind::D), 26);
    assert_eq!(count(Kind::O), 9);
    assert_eq!(count(Kind::X), 2);
    // 5 older-edition rows and 11 shortfalls (the control network row
    // moved to AES70-2018 after the #157 review).
    assert_eq!(count(Kind::E), 5);
    assert_eq!(count(Kind::G), 11);
}

/// The RFC's own rule for what the clock is steered on is not one strict
/// may turn on: it is declared as residual there. The other row is off.
#[test]
fn strict_does_not_swing_the_ntp_clock() {
    let setting = Setting::from_spec(Source::File, &Spec::parse("strict").unwrap());
    let r = resolve(&setting, Product::Clock, DepartureSet::EMPTY).unwrap();
    let (steer, refresh) = (id("ntp.steer-on-newest"), id("ntp.filter-refresh"));
    assert!(r.residual().contains(steer));
    assert!(!r.active().contains(refresh) && !r.residual().contains(refresh));
}

#[test]
fn ids_are_unique_and_match_the_grammar() {
    for (i, a) in DEPARTURES.iter().enumerate() {
        for b in &DEPARTURES[i + 1..] {
            assert_ne!(a.id, b.id);
        }
        let (prefix, name) = a.id.split_once('.').expect(a.id);
        let ok = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        };
        assert!(ok(prefix) && ok(name), "{}", a.id);
        // The prefix is a standard's key; `stream.card-profile` is the
        // one row named after its product (design 2.2).
        assert!(
            Standard::from_key(prefix).is_some() || a.id == "stream.card-profile",
            "{}",
            a.id
        );
        assert_eq!(Id::from_name(a.id).map(|i| i.departure()), Some(a));
    }
}

#[test]
fn every_entry_is_complete() {
    for d in DEPARTURES {
        assert!(!d.clauses.is_empty(), "{}: a clause", d.id);
        for c in d.clauses {
            assert!(!c.clause.is_empty() || c.row.is_some(), "{}: a place", d.id);
            assert!(!c.document.is_empty(), "{}", d.id);
            // Clause numbers only: no sentences quoted.
            assert!(c.clause.len() <= 16, "{}: {}", d.id, c.clause);
        }
        assert!(
            !d.ours.is_empty() && !d.theirs.is_empty() && !d.why.is_empty(),
            "{}",
            d.id
        );
        assert!(!d.products.is_empty(), "{}", d.id);
        assert!(!d.was.is_empty(), "{}", d.id);
    }
}

#[test]
fn kinds_are_used_as_the_design_says() {
    for d in DEPARTURES {
        // Only an O or X row can be in use with no flag.
        if d.default_on != Products::NONE {
            assert!(matches!(d.kind, Kind::O | Kind::X), "{}", d.id);
            for p in anyway_conformance::Product::ALL {
                assert!(
                    !d.default_on.contains(p) || d.products.contains(p),
                    "{}",
                    d.id
                );
            }
        }
        // strict_ok is for an operator's list or choice: an opt-in.
        if d.strict_ok {
            assert_eq!(d.kind, Kind::O, "{}", d.id);
        }
        // An O or X row has the flag that turns it on.
        if matches!(d.kind, Kind::O | Kind::X) {
            assert!(d.switch.is_some(), "{}", d.id);
        }
        // E rows touch only older editions; no other row does.
        let older = |s: Standard| !s.strict_offered();
        if d.kind == Kind::E {
            assert!(d.standards().all(older), "{}", d.id);
        } else {
            assert!(!d.standards().any(older), "{}", d.id);
        }
    }
}

#[test]
fn the_owner_answers_are_recorded() {
    // Q1: the AES70 authority stays 00 00 00, a choice the clause defines.
    let a = id("aes70.authority").departure();
    assert_eq!(a.kind, Kind::S);
    assert_eq!(a.clauses[0].clause, "6.2.2.5.4");
    // The design's ID ptp2008.transport-specific is ptp-2008.* here.
    assert!(Id::from_name("ptp2008.transport-specific").is_none());
    assert_eq!(id("ptp-2008.transport-specific").departure().kind, Kind::E);
}

#[test]
fn no_row_is_retired_yet() {
    assert!(DEPARTURES.iter().all(|d| d.status == Status::Live));
}
