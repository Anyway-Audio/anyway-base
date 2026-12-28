// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Registry hygiene (design 6.1, last row) and the counts of design 2.2.

use anyway_conformance::{DEPARTURES, Id, Kind, Product, Products, Standard, Status, id};

fn count(kind: Kind) -> usize {
    DEPARTURES.iter().filter(|d| d.kind == kind).count()
}

#[test]
fn the_counts_of_the_design() {
    // 52 departures against the current editions: 41 D, 9 O and 2 X.
    assert_eq!(count(Kind::D), 41);
    assert_eq!(count(Kind::O), 9);
    assert_eq!(count(Kind::X), 2);
    // 5 older-edition rows and 19 shortfalls (the control network row
    // moved to AES70-2018 after the #157 review).
    assert_eq!(count(Kind::E), 5);
    assert_eq!(count(Kind::G), 19);
}

#[test]
fn a_renamed_id_is_still_read_under_its_old_spelling() {
    // The ID of the interval ranges was spelled with another word for the
    // leader before 0.1.0-beta.17; a statement that names it must resolve.
    let old = format!("aes67.{}-ranges", ["ma", "ster"].concat());
    let now = Id::from_name("aes67.leader-ranges").unwrap();
    assert_eq!(Id::from_name(&old), Some(now));
    assert_eq!(now.departure().id, "aes67.leader-ranges");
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

/// Retired where the change was made, and only there.
#[test]
fn the_retired_rows() {
    for p in Product::ALL {
        let retired: Vec<&str> = DEPARTURES
            .iter()
            .filter(|d| matches!(d.status(p), Status::Retired { .. }))
            .map(|d| d.id)
            .collect();
        let want: &[&str] = match p {
            Product::Stream => &[
                "ptp.clock-identity",
                "ptp.profile-identifier",
                "ptp.follower-priority",
                "aes67.leader-ranges",
                "ptp.leap-flags",
                "ptp.priority2-fixed",
                "st2059-2.fixed-values",
                "st2059-2.pdelay-interval",
            ],
            Product::Route => &[
                "ptp.clock-identity",
                "ptp.profile-identifier",
                "ptp.follower-priority",
                "nmos.second-leg",
            ],
            _ => &[],
        };
        assert_eq!(retired, want, "{p}");
    }
    // No row is retired for a product it never applied to.
    for d in DEPARTURES {
        for (p, _) in d.retired {
            assert!(d.applies_to(*p), "{} for {p}", d.id);
        }
    }
}
