// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The resolver, by example (design 1.5, 3.3, 3.6).

use anyway_conformance::{
    DepartureSet, Kind, Level, Origin, Product, Setting, SettingRefused, Source, Spec, Standard,
    id, resolve,
};

fn setting(text: &str) -> Setting {
    Setting::from_spec(Source::CommandLine, &Spec::parse(text).unwrap())
}

fn flags(names: &[&str]) -> DepartureSet {
    DepartureSet::of(&names.iter().map(|n| id(n)).collect::<Vec<_>>())
}

#[test]
fn anyway_is_today() {
    let r = resolve(&setting("anyway"), Product::Stream, DepartureSet::EMPTY).unwrap();
    assert!(r.active().contains(id("aes67.priority1")));
    assert!(r.active().contains(id("ptp.serve-hold")));
    assert!(
        !r.active().contains(id("ptp.management-off")),
        "an opt-in needs its flag"
    );
    assert!(
        !r.active().contains(id("st2059-2.sm-tlv-off")),
        "a Clock row"
    );
    assert!(r.residual().is_empty());
    assert!(r.shortfalls().contains(id("ptp.port-states")));
    assert_eq!(r.level(Standard::Aes67), Level::Anyway);
}

#[test]
fn strict_turns_off_what_has_a_switch_and_lists_the_rest() {
    let r = resolve(&setting("strict"), Product::Stream, DepartureSet::EMPTY).unwrap();
    assert!(r.active().is_empty(), "active: {}", r.active());
    // Owner, Q2: strict starts, and lists what it cannot turn off.
    assert!(r.residual().contains(id("sap.ttl")));
    assert!(r.residual().contains(id("ptp.manufacturer-identity")));
    // The standard election has a switch now (phase 2): off, not residual.
    assert!(!r.is_on(id("ptp.serve-hold")));
    assert!(r.residual().contains(id("ptp.port-states")));
    assert!(
        !r.residual().contains(id("aes67.priority1")),
        "it has a switch"
    );
    assert!(r.shortfalls().is_empty());
}

#[test]
fn a_departure_override_beats_strict() {
    let r = resolve(
        &setting("strict,ptp.serve-hold=on"),
        Product::Stream,
        DepartureSet::EMPTY,
    )
    .unwrap();
    assert_eq!(r.active(), flags(&["ptp.serve-hold"]));
    assert!(!r.residual().contains(id("ptp.serve-hold")));
}

#[test]
fn a_standard_override_beats_the_global() {
    let r = resolve(
        &setting("anyway,aes67=strict"),
        Product::Stream,
        DepartureSet::EMPTY,
    )
    .unwrap();
    assert!(!r.active().contains(id("aes67.priority1")));
    // AES67 profiles PTP: strict on AES67 makes PTP strict too.
    assert_eq!(r.level(Standard::Ptp), Level::Strict);
    assert_eq!(
        r.effective(Standard::Ptp).origin,
        Origin::Referenced(Standard::Aes67)
    );
    assert!(!r.is_on(id("ptp.serve-hold")));
    // SAP is not profiled by AES67 here: still today's.
    assert!(r.active().contains(id("sap.interval")));
}

#[test]
fn strict_except_one_standard() {
    let r = resolve(
        &setting("strict,st2059-2=anyway"),
        Product::Stream,
        DepartureSet::EMPTY,
    )
    .unwrap();
    assert_eq!(r.level(Standard::St2059_2), Level::Anyway);
    // PTP stays strict: AES67, which profiles it, is strict.
    assert_eq!(r.level(Standard::Ptp), Level::Strict);
    // A row touching AES67 and ST 2059-2 is off while either is strict.
    let r = resolve(
        &setting("strict,st2059-2=anyway"),
        Product::Stream,
        flags(&["ptp.management-off"]),
    );
    assert!(r.is_err(), "AES67 A.2.3 is still strict");
}

#[test]
fn references_reach_through() {
    let r = resolve(
        &setting("anyway,st2110-30=strict"),
        Product::Stream,
        DepartureSet::EMPTY,
    )
    .unwrap();
    for s in [
        Standard::St2110_30,
        Standard::St2110_10,
        Standard::Aes67,
        Standard::St2059_2,
        Standard::Ptp,
    ] {
        assert_eq!(r.level(s), Level::Strict, "{s}");
    }
    assert_eq!(r.level(Standard::Sap), Level::Anyway);
}

#[test]
fn an_own_override_beats_a_reference() {
    let r = resolve(
        &setting("anyway,aes67=strict,ptp=anyway"),
        Product::Stream,
        DepartureSet::EMPTY,
    )
    .unwrap();
    assert_eq!(r.level(Standard::Ptp), Level::Anyway);
    assert!(r.active().contains(id("ptp.serve-hold")));
}

#[test]
fn an_opt_in_is_active_under_anyway_and_refused_under_strict() {
    let f = flags(&["ptp.management-off"]);
    let r = resolve(&setting("anyway"), Product::Stream, f).unwrap();
    assert!(r.active().contains(id("ptp.management-off")));

    let refused = resolve(&setting("strict"), Product::Stream, f).unwrap_err();
    assert_eq!(refused.ids(), f);
    let text = refused.to_string();
    assert_eq!(
        text,
        "error: --ptp-management off departs from AES67-2023 A.2.3 and ST 2059-2:2021 6.3\n  \
         (departure ptp.management-off).\n  \
         aes67 is strict here (from --conformance strict).\n  \
         To allow it: --conformance strict,ptp.management-off=on"
    );

    let r = resolve(&setting("strict,ptp.management-off=on"), Product::Stream, f).unwrap();
    assert!(r.active().contains(id("ptp.management-off")));
}

#[test]
fn an_opt_in_the_standard_permits_is_allowed_and_declared() {
    let f = flags(&["aes67.delay-mechanism-p2p"]);
    let r = resolve(&setting("strict"), Product::Stream, f).unwrap();
    assert_eq!(r.active(), f);
}

/// Review finding 9: the grandmaster allow-list is not the acceptable
/// time transmitter table of 1588-2019 17.5 (which filters by sending port), so
/// strict refuses it, citing both clauses.
#[test]
fn the_grandmaster_allow_list_is_refused_under_strict() {
    let f = flags(&["ptp.leader-allow-list"]);
    let refused = resolve(&setting("strict"), Product::Stream, f).unwrap_err();
    assert_eq!(refused.ids(), f);
    let text = refused.to_string();
    assert!(text.contains("9.3") && text.contains("17.5"), "{text}");
}

#[test]
fn an_opt_in_set_off_with_its_flag_is_refused() {
    let f = flags(&["ptp.step-guard"]);
    let refused = resolve(&setting("anyway,ptp.step-guard=off"), Product::Stream, f).unwrap_err();
    assert_eq!(refused.ids(), f);
    assert!(refused.to_string().contains("ptp.step-guard is off here"));
}

#[test]
fn routes_private_page_is_on_by_default_and_off_under_strict() {
    let r = resolve(&setting("anyway"), Product::Route, DepartureSet::EMPTY).unwrap();
    assert!(r.active().contains(id("aes70.private-listener")));
    let r = resolve(&setting("strict"), Product::Route, DepartureSet::EMPTY).unwrap();
    assert!(!r.active().contains(id("aes70.private-listener")));
    let r = resolve(&setting("anyway"), Product::Control, DepartureSet::EMPTY).unwrap();
    assert!(!r.active().contains(id("aes70.private-listener")));
}

#[test]
fn the_phone_never_runs_ptp() {
    let r = resolve(&setting("anyway"), Product::Phone, DepartureSet::EMPTY).unwrap();
    assert!(r.active().contains(id("aes67.no-ptp")));
    let refused = resolve(&setting("strict"), Product::Phone, DepartureSet::EMPTY).unwrap_err();
    assert_eq!(refused.ids(), flags(&["aes67.no-ptp"]));
    let text = refused.to_string();
    assert!(text.contains("AES67-2023 4.0"), "{text}");
    assert!(text.starts_with("error: phone always runs"), "{text}");
    // Strict for the rest, with AES67 left as it is.
    let r = resolve(
        &setting("strict,aes67=anyway"),
        Product::Phone,
        DepartureSet::EMPTY,
    )
    .unwrap();
    assert!(r.active().contains(id("aes67.no-ptp")));
    assert!(r.residual().contains(id("aes70.client-version")));
}

#[test]
fn a_mode_outside_any_claim_is_refused_under_strict() {
    let f = flags(&["aes67.no-ptp"]);
    assert!(resolve(&setting("strict"), Product::Stream, f).is_err());
    assert!(resolve(&setting("strict,aes67.no-ptp=on"), Product::Stream, f).is_ok());
    assert!(resolve(&setting("anyway"), Product::Stream, f).is_ok());
}

#[test]
fn older_editions_are_inert() {
    for text in ["anyway", "strict"] {
        let r = resolve(&setting(text), Product::Stream, DepartureSet::EMPTY).unwrap();
        for d in [
            id("ptp-2008.transport-specific"),
            id("aes67-2018.ptp-version"),
        ] {
            assert!(!r.active().contains(d) && !r.residual().contains(d));
        }
    }
}

#[test]
fn choices_are_never_active() {
    let r = resolve(&setting("anyway"), Product::Control, DepartureSet::EMPTY).unwrap();
    for d in r.active().iter().chain(r.residual().iter()) {
        assert_ne!(d.departure().kind, Kind::S);
    }
}

#[test]
fn sources_resolve_by_specificity_then_by_lateness() {
    let mut s = Setting::new();
    s.apply(
        Source::File,
        &Spec::parse("anyway,aes67=strict,ptp.serve-hold=on").unwrap(),
    )
    .unwrap();
    s.apply(
        Source::CommandLine,
        &Spec::parse("strict,aes67=anyway").unwrap(),
    )
    .unwrap();
    // The command line is later for the global and for aes67; the file's
    // departure override is more specific than either.
    let r = resolve(&s, Product::Stream, DepartureSet::EMPTY).unwrap();
    assert_eq!(r.level(Standard::Aes67), Level::Anyway);
    assert!(r.active().contains(id("ptp.serve-hold")));
    assert!(r.active().contains(id("aes67.priority1")));
    assert_eq!(
        s.spec().to_string(),
        "strict,aes67=anyway,ptp.serve-hold=on"
    );
    // The order of the calls does not matter.
    let mut t = Setting::new();
    t.apply(
        Source::CommandLine,
        &Spec::parse("strict,aes67=anyway").unwrap(),
    )
    .unwrap();
    t.apply(
        Source::File,
        &Spec::parse("anyway,aes67=strict,ptp.serve-hold=on").unwrap(),
    )
    .unwrap();
    assert_eq!(s.spec(), t.spec());
}

#[test]
fn old_flags_expand_to_items() {
    let mut s = Setting::new();
    let aes67_defaults = Spec::parse_overrides(
        "aes67.priority1=off,aes67.announce-interval=off,aes67.announce-timeout=off,\
         ptp.foreign-window-floor=off",
    )
    .unwrap();
    s.apply(Source::OldFlags, &aes67_defaults).unwrap();
    let r = resolve(&s, Product::Stream, DepartureSet::EMPTY).unwrap();
    assert!(!r.active().contains(id("aes67.priority1")));
    assert!(r.active().contains(id("ptp.serve-hold")), "only those four");
}

#[test]
fn the_command_line_pins_the_setting() {
    let mut s = setting("strict");
    assert!(s.is_pinned());
    assert_eq!(
        s.apply(Source::Runtime, &Spec::parse("anyway").unwrap()),
        Err(SettingRefused::Pinned)
    );
    assert_eq!(s.spec().to_string(), "strict");
    let mut f = Setting::from_spec(Source::File, &Spec::parse("strict").unwrap());
    f.apply(Source::Runtime, &Spec::parse("anyway").unwrap())
        .unwrap();
    assert_eq!(f.global(), (Level::Anyway, Source::Runtime));
}

#[test]
fn retired_rows_are_never_on() {
    for text in ["anyway", "strict", "strict,ptp.clock-identity=on"] {
        let r = resolve(&setting(text), Product::Stream, DepartureSet::EMPTY).unwrap();
        for name in [
            "ptp.clock-identity",
            "ptp.profile-identifier",
            "aes67.leader-ranges",
        ] {
            assert!(!r.is_on(id(name)), "{text}: {name}");
        }
    }
    // Still parseable, and listed for a warning where it is retired.
    let spec = Spec::parse("strict,ptp.clock-identity=on").unwrap();
    assert_eq!(
        spec.retired(Product::Stream),
        flags(&["ptp.clock-identity"])
    );
    assert_eq!(spec.retired(Product::Clock), DepartureSet::EMPTY);
}

#[test]
fn the_status_line() {
    let r = resolve(
        &setting("strict,ptp.serve-hold=on"),
        Product::Stream,
        DepartureSet::EMPTY,
    )
    .unwrap();
    let line = r.status_line().to_string();
    assert!(
        line.starts_with(
            "Conformance: strict,ptp.serve-hold=on · active: ptp.serve-hold · residual: "
        ),
        "{line}"
    );
}

/// Review finding 3: a change at run time replaces the run-time layer,
/// so `SetConformance("strict")` reads back as `strict`, and a value it
/// set is gone once a later change leaves it out.
#[test]
fn a_run_time_change_replaces_the_last_one() {
    let mut s = Setting::from_spec(Source::File, &Spec::parse("anyway,sap=strict").unwrap());
    s.apply(
        Source::Runtime,
        &Spec::parse("anyway,ptp.serve-hold=on,aes67=strict").unwrap(),
    )
    .unwrap();
    s.apply(Source::Runtime, &Spec::parse("anyway").unwrap())
        .unwrap();
    // The file's override is still there under the run-time global.
    assert_eq!(s.spec().to_string(), "anyway,sap=strict");
    s.apply(Source::Runtime, &Spec::parse("strict").unwrap())
        .unwrap();
    assert_eq!(s.spec().to_string(), "strict,sap=strict");
    assert_eq!(
        s.layer(Source::Runtime).map(|r| r.to_string()),
        Some("strict".into())
    );
    // A file's earlier value for a key survives a run-time value for it.
    s.apply(Source::Runtime, &Spec::parse("anyway,sap=anyway").unwrap())
        .unwrap();
    assert_eq!(
        s.standard(Standard::Sap),
        Some((Level::Anyway, Source::Runtime))
    );
    s.apply(Source::Runtime, &Spec::parse("anyway").unwrap())
        .unwrap();
    assert_eq!(
        s.standard(Standard::Sap),
        Some((Level::Strict, Source::File))
    );
}

/// The command line wins whatever order the sources come in, and a
/// run-time change given before it does not outlive it.
#[test]
fn the_command_line_wins_in_any_order() {
    let cli = Spec::parse("strict").unwrap();
    let rt = Spec::parse("anyway").unwrap();
    let mut a = Setting::new();
    a.apply(Source::Runtime, &rt).unwrap();
    a.apply(Source::CommandLine, &cli).unwrap();
    let mut b = Setting::new();
    b.apply(Source::CommandLine, &cli).unwrap();
    assert_eq!(b.apply(Source::Runtime, &rt), Err(SettingRefused::Pinned));
    assert_eq!(a, b);
    assert_eq!(a.spec().to_string(), "strict");
}

/// Review of #4, A2: a row is in force where the change was not carried
/// out: Clock runs ptp4l, and Route has no flags for the intervals.
#[test]
fn a_row_is_retired_only_for_the_product_that_carried_it_out() {
    let on = |p, text: &str, name| {
        resolve(&setting(text), p, DepartureSet::EMPTY)
            .unwrap()
            .is_on(id(name))
    };
    for (name, still) in [
        ("ptp.clock-identity", &[Product::Clock][..]),
        ("ptp.profile-identifier", &[]),
        ("aes67.leader-ranges", &[Product::Route]),
    ] {
        assert!(!on(Product::Stream, "anyway", name), "{name}");
        for &p in still {
            assert!(on(p, "anyway", name), "{name} on {p}");
        }
    }
}

/// Review of #4, A3: a row that is on by default and has no switch that
/// turns it off is residual under strict, not left out.
#[test]
fn a_default_listener_strict_cannot_turn_off_is_residual() {
    let r = resolve(&setting("strict"), Product::Route, DepartureSet::EMPTY).unwrap();
    let row = id("aes70.private-listener");
    assert!(r.residual().contains(row), "{}", r.status_line());
    // Given as a flag it is still refused.
    let e = resolve(
        &setting("strict"),
        Product::Route,
        flags(&["aes70.private-listener"]),
    );
    assert_eq!(e.unwrap_err().ids(), flags(&["aes70.private-listener"]));
    // Asked for off by name: the same, it cannot be.
    let r = resolve(
        &setting("anyway,aes70.private-listener=off"),
        Product::Route,
        DepartureSet::EMPTY,
    )
    .unwrap();
    assert!(r.residual().contains(row));
}

/// Review of #4, A3: the built-in default is not a layer a product may
/// give.
#[test]
fn the_built_in_default_cannot_be_replaced() {
    let mut s = Setting::new();
    assert!(
        s.apply(Source::Builtin, &Spec::parse("strict").unwrap())
            .is_err()
    );
    assert_eq!(s, Setting::new());
}

/// Every standard with a strict mode can be made strict by itself, on
/// every product, but where the product always runs without PTP: that is
/// refused, and the setting the message gives is then taken.
#[test]
fn every_standard_can_be_strict_by_itself() {
    use anyway_conformance::Standard;
    for product in Product::ALL {
        for s in Standard::ALL.into_iter().filter(|s| s.strict_offered()) {
            let text = format!("{}=strict", s.key());
            match resolve(&setting(&text), product, DepartureSet::EMPTY) {
                Ok(r) => assert_eq!(r.level(s), Level::Strict, "{product} {text}"),
                Err(why) => {
                    assert_eq!(product, Product::Phone, "{product} {text}: {why}");
                    let said = why.to_string();
                    let (_, fix) = said.split_once("To allow it: --conformance ").unwrap();
                    assert!(
                        resolve(&setting(fix), product, DepartureSet::EMPTY).is_ok(),
                        "{said}"
                    );
                }
            }
        }
    }
}

/// The burst after a late wake (AES67-2023 7.5): on by default where a
/// product sends, off under strict, and its own switch.
#[test]
fn the_burst_after_a_late_wake_is_given_up_under_strict() {
    let burst = id("aes67.late-burst");
    let on = |spec: &str, product| {
        let r = resolve(&setting(spec), product, DepartureSet::EMPTY).unwrap();
        assert!(!r.residual().contains(burst), "{spec}: it has a switch");
        r.is_on(burst)
    };
    for product in [Product::Stream, Product::Route] {
        assert!(on("anyway", product));
        assert!(!on("strict", product));
        assert!(!on("anyway,aes67=strict", product));
        assert!(on("strict,aes67.late-burst=on", product));
        assert!(!on("anyway,aes67.late-burst=off", product));
    }
    assert!(!on("anyway", Product::Clock), "it sends no audio");
}

/// A unicast send to a receiver never heard (AES67-2023 6.3): goes on by
/// default, stops under strict, and is its own switch.
#[test]
fn a_send_to_a_receiver_never_heard_stops_under_strict() {
    let row = id("aes67.unicast-keepalive");
    for (spec, on) in [
        ("anyway", true),
        ("ptp=strict", true),
        ("strict", false),
        ("anyway,aes67=strict", false),
        ("strict,aes67.unicast-keepalive=on", true),
        ("aes67.unicast-keepalive=off", false),
    ] {
        let r = resolve(&setting(spec), Product::Stream, DepartureSet::EMPTY).unwrap();
        assert_eq!(r.is_on(row), on, "{spec}");
        assert!(!r.residual().contains(row), "{spec}: it has a switch");
    }
}

/// Review of #4, A3: each election row is its own switch, and its text
/// says so.
#[test]
fn the_election_rows_switch_one_by_one() {
    let rows = [
        "ptp.follow-then-take-over",
        "ptp.serve-hold",
        "ptp.two-worse-announces",
    ];
    for one in rows {
        assert!(
            !id(one).departure().switch.unwrap().contains("together"),
            "{one}"
        );
        let r = resolve(
            &setting(&format!("strict,{one}=on")),
            Product::Stream,
            DepartureSet::EMPTY,
        )
        .unwrap();
        for other in rows {
            assert_eq!(r.is_on(id(other)), other == one);
        }
    }
}

#[test]
fn routes_grandmaster_id_is_a_shortfall_too() {
    assert!(
        id("aes67.gmid-eui64")
            .departure()
            .applies_to(Product::Route)
    );
}

/// Route plays, sends and keeps time with Stream's library, so what the
/// library departs in is Route's too (found while writing Route's phase,
/// 2026-12-22). Not the unicast keep-alive: a unicast send of Route's
/// belongs to an AES70 session of the receiver's own, which must keep it
/// alive at least every 10 s, and ends with it.
#[test]
fn route_has_the_librarys_departures() {
    for name in [
        "aes67.domain-mismatch",
        "aes67.rtcp",
        "st2110-10.tsmode",
        "sap.interval",
        "sap.hold-cap",
        "sap.ttl",
        "ptp.leader-allow-list",
        "ptp.port-states",
        "ptp.time-source",
    ] {
        assert!(id(name).departure().applies_to(Product::Route), "{name}");
    }
    let keepalive = id("aes67.unicast-keepalive").departure();
    assert!(!keepalive.applies_to(Product::Route));
}
