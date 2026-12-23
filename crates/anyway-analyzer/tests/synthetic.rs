// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The analyzer on captures made here: each fault is put in on purpose
//! and must come out as its figure and its verdict.

mod common;

use anyway_analyzer::{
    CaptureClock, CaptureError, Level, Options, Outcome, RateFrom, ReferenceKind, Report,
    SenderTiming, Verdict, analyze_capture,
};
use anyway_stream_proto::ptp::{self, Header, Message};
use anyway_stream_proto::sdp::RefClock;
use common::*;

fn analyze(capture: &Capture, descriptions: &[&str]) -> Report {
    let report =
        analyze_capture(&capture.pcap(), descriptions, Options::default()).expect("a capture");
    // A verdict that says a bound is this tool's own is marked so.
    let all = report
        .streams
        .iter()
        .flat_map(|s| &s.verdicts)
        .chain(report.ptp.iter().flat_map(|p| &p.verdicts))
        .chain(report.redundant.iter().flat_map(|r| &r.verdicts))
        .chain(&report.capture_verdicts);
    for v in all {
        assert!(
            v.own_bound || !v.text.contains("this tool"),
            "{}: not marked as a bound of the tool's own: {}",
            v.check,
            v.text
        );
    }
    report
}

fn verdict<'a>(verdicts: &'a [Verdict], check: &str) -> &'a Verdict {
    verdicts
        .iter()
        .find(|v| v.check == check)
        .unwrap_or_else(|| panic!("no verdict {check} among {verdicts:#?}"))
}

fn level(verdicts: &[Verdict], check: &str) -> Level {
    verdict(verdicts, check).level
}

/// A stream whose timestamps are PTP time, sent 2 packet times after
/// its samples and seen 300 µs later; a leader the capture clock is 5 ms
/// ahead of; the stream's description announced by SAP.
fn clean() -> (Capture, Rtp, Leader) {
    let mut capture = Capture::default();
    let leader = Leader {
        capture_minus_ptp_ns: 5 * MS,
        ..Leader::default()
    };
    leader.run(&mut capture, START, 5 * SECOND);
    let rtp = Rtp {
        first_timestamp: Rtp::default().timestamp_at(START + 100 * MS - 5 * MS),
        ..Rtp::default()
    };
    announce(
        &mut capture,
        START + 20 * MS,
        rtp.source,
        &rtp.info().to_sdp(),
    );
    rtp.run(
        &mut capture,
        START + 100 * MS + 2 * MS + 300_000,
        4500,
        |_| Some(0),
    );
    (capture, rtp, leader)
}

#[test]
fn a_clean_stream_and_leader_pass_every_check() {
    let (capture, _, _) = clean();
    let report = analyze(&capture, &[]);
    assert_eq!(report.streams.len(), 1, "{report}");
    let s = &report.streams[0];
    let m = &s.measures;
    assert_eq!(m.packets, 4500);
    assert_eq!(m.frames_per_packet, Some(48));
    assert_eq!(
        (m.sample_rate, m.sample_rate_from),
        (Some(48_000), RateFrom::Description)
    );
    assert_eq!(m.packet_time_ns, Some(MS as u64));
    assert_eq!(
        (m.sequence.lost, m.sequence.reordered, m.sequence.duplicates),
        (0, 0, 0)
    );
    assert_eq!((m.intervals.min_ns, m.intervals.max_ns), (MS, MS));
    assert_eq!(m.ts_df.as_ref().unwrap().max_ns, 0);
    assert_eq!(m.ts_df.as_ref().unwrap().periods, 4);
    assert_eq!(s.sender_timing, Some(SenderTiming::Strict));
    assert_eq!(s.st2110_30_levels, vec!["A"]);
    let d = s.description.as_ref().unwrap();
    assert_eq!(
        (d.from.as_str(), d.channels, d.encoding.as_str()),
        ("sap", 2, "L24")
    );

    // The RTP timestamps against the leader in the capture: 2 ms of
    // sender delay and 300 µs of network, the capture clock's 5 ms taken out.
    let reference = s.time_reference.as_ref().unwrap();
    assert_eq!(reference.kind, ReferenceKind::PtpInCapture);
    assert_eq!(reference.domain, Some(DOMAIN));
    assert_eq!(reference.capture_minus_reference_ns, 5 * MS);
    let latency = s.timestamp_latency.unwrap();
    assert!(
        (latency.mean_ns - 2_300_000.0).abs() < 21_000.0,
        "{latency:?}"
    );

    assert_eq!(report.ptp.len(), 1);
    let p = &report.ptp[0];
    assert_eq!(p.domain, DOMAIN);
    assert_eq!(p.capture_minus_ptp_ns, Some(5 * MS));
    assert_eq!(p.path_delay_ns, Some(100_000));
    assert_eq!(p.profile.name, "AES67 media profile");
    assert_eq!(p.leader_change_count, 0);
    assert_eq!(
        p.grandmaster.as_deref(),
        Some(clock(1).to_string().as_str())
    );
    let port = &p.ports[0];
    assert_eq!(
        (port.log_announce_interval, port.log_sync_interval),
        (Some(1), Some(-3))
    );
    assert!(port.two_step);
    assert_eq!(port.sync_intervals.min_ns, 125 * MS);
    let a = port.announce.as_ref().unwrap();
    assert_eq!(
        (a.clock_class, a.ptp_timescale, a.time_traceable),
        (6, true, true)
    );

    for (about, v) in report.verdicts() {
        assert!(v.level <= Level::Info, "{about}: {v:?}");
        assert!(!v.text.is_empty());
    }
    for check in [
        "sequence",
        "sender_timing",
        "rtp_timestamp",
        "dscp",
        "datagram_size",
        "sdp_payload_type",
        "sdp_packet_time",
        "sdp_sample_rate",
        "sdp_channels",
        "sdp_ts_refclk",
        "sdp_mediaclk",
        "sdp_source",
        "sdp_ttl",
    ] {
        assert_eq!(level(&s.verdicts, check), Level::Pass, "{check}");
    }
    for check in [
        "ptp_announce_interval",
        "ptp_sync_interval",
        "ptp_delay_responses",
        "ptp_leader_changes",
        "ptp_master_contested",
        "ptp_time_steps",
        "ptp_dscp",
    ] {
        assert_eq!(level(&p.verdicts, check), Level::Pass, "{check}");
    }
    assert!(report.worst <= Level::Info);
    assert!(report.descriptions_unmatched.is_empty());
}

#[test]
fn every_verdict_that_holds_a_bound_names_a_clause() {
    let (capture, _, _) = clean();
    let report = analyze(&capture, &[]);
    for (about, v) in report.verdicts() {
        // Only the TTL has no clause: none bounds it.
        assert!(!v.clauses.is_empty() || v.check == "ttl", "{about}: {v:?}");
    }
}

#[test]
fn the_report_reads_the_same_from_pcap_pcapng_and_json() {
    let (capture, _, _) = clean();
    let from_pcap = analyze(&capture, &[]);
    let from_pcapng =
        analyze_capture(&capture.pcapng(), &[], Options::default()).expect("a pcapng capture");
    assert_eq!(from_pcap, from_pcapng);
    let json = serde_json::to_string(&from_pcap).unwrap();
    let back: Report = serde_json::from_str(&json).unwrap();
    assert_eq!(back, from_pcap);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["schema"], 1);
    assert_eq!(value["streams"][0]["frames_per_packet"], 48);
    assert_eq!(value["streams"][0]["sender_timing"], "strict");
    assert_eq!(value["streams"][0]["source"], "192.0.2.10");
    assert_eq!(value["ptp"][0]["delay_mechanism"], "end_to_end");
    let text = from_pcap.to_string();
    assert!(
        text.contains("stream 192.0.2.10 -> 239.69.1.1:5004 \"Test stream\""),
        "{text}"
    );
    assert!(text.contains("PTP domain 110"), "{text}");
    assert!(text.contains("AES67-2023 7.5"), "{text}");
}

#[test]
fn a_microsecond_pcap_reads_to_the_microsecond() {
    let (capture, _, _) = clean();
    let report = analyze_capture(&capture.pcap_with(0xa1b2_c3d4, 1), &[], Options::default())
        .expect("a capture");
    let m = &report.streams[0].measures;
    assert_eq!(m.packets, 4500);
    assert!((m.intervals.mean_ns - MS as f64).abs() < 1.0);
    assert_eq!(report.capture.first_ns, START);
}

#[test]
fn what_is_not_a_capture_or_breaks_off_is_an_error() {
    assert_eq!(
        analyze_capture(b"not a capture at all", &[], Options::default()),
        Err(CaptureError::NotACapture)
    );
    assert_eq!(
        analyze_capture(b"", &[], Options::default()),
        Err(CaptureError::NotACapture)
    );
    let (capture, _, _) = clean();
    let bytes = capture.pcap();
    // Cut off in its first packet: nothing to report.
    assert!(matches!(
        analyze_capture(&bytes[..40], &[], Options::default()),
        Err(CaptureError::Malformed(_))
    ));
    // A link type not read here: its frames are counted, nothing else.
    let report = analyze_capture(
        &capture.pcap_with(0xa1b2_3c4d, 147),
        &[],
        Options::default(),
    )
    .unwrap();
    assert_eq!(report.capture.unknown_link, report.capture.frames);
    assert!(report.streams.is_empty());
}

#[test]
fn a_description_that_differs_from_the_wire_fails_each_point() {
    let (capture, rtp, _) = clean();
    // Given by hand, it stands over the announcement in the capture.
    let mut info = rtp.info();
    info.payload_type = 98;
    info.channels = 8;
    info.frames_per_packet = 6;
    info.sample_rate = 96_000;
    info.ref_clock = RefClock::Ptp {
        grandmaster: clock(9),
        domain: DOMAIN,
    };
    info.media_clock_offset = None;
    info.source = Some(FOLLOWER_ADDRESS);
    info.ttl = 4;
    let sdp = info.to_sdp();
    let report = analyze(&capture, &[&sdp]);
    let s = &report.streams[0];
    assert_eq!(s.description.as_ref().unwrap().from, "given");
    for check in [
        "sdp_payload_type",
        "sdp_packet_time",
        "sdp_sample_rate",
        "sdp_channels",
        "sdp_mediaclk",
    ] {
        assert_eq!(level(&s.verdicts, check), Level::Fail, "{check}: {report}");
    }
    for check in ["sdp_ts_refclk", "sdp_source", "sdp_ttl"] {
        assert_eq!(level(&s.verdicts, check), Level::Warn, "{check}: {report}");
    }
    assert!(
        verdict(&s.verdicts, "sdp_sample_rate")
            .text
            .contains("48000.0 Hz")
    );
    assert_eq!(report.worst, Level::Fail);
}

#[test]
fn a_description_with_no_clock_lines_fails_them() {
    let (capture, rtp, _) = clean();
    let sdp: String = rtp
        .info()
        .to_sdp()
        .lines()
        .filter(|l| !l.starts_with("a=ts-refclk") && !l.starts_with("a=mediaclk"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    let report = analyze(&capture, &[&sdp]);
    let s = &report.streams[0];
    assert_eq!(level(&s.verdicts, "sdp_ts_refclk"), Level::Fail);
    assert_eq!(level(&s.verdicts, "sdp_mediaclk"), Level::Fail);
}

#[test]
fn a_description_of_a_stream_not_in_the_capture_is_listed() {
    let (capture, rtp, _) = clean();
    let mut info = rtp.info();
    info.name = "Absent".into();
    info.destination = std::net::Ipv4Addr::new(239, 69, 9, 9);
    let report = analyze(&capture, &[&info.to_sdp()]);
    assert_eq!(report.descriptions_unmatched, vec!["Absent"]);
}

#[test]
fn loss_reordering_and_duplicates_are_counted_apart() {
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    // Lost: 100, 101, 102 and 2000. Late by 2.5 packet times: 500. Twice: 700.
    rtp.run(&mut capture, START, 3000, |n| match n {
        100..=102 | 2000 => None,
        500 => Some(2_500_000),
        _ => Some(0),
    });
    rtp.put(&mut capture, 700, START + 700 * MS + 10_000);
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let q = &report.streams[0].measures.sequence;
    assert_eq!(
        (q.expected, q.lost, q.reordered, q.duplicates),
        (3000, 4, 1, 1)
    );
    assert_eq!((q.gaps, q.longest_gap, q.restarts), (3, 3, 0));
    assert_eq!(level(&report.streams[0].verdicts, "sequence"), Level::Fail);
    assert_eq!(report.streams[0].measures.packets, 2997);
}

#[test]
fn sender_timing_is_classed_by_the_delay_factor() {
    // Packets in bursts of 4 every 4 ms: 3 packet times of variation,
    // within AES67's 17 but over the 1 a sender should keep.
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    rtp.run(&mut capture, START, 3000, |n| {
        Some(-i64::from(n % 4) * MS + i64::from(n % 4) * 1000)
    });
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let s = &report.streams[0];
    assert_eq!(s.sender_timing, Some(SenderTiming::Loose));
    assert_eq!(level(&s.verdicts, "sender_timing"), Level::Warn);
    let max = s.measures.ts_df.as_ref().unwrap().max_ns;
    assert!((2_990_000..=3_010_000).contains(&max), "{max}");

    // One packet 20 ms late: beyond the bound.
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 3000, |n| {
        Some(if n == 1500 { 20 * MS } else { 0 })
    });
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let s = &report.streams[0];
    assert_eq!(s.sender_timing, Some(SenderTiming::Beyond));
    assert_eq!(level(&s.verdicts, "sender_timing"), Level::Fail);
    assert!(
        verdict(&s.verdicts, "sender_timing")
            .text
            .contains("17.000 ms")
    );

    // At 125 µs the bound is 17 packet times, 2.125 ms: 3 ms late fails.
    let fast = Rtp {
        frames: 6,
        ..Rtp::default()
    };
    let mut capture = Capture::default();
    fast.run(&mut capture, START, 16_000, |n| {
        Some(if n == 9000 { 3 * MS } else { 0 })
    });
    let report = analyze(&capture, &[&fast.info().to_sdp()]);
    let s = &report.streams[0];
    assert_eq!(s.measures.packet_time_ns, Some(125_000));
    assert_eq!(s.sender_timing, Some(SenderTiming::Beyond));
    assert!(
        verdict(&s.verdicts, "sender_timing")
            .text
            .contains("2.125 ms")
    );
    assert_eq!(s.st2110_30_levels, vec!["B"]);
}

#[test]
fn the_interval_histogram_counts_every_interval() {
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    rtp.run(&mut capture, START, 1000, |n| {
        Some(if n % 100 == 50 { 400_000 } else { 0 })
    });
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let h = &report.streams[0].measures.interval_histogram;
    assert_eq!(h.counts.iter().sum::<u64>(), 999);
    let at = |edge: i64| h.counts[h.edges_ns.iter().position(|e| *e == edge).unwrap()];
    // 10 late packets: each makes one interval of 1.4 ms and one of 0.6 ms.
    assert_eq!(at(1_500_000), 10);
    assert_eq!(at(750_000), 10);
    assert_eq!(at(1_000_000), 979);
}

#[test]
fn with_no_description_the_rate_and_format_come_from_the_wire() {
    let mut capture = Capture::default();
    let rtp = Rtp {
        channels: 8,
        ..Rtp::default()
    };
    rtp.run(&mut capture, START, 2000, |_| Some(0));
    let report = analyze(&capture, &[]);
    let s = &report.streams[0];
    assert!(s.description.is_none());
    assert_eq!(s.measures.sample_rate_from, RateFrom::Measured);
    assert_eq!(s.measures.sample_rate, Some(48_000));
    let guesses: Vec<(String, u32)> = s
        .format_guesses
        .iter()
        .map(|g| (g.encoding.clone(), g.channels))
        .collect();
    assert_eq!(
        guesses,
        vec![
            ("L16".to_string(), 12),
            ("L24".to_string(), 8),
            ("AM824".to_string(), 6)
        ]
    );
    assert_eq!(level(&s.verdicts, "sdp_missing"), Level::Info);
    // No PTP in the capture and nothing said of its clock: not measured.
    assert_eq!(level(&s.verdicts, "rtp_timestamp"), Level::NotMeasured);
    assert!(s.timestamp_latency.is_none());
    assert_eq!(s.sender_timing, Some(SenderTiming::Strict));
}

#[test]
fn the_capture_clock_can_stand_for_ptp_time_when_it_is_said_to_be_utc() {
    // Timestamps are PTP time: 37 s ahead of the capture's UTC clock.
    let mut capture = Capture::default();
    let rtp = Rtp {
        first_timestamp: Rtp::default().timestamp_at(START + 37 * SECOND),
        ..Rtp::default()
    };
    rtp.run(&mut capture, START + MS, 2000, |_| Some(0));
    let mut options = Options::default();
    options.capture_clock = CaptureClock::Utc;
    let report = analyze_capture(&capture.pcap(), &[&rtp.info().to_sdp()], options).unwrap();
    let s = &report.streams[0];
    assert_eq!(
        s.time_reference.as_ref().unwrap().kind,
        ReferenceKind::CaptureClockUtc
    );
    let latency = s.timestamp_latency.unwrap();
    assert!(
        (latency.mean_ns - 1_000_000.0).abs() < 21_000.0,
        "{latency:?}"
    );
    assert_eq!(level(&s.verdicts, "rtp_timestamp"), Level::Pass);
}

#[test]
fn timestamps_not_taken_from_the_reference_are_said_so() {
    let (mut capture, _, _) = clean();
    // A second stream whose timestamps began at a random value.
    let stray = Rtp {
        destination: std::net::Ipv4Addr::new(239, 69, 1, 2).into(),
        ssrc: 0x0bad_c10c,
        first_timestamp: 123_456_789,
        ..Rtp::default()
    };
    stray.run(&mut capture, START + 100 * MS, 3000, |_| Some(0));
    let report = analyze(&capture, &[&stray.info().to_sdp()]);
    let s = report
        .streams
        .iter()
        .find(|s| s.measures.ssrc == 0x0bad_c10c)
        .unwrap();
    assert_eq!(level(&s.verdicts, "rtp_timestamp"), Level::Warn, "{report}");
}

#[test]
fn dscp_and_datagram_size_are_held_to_their_clauses() {
    let mut capture = Capture::default();
    // 64 channels of L24 at 1 ms: 9216 bytes of payload, far over a datagram.
    let rtp = Rtp {
        dscp: 0,
        channels: 11,
        ..Rtp::default()
    };
    rtp.run(&mut capture, START, 1000, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let s = &report.streams[0];
    assert_eq!(level(&s.verdicts, "dscp"), Level::Warn);
    // 48 × 11 × 3 = 1584 bytes of payload: over both limits.
    assert_eq!(s.measures.udp_size_max, 1584 + 12 + 8);
    assert_eq!(level(&s.verdicts, "datagram_size"), Level::Fail);
}

#[test]
fn two_legs_of_one_stream_give_their_skew_and_what_came_on_neither() {
    let mut capture = Capture::default();
    let first = Rtp::default();
    let second = Rtp {
        source: std::net::Ipv4Addr::new(198, 51, 100, 10).into(),
        destination: std::net::Ipv4Addr::new(239, 70, 1, 1).into(),
        ..Rtp::default()
    };
    // The second leg is 2 ms behind. Packet 1000 is lost on the first
    // leg only, 1500 on the second only, 2000 on both.
    first.run(&mut capture, START, 3000, |n| {
        (n != 1000 && n != 2000).then_some(0)
    });
    second.run(&mut capture, START + 2 * MS, 3000, |n| {
        (n != 1500 && n != 2000).then_some(i64::from(n % 3) * 100_000)
    });
    let report = analyze(&capture, &[]);
    assert_eq!(report.streams.len(), 2);
    assert_eq!(report.redundant.len(), 1, "{report}");
    let r = &report.redundant[0];
    assert_eq!(r.ssrc, 0x1234_5678);
    assert_eq!(r.legs[0].destination, GROUP);
    assert_eq!(r.lost_on_both, 1);
    assert_eq!((r.skew.min_ns, r.skew.max_ns), (2 * MS, 2 * MS + 200_000));
    assert_eq!(r.path_differential_ns, 2_200_000);
    assert_eq!(r.receiver_class.as_deref(), Some("A"));
    assert_eq!(r.only_second, 1);
    assert!(r.matched >= 2980, "{r:?}");
    assert_eq!(level(&r.verdicts, "st2022_7_skew"), Level::Info);
    assert_eq!(level(&r.verdicts, "st2022_7_recovery"), Level::Fail);
    assert!(
        verdict(&r.verdicts, "st2022_7_skew")
            .text
            .contains("class A")
    );
}

#[test]
fn a_change_of_leader_is_seen_and_three_in_ten_minutes_is_thrashing() {
    let mut capture = Capture::default();
    let one = Leader::default();
    let two = Leader {
        port: port(2),
        address: std::net::Ipv4Addr::new(192, 0, 2, 2).into(),
        grandmaster: clock(2),
        ..Leader::default()
    };
    one.run(&mut capture, START, 10 * SECOND);
    two.run(&mut capture, START + 10 * SECOND, 10 * SECOND);
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    assert_eq!(p.leader_change_count, 1);
    assert_eq!(p.leader_changes[0].port, format!("{}-1", clock(2)));
    assert_eq!(
        p.grandmaster.as_deref(),
        Some(clock(2).to_string().as_str())
    );
    assert_eq!(level(&p.verdicts, "ptp_leader_changes"), Level::Warn);
    assert_eq!(p.ports.len(), 2);

    one.run_numbered(&mut capture, START + 20 * SECOND, 10 * SECOND, 1000);
    two.run_numbered(&mut capture, START + 30 * SECOND, 10 * SECOND, 1000);
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    assert_eq!(p.leader_change_count, 3);
    assert_eq!(level(&p.verdicts, "ptp_leader_changes"), Level::Fail);
    assert!(
        verdict(&p.verdicts, "ptp_leader_changes")
            .text
            .contains("thrashing")
    );
}

#[test]
fn a_port_identity_used_from_two_addresses_is_contested() {
    let mut capture = Capture::default();
    let leader = Leader::default();
    leader.run(&mut capture, START, 5 * SECOND);
    let other = Leader {
        address: std::net::Ipv4Addr::new(192, 0, 2, 66).into(),
        ..Leader::default()
    };
    other.announce(&mut capture, START + 2 * SECOND + MS, 500);
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    assert_eq!(level(&p.verdicts, "ptp_master_contested"), Level::Fail);
    assert_eq!(p.ports[0].addresses.len(), 2);
}

#[test]
fn a_step_of_the_leaders_time_is_seen_with_its_size() {
    let mut capture = Capture::default();
    let before = Leader::default();
    let after = Leader {
        // The leader's time jumps 5 ms forward: the capture clock is
        // now 5 ms behind it.
        capture_minus_ptp_ns: -5 * MS,
        ..Leader::default()
    };
    before.run(&mut capture, START, 5 * SECOND);
    after.run_numbered(&mut capture, START + 5 * SECOND, 5 * SECOND, 1000);
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    assert_eq!(p.time_step_count, 1);
    assert_eq!(p.time_steps[0].by_ns, 5 * MS);
    assert_eq!(level(&p.verdicts, "ptp_time_steps"), Level::Warn);
    assert_eq!(p.leader_change_count, 0);
}

#[test]
fn syncs_faster_than_stated_and_requests_unanswered_are_flagged() {
    let mut capture = Capture::default();
    let leader = Leader::default();
    for n in 0..20u16 {
        leader.announce(&mut capture, START + i64::from(n) * 2 * SECOND, n);
    }
    // States 8 a second (logSyncInterval -3), sends 16.
    for n in 0..(16 * 30u16) {
        leader.sync(&mut capture, START + i64::from(n) * 62_500_000, n);
    }
    for n in 0..20u16 {
        leader.delay(
            &mut capture,
            START + i64::from(n) * SECOND + 50 * MS,
            port(0x20),
            n,
            n % 4 != 0,
        );
    }
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    let ratio = p.ports[0].sync_rate_ratio_max.unwrap();
    assert!((ratio - 2.0).abs() < 0.05, "{ratio}");
    assert_eq!(level(&p.verdicts, "ptp_excess_traffic"), Level::Warn);
    // The mean is to be within 30 % of the stated interval: a "shall".
    assert_eq!(level(&p.verdicts, "ptp_sync_interval"), Level::Fail);
    assert_eq!(p.delay_requests_unanswered, 5);
    assert_eq!(level(&p.verdicts, "ptp_delay_responses"), Level::Warn);
}

#[test]
fn a_leader_with_st_2059_2s_values_is_guessed_as_that_profile() {
    let mut capture = Capture::default();
    let leader = Leader {
        domain: 127,
        log_announce: 0,
        log_sync: -3,
        dscp: 0,
        ..Leader::default()
    };
    leader.run(&mut capture, START, 5 * SECOND);
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    assert_eq!(p.domain, 127);
    assert!(p.profile.fits.contains(&"SMPTE ST 2059-2".to_string()));
    assert_eq!(p.profile.name, "SMPTE ST 2059-2", "{:?}", p.profile);
    assert_eq!(level(&p.verdicts, "ptp_dscp"), Level::Warn);
}

#[test]
fn syncs_alone_give_an_offset_that_holds_the_path_delay() {
    let mut capture = Capture::default();
    let leader = Leader {
        capture_minus_ptp_ns: -3 * MS,
        ..Leader::default()
    };
    for n in 0..40u16 {
        leader.sync(&mut capture, START + i64::from(n) * 125 * MS, n);
    }
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    assert_eq!(p.capture_minus_ptp_ns, Some(-3 * MS + 100_000));
    assert_eq!(p.path_delay_ns, None);
    assert_eq!(level(&p.verdicts, "ptp_path_delay"), Level::NotMeasured);
    assert_eq!(level(&p.verdicts, "ptp_leader"), Level::Warn);
}

#[test]
fn traffic_that_is_not_a_stream_is_counted_and_not_reported() {
    let mut capture = Capture::default();
    for n in 0..50 {
        // Starts with 0x80 like RTP, but nothing follows in order.
        let mut junk = vec![0x80, 0x61, (n * 37) as u8, (n * 91) as u8];
        junk.extend_from_slice(&[0; 40]);
        capture.udp(START + n * MS, SENDER, GROUP, 6000, 0, &junk);
        capture.udp(START + n * MS + 1, SENDER, GROUP, 7000, 0, b"hello");
    }
    let report = analyze(&capture, &[]);
    assert!(report.streams.is_empty(), "{report}");
    assert_eq!(report.capture.other_udp, 100);
    assert_eq!(report.capture.datagrams, 100);
    assert_eq!(report.worst, Level::NotMeasured);
}

#[test]
fn times_and_timestamps_at_the_ends_of_their_ranges_overflow_nothing() {
    use anyway_analyzer::{Analyzer, LinkType};
    let mut capture = Capture::default();
    let leader = Leader {
        capture_minus_ptp_ns: i64::MIN / 2,
        ..Leader::default()
    };
    leader.run(&mut capture, START, 3 * SECOND);
    Rtp::default().run(&mut capture, START, 100, |_| Some(0));
    let mut analyzer = Analyzer::new(Options::default());
    let times = [i64::MIN, -1, 0, i64::MAX, 5, i64::MAX - 1, i64::MIN + 1];
    let mut frames = capture.frames.clone();
    frames.sort_by_key(|(t, _)| *t);
    for (n, (_, frame)) in frames.iter().enumerate() {
        analyzer.frame(LinkType::Ethernet, times[n % times.len()], frame);
    }
    analyzer.unknown_link(i64::MAX);
    let report = analyzer.report();
    assert_eq!(report.capture.frames, frames.len() as u64 + 1);
    assert!(!report.to_string().is_empty());
}

#[test]
fn a_stream_and_ptp_over_ipv6_are_measured_as_over_ipv4() {
    let mut capture = Capture::default();
    let leader = Leader {
        address: "2001:db8::1".parse().unwrap(),
        capture_minus_ptp_ns: 5 * MS,
        ..Leader::default()
    };
    leader.run(&mut capture, START, 5 * SECOND);
    let rtp = Rtp {
        source: "2001:db8::10".parse().unwrap(),
        destination: "ff3e::4501:1".parse().unwrap(),
        first_timestamp: Rtp::default().timestamp_at(START + 100 * MS - 5 * MS),
        ..Rtp::default()
    };
    rtp.run(&mut capture, START + 100 * MS, 4000, |n| {
        (n != 1000).then_some(2 * MS + 300_000)
    });
    let report = analyze(&capture, &[]);
    assert_eq!(report.capture.ipv6, report.capture.datagrams);
    assert_eq!(report.streams.len(), 1);
    let s = &report.streams[0];
    assert_eq!(s.measures.source, rtp.source);
    assert_eq!(s.measures.destination, rtp.destination);
    assert_eq!(s.measures.sequence.lost, 1);
    assert_eq!(s.measures.dscp[0].value, 34);
    assert_eq!(s.measures.packet_time_ns, Some(1_000_000));
    assert_eq!(s.sender_timing, Some(SenderTiming::Strict));
    assert_eq!(level(&s.verdicts, "sequence"), Level::Fail);
    let reference = s
        .time_reference
        .as_ref()
        .expect("the leader in the capture");
    assert_eq!(reference.kind, ReferenceKind::PtpInCapture);
    let p = &report.ptp[0];
    assert_eq!(p.domain, DOMAIN);
    assert_eq!(p.ports[0].addresses, vec![leader.address]);
    assert_eq!(p.path_delay_ns, Some(100_000));
    assert_eq!(p.capture_minus_ptp_ns, Some(5 * MS));
    let text = report.to_string();
    assert!(text.contains("2001:db8::10"), "{text}");
    let json = serde_json::to_string(&report).unwrap();
    let again: Report = serde_json::from_str(&json).unwrap();
    assert_eq!(again.streams[0].measures.source, rtp.source);
    assert_eq!(again.ptp[0].ports, p.ports);
}

#[test]
fn a_sender_that_stops_and_begins_again_is_measured_in_each_run() {
    // 3000 packets, 5 s of nothing, then 3000 more from a new sequence
    // number and a new timestamp base.
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    rtp.run(&mut capture, START, 3000, |_| Some(0));
    let again = Rtp {
        first_sequence: 20_000,
        first_timestamp: 3_000_000_000,
        ..Rtp::default()
    };
    again.run(&mut capture, START + 8 * SECOND, 3000, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.streams.len(), 1);
    let s = &report.streams[0];
    assert_eq!(s.measures.sequence.restarts, 1);
    assert_eq!(s.measures.sequence.lost, 0);
    assert_eq!(s.measures.discontinuities, 1);
    let hz = s.measures.measured_rate_hz.unwrap();
    assert!((hz - 48_000.0).abs() < 1.0, "{hz}");
    assert_eq!(level(&s.verdicts, "sdp_sample_rate"), Level::Pass);
    assert_eq!(s.sender_timing, Some(SenderTiming::Strict));
    assert_eq!(level(&s.verdicts, "sender_timing"), Level::Pass);
    assert!(
        s.measures.intervals.max_ns <= 1_000_000,
        "{:?}",
        s.measures.intervals
    );
    let v = verdict(&s.verdicts, "continuity");
    assert_eq!(v.level, Level::Warn);
    assert!(v.text.contains("1 time"), "{}", v.text);
}

#[test]
fn a_capture_clock_that_steps_does_not_fail_a_good_senders_timing() {
    for step in [-50 * MS, -2 * MS, 3 * SECOND] {
        let mut capture = Capture {
            as_put: true,
            ..Capture::default()
        };
        let rtp = Rtp::default();
        rtp.run(&mut capture, START, 6000, |n| {
            Some(if n >= 3000 { step } else { 0 })
        });
        let report = analyze(&capture, &[&rtp.info().to_sdp()]);
        let s = &report.streams[0];
        assert_eq!(s.measures.sequence.lost, 0, "step {step}");
        assert_eq!(s.measures.discontinuities, 1, "step {step}");
        assert_eq!(s.sender_timing, Some(SenderTiming::Strict), "step {step}");
        assert_eq!(level(&s.verdicts, "sender_timing"), Level::Pass);
        assert_eq!(level(&s.verdicts, "sdp_sample_rate"), Level::Pass);
        let hz = s.measures.measured_rate_hz.unwrap();
        assert!((hz - 48_000.0).abs() < 1.0, "step {step}: {hz}");
        assert_eq!(level(&s.verdicts, "continuity"), Level::Warn);
    }
    // A clean stream has none.
    let (capture, _, _) = clean();
    let report = analyze(&capture, &[]);
    let s = &report.streams[0];
    assert_eq!(s.measures.discontinuities, 0);
    assert_eq!(level(&s.verdicts, "continuity"), Level::Pass);
}

#[test]
fn a_long_loss_fails_as_loss_and_is_not_a_restart() {
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    rtp.run(&mut capture, START, 10_000, |n| {
        (!(2000..5500).contains(&n)).then_some(0)
    });
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let s = &report.streams[0];
    assert_eq!(s.measures.sequence.lost, 3500);
    assert_eq!(s.measures.sequence.restarts, 0);
    assert_eq!(level(&s.verdicts, "sequence"), Level::Fail);
    assert_eq!(level(&s.verdicts, "sdp_sample_rate"), Level::Pass);
}

#[test]
fn forty_eight_samples_at_44_1_khz_is_the_required_packet_time() {
    let mut capture = Capture::default();
    let rtp = Rtp {
        rate: 44_100,
        ..Rtp::default()
    };
    rtp.run(&mut capture, START, 2000, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let v = verdict(&report.streams[0].verdicts, "packet_time");
    assert!(v.text.contains("7.2.1"), "{}", v.text);
    assert!(v.text.contains("1.088 ms"), "{}", v.text);
    let slow = Rtp {
        frames: 192,
        channels: 1,
        ..Rtp::default()
    };
    let mut capture = Capture::default();
    slow.run(&mut capture, START, 500, |_| Some(0));
    let report = analyze(&capture, &[&slow.info().to_sdp()]);
    let v = verdict(&report.streams[0].verdicts, "packet_time");
    assert!(v.text.contains("7.2.2"), "{}", v.text);
}

#[test]
fn nine_intervals_in_ten_are_to_be_within_30_percent_of_the_stated_one() {
    // Announces stated every 2 s whose mean is 2 s, but one interval in
    // five is 1 s and the next 3 s: 60 % are within 30 %.
    let mut capture = Capture::default();
    let leader = Leader::default();
    let mut at = START;
    for n in 0..60u16 {
        leader.announce(&mut capture, at, n);
        at += match n % 5 {
            0 => SECOND,
            1 => 3 * SECOND,
            _ => 2 * SECOND,
        };
    }
    for n in 0..(8 * 120u16) {
        leader.sync(&mut capture, START + i64::from(n) * 125 * MS, n);
    }
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    let v = verdict(&p.verdicts, "ptp_announce_interval");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("59 % of 59 intervals"), "{}", v.text);
    assert_eq!(level(&p.verdicts, "ptp_sync_interval"), Level::Pass);
    assert_eq!(
        verdict(&p.verdicts, "ptp_excess_traffic").clauses,
        vec!["IEEE 1588-2019 9.5.9.2"]
    );
}

#[test]
fn a_payload_over_aes67s_1440_bytes_fails_within_the_udp_limit() {
    // 241 frames of 2 channels of L24: 1446 bytes of payload, in a
    // stream whose description allows the Extended UDP Size Limit, so
    // that only AES67's limit on the payload is passed.
    let mut capture = Capture::default();
    let rtp = Rtp {
        frames: 241,
        ..Rtp::default()
    };
    rtp.run(&mut capture, START, 300, |_| Some(0));
    let sdp = format!("{}a=fmtp:97 MAXUDP=8960\r\n", rtp.info().to_sdp());
    let report = analyze(&capture, &[&sdp]);
    let s = &report.streams[0];
    assert_eq!(s.measures.udp_size_max, 1446 + 12 + 8);
    let v = verdict(&s.verdicts, "datagram_size");
    assert!(v.text.contains("limit 8960"), "{}", v.text);
    assert_eq!(v.level, Level::Fail, "{}", v.text);
}

#[test]
fn a_capture_clock_that_drifts_does_not_bend_the_path_delay() {
    // The capture clock runs 50 ppm fast against the leader for 60 s:
    // 3 ms by the end. The path is 100 us each way throughout.
    let mut capture = Capture::default();
    let leader = Leader::default();
    let drift = |at: i64| (at - START) / 20_000;
    let mut n = 0u16;
    let mut at = START;
    while at < START + 60 * SECOND {
        let here = Leader {
            capture_minus_ptp_ns: drift(at),
            ..leader.clone()
        };
        if n.is_multiple_of(16) {
            here.announce(&mut capture, at, n / 16);
        }
        here.sync(&mut capture, at + 10 * MS, n);
        if n % 8 == 4 {
            here.delay(&mut capture, at + 50 * MS, port(0x20), n / 8, true);
        }
        n += 1;
        at += 125 * MS;
    }
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    let path = p.path_delay_ns.expect("Delay_Resps were seen");
    assert!((path - 100_000).abs() <= 2_000, "{path}");
    // The offset given is the newest: what the capture clock is ahead by
    // at the end.
    let offset = p.capture_minus_ptp_ns.unwrap();
    assert!((offset - 3_000_000).abs() <= 60_000, "{offset}");
}

#[test]
fn streams_that_share_an_ssrc_are_a_pair_only_when_their_packets_are_the_same() {
    let second_group: std::net::IpAddr = std::net::Ipv4Addr::new(239, 70, 1, 1).into();
    // One device, one SSRC for both of its streams, the timestamps of
    // both from the same clock, each with its own sequence numbers.
    let mut capture = Capture::default();
    let one = Rtp::default();
    let other = Rtp {
        destination: second_group,
        first_sequence: 30_000,
        ..Rtp::default()
    };
    one.run(&mut capture, START, 3000, |_| Some(0));
    other.run(&mut capture, START, 3000, |_| Some(150_000));
    let report = analyze(&capture, &[]);
    assert_eq!(report.streams.len(), 2);
    assert!(report.redundant.is_empty(), "{:?}", report.redundant);
    assert_ne!(report.worst, Level::Fail, "{report}");

    // The same headers, but other audio: two streams, not one sent twice.
    let mut capture = Capture::default();
    let other = Rtp {
        destination: second_group,
        fill: 0x55,
        ..Rtp::default()
    };
    one.run(&mut capture, START, 3000, |_| Some(0));
    other.run(&mut capture, START, 3000, |_| Some(150_000));
    let report = analyze(&capture, &[]);
    assert!(report.redundant.is_empty(), "{:?}", report.redundant);

    // One stream sent twice, the second leg 200 ms behind the first:
    // further apart than the packets kept of a stream that is alone.
    let mut capture = Capture::default();
    let leg = Rtp {
        destination: second_group,
        ..Rtp::default()
    };
    one.run(&mut capture, START, 3000, |_| Some(0));
    leg.run(&mut capture, START, 3000, |_| Some(200 * MS));
    let report = analyze(&capture, &[]);
    assert_eq!(report.redundant.len(), 1);
    let r = &report.redundant[0];
    assert_eq!(r.receiver_class.as_deref(), Some("C"));
    assert!(r.matched >= 2500, "{r:?}");
    assert_eq!(r.skew.min_ns, 200 * MS);
}

#[test]
fn junk_on_ten_thousand_ports_does_not_hide_a_stream_and_is_said() {
    // Datagrams that read as RTP to 10 000 ports, two to each, and a
    // real stream that begins when 5000 of those flows have been seen.
    let mut capture = Capture::default();
    for n in 0..10_000i64 {
        for k in 0..2i64 {
            let mut junk = vec![0x80, 0x61, (n * 37 + k * 91) as u8, (n * 11) as u8];
            junk.extend_from_slice(&[n as u8; 40]);
            capture.udp(
                START + n * 200_000 + k,
                SENDER,
                GROUP,
                10_000 + n as u16,
                0,
                &junk,
            );
        }
    }
    let rtp = Rtp::default();
    rtp.run(&mut capture, START + SECOND, 1000, |_| Some(50_000));
    let report = analyze(&capture, &[]);
    assert_eq!(report.streams.len(), 1, "{report}");
    let s = &report.streams[0];
    assert_eq!(s.measures.packets, 1000);
    assert_eq!(s.measures.sequence.lost, 0);
    assert_eq!(s.sender_timing, Some(SenderTiming::Strict));
    assert_eq!(report.capture.rtp, 1000);
    assert_eq!(report.capture.other_udp, 20_000);
    assert_eq!(report.capture.flows_not_followed, 0);
    assert!(
        report.capture.flows_evicted >= 10_000 - 4096,
        "{:?}",
        report.capture
    );
    let text = report.to_string();
    assert!(
        text.contains("flows that showed no stream were dropped"),
        "{text}"
    );
}

#[test]
fn a_capture_that_breaks_off_is_reported_as_far_as_it_goes_with_a_note() {
    let (capture, _, _) = clean();
    let whole = analyze(&capture, &[]);
    assert!(!whole.capture.cut_short);
    assert!(!whole.to_string().contains("breaks off"));
    for bytes in [capture.pcap(), capture.pcapng()] {
        let cut = &bytes[..bytes.len() - 7];
        let report = analyze_capture(cut, &[], Options::default()).expect("what came before");
        assert!(report.capture.cut_short);
        assert_eq!(report.capture.frames, whole.capture.frames - 1);
        assert_eq!(report.streams.len(), 1);
        assert!(report.to_string().contains("breaks off"), "{report}");
    }
}

#[test]
fn a_snap_length_of_0_and_times_in_binary_fractions_are_read() {
    let (capture, _, _) = clean();
    let whole = analyze(&capture, &[]);
    // pcap: a snap length of 0, which some writers give for "no limit".
    let mut bytes = capture.pcap();
    bytes[16..20].copy_from_slice(&[0; 4]);
    let report = analyze_capture(&bytes, &[], Options::default()).expect("a capture");
    assert_eq!(report.capture.frames, whole.capture.frames);
    assert_eq!(report.capture.truncated, 0);
    assert_eq!(report.streams.len(), 1);
    // pcapng: if_tsresol with its top bit set is a power of 2, here
    // 2^-29 s. The counts written as nanoseconds then mean that many
    // 2^-29 s.
    let mut bytes = capture.pcapng();
    let option = [9u8, 0, 1, 0, 9, 0, 0, 0];
    let at = bytes
        .windows(8)
        .position(|w| w == option)
        .expect("the if_tsresol option");
    bytes[at + 4] = 0x80 | 29;
    let report = analyze_capture(&bytes, &[], Options::default()).expect("a capture");
    let expected = ((i128::from(START) * 1_000_000_000) >> 29) as i64;
    assert!(
        (report.capture.first_ns - expected).abs() <= 2,
        "{} against {expected}",
        report.capture.first_ns
    );
    assert_eq!(report.capture.frames, whole.capture.frames);
    // Finer than a nanosecond is not read, and the error says so.
    bytes[at + 4] = 0x80 | 30;
    match analyze_capture(&bytes, &[], Options::default()) {
        Err(CaptureError::Malformed(why)) => assert!(why.contains("if_tsresol"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_bound_that_is_this_tools_own_is_labelled_so() {
    let (capture, _, _) = clean();
    let report = analyze(&capture, &[]);
    let own: Vec<&str> = report
        .verdicts()
        .into_iter()
        .filter(|(_, v)| v.own_bound)
        .map(|(_, v)| v.check.as_str())
        .collect();
    for check in [
        "sequence",
        "continuity",
        "rtp_timestamp",
        "sdp_sample_rate",
        "ttl",
        "ptp_excess_traffic",
        "ptp_delay_responses",
        "ptp_leader_changes",
        "ptp_master_contested",
        "ptp_time_steps",
    ] {
        assert!(own.contains(&check), "{check} among {own:?}");
    }
    for check in [
        "sender_timing",
        "datagram_size",
        "dscp",
        "ptp_sync_interval",
    ] {
        assert!(!own.contains(&check), "{check}");
    }
    let text = report.to_string();
    assert!(text.contains("this tool's own bound"), "{text}");
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["streams"][0]["verdicts"][0]["own_bound"], true);
}

#[test]
fn the_timestamps_are_held_against_the_domain_the_description_names_and_no_other() {
    use anyway_stream_proto::sdp::StreamInfo;
    // Domain 110 with a capture clock 5 ms ahead, domain 111 (fewer
    // Syncs) with one 50 ms ahead. The stream's timestamps are domain
    // 111's time.
    let mut capture = Capture::default();
    let main = Leader {
        capture_minus_ptp_ns: 5 * MS,
        ..Leader::default()
    };
    let other = Leader {
        port: port(2),
        address: std::net::Ipv4Addr::new(192, 0, 2, 2).into(),
        grandmaster: clock(2),
        domain: 111,
        log_sync: -1,
        capture_minus_ptp_ns: 50 * MS,
        ..Leader::default()
    };
    main.run(&mut capture, START, 5 * SECOND);
    other.run(&mut capture, START, 5 * SECOND);
    let rtp = Rtp {
        first_timestamp: Rtp::default().timestamp_at(START + 100 * MS - 50 * MS),
        ..Rtp::default()
    };
    rtp.run(&mut capture, START + 100 * MS, 4000, |_| Some(2 * MS));
    let named = |domain: u8| -> String {
        StreamInfo {
            ref_clock: RefClock::Ptp {
                grandmaster: clock(2),
                domain,
            },
            ..rtp.info()
        }
        .to_sdp()
    };
    let report = analyze(&capture, &[&named(111)]);
    let s = &report.streams[0];
    let reference = s.time_reference.as_ref().unwrap();
    assert_eq!(reference.domain, Some(111));
    assert!(!reference.domain_assumed);
    let latency = s.timestamp_latency.unwrap();
    assert!((latency.mean_ns - 2.0e6).abs() < 1_000.0, "{latency:?}");
    assert_eq!(level(&s.verdicts, "rtp_timestamp"), Level::Pass);

    // A domain that is not in the capture: not held against another's.
    let report = analyze(&capture, &[&named(112)]);
    let s = &report.streams[0];
    assert!(s.time_reference.is_none(), "{:?}", s.time_reference);
    let v = verdict(&s.verdicts, "rtp_timestamp");
    assert_eq!(v.level, Level::NotMeasured);
    assert!(v.text.contains("domain 112"), "{}", v.text);

    // No description: the domain with the most Syncs, and said so.
    let report = analyze(&capture, &[]);
    let s = &report.streams[0];
    let reference = s.time_reference.as_ref().unwrap();
    assert_eq!(reference.domain, Some(110));
    assert!(reference.domain_assumed);
    assert!(
        verdict(&s.verdicts, "rtp_timestamp")
            .text
            .contains("the domain with the most Syncs")
    );
}

#[test]
fn sender_timing_does_not_pass_on_less_than_a_whole_period() {
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    rtp.run(&mut capture, START, 600, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let s = &report.streams[0];
    assert_eq!(s.sender_timing, Some(SenderTiming::Strict));
    let v = verdict(&s.verdicts, "sender_timing");
    assert_eq!(v.level, Level::NotMeasured, "{}", v.text);
    assert!(v.text.contains("less than one whole period"), "{}", v.text);
    assert_eq!(report.outcome, Outcome::NotJudged);
    // A fault shows however short the capture.
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 600, |n| {
        Some(if n == 300 { 20 * MS } else { 0 })
    });
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(
        level(&report.streams[0].verdicts, "sender_timing"),
        Level::Fail
    );
}

#[test]
fn descriptions_that_do_not_read_or_have_no_room_are_said() {
    let (mut capture, rtp, _) = clean();
    // A SAP announcement whose payload is not a session description.
    announce(
        &mut capture,
        START + 30 * MS,
        rtp.source,
        "v=0\r\nnot a description\r\n",
    );
    let report =
        analyze_capture(&capture.pcap(), &["neither is this"], Options::default()).unwrap();
    assert_eq!(report.capture.descriptions_unread, 2);
    assert_eq!(report.capture.descriptions_dropped, 0);
    let text = report.to_string();
    assert!(
        text.contains("2 session description(s) did not read"),
        "{text}"
    );

    // 4200 descriptions of as many streams: 4096 are kept.
    let mut analyzer = anyway_analyzer::Analyzer::new(Options::default());
    for n in 0..4200u32 {
        let mut info = rtp.info();
        info.destination = std::net::Ipv4Addr::new(239, 80, (n >> 8) as u8, n as u8);
        analyzer.describe(&info.to_sdp()).unwrap();
    }
    let report = analyzer.report();
    assert_eq!(report.capture.descriptions_dropped, 104);
    assert!(
        report
            .to_string()
            .contains("104 session description(s) were left out")
    );
}

#[test]
fn the_path_delay_is_a_series_and_a_level_that_moves_is_a_jump() {
    // 100 us each way for 40 s, then 400 us: the path changed.
    let mut capture = Capture::default();
    let near = Leader {
        capture_minus_ptp_ns: 3 * MS,
        ..Leader::default()
    };
    near.run(&mut capture, START, 40 * SECOND);
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    assert_eq!(p.path_delays.len(), 1);
    let path = &p.path_delays[0];
    assert_eq!(path.requester, format!("{}-1", clock(0x20)));
    assert_eq!(path.delay.spread.count, 40);
    assert_eq!(
        (path.delay.spread.min_ns, path.delay.spread.max_ns),
        (100_000, 100_000)
    );
    assert_eq!(path.delay.points.len(), 40);
    assert_eq!(level(&p.verdicts, "ptp_path_delay_jumps"), Level::Pass);

    let far = Leader {
        path_ns: 400_000,
        ..near.clone()
    };
    far.run_numbered(&mut capture, START + 40 * SECOND, 40 * SECOND, 1000);
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    let path = &p.path_delays[0];
    assert_eq!(path.delay.spread.count, 80);
    assert_eq!(path.delay.jump_count, 1, "{:?}", path.delay.jumps);
    let jump = path.delay.jumps[0];
    assert_eq!((jump.from_ns, jump.to_ns), (100_000, 400_000));
    assert_eq!(jump.at_ns, START + 40 * SECOND + 50 * MS + 800_000);
    let v = verdict(&p.verdicts, "ptp_path_delay_jumps");
    assert_eq!(v.level, Level::Warn);
    assert!(
        v.text.contains("100.0 µs") && v.text.contains("400.0 µs"),
        "{}",
        v.text
    );

    // Too few exchanges to say.
    let mut short = Capture::default();
    near.run(&mut short, START, 5 * SECOND);
    let report = analyze(&short, &[]);
    assert_eq!(
        level(&report.ptp[0].verdicts, "ptp_path_delay_jumps"),
        Level::NotMeasured
    );
}

#[test]
fn peer_delay_exchanges_give_a_series_for_each_requester() {
    let report = peer_delay_exchanges(
        Leader::default(),
        FOLLOWER_ADDRESS.into(),
        LEADER_ADDRESS.into(),
        ptp::PDELAY_MULTICAST.into(),
    );
    assert_eq!(report.capture.ipv6, 0);
}

/// The same over IPv6: senders (documentation addresses) to FF02::6B (IEEE 1588-2019
/// Annex D), beside a leader on FF0E::181.
#[test]
fn peer_delay_over_ipv6_gives_the_same_series() {
    let leader = Leader {
        address: "2001:db8::1".parse().unwrap(),
        ..Leader::default()
    };
    let report = peer_delay_exchanges(
        leader,
        "2001:db8::20".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
        "ff02::6b".parse().unwrap(),
    );
    assert_eq!(report.capture.ipv6, report.capture.datagrams);
    // The leader's own Delay_Req exchanges, over IPv6, are a series too.
    assert!(report.ptp[0].path_delays.iter().any(|d| d.mechanism
        == anyway_analyzer::ptp::DelayMechanism::EndToEnd
        && d.delay.spread.count > 0));
}

fn peer_delay_exchanges(
    leader: Leader,
    requester_address: std::net::IpAddr,
    responder_address: std::net::IpAddr,
    group: std::net::IpAddr,
) -> Report {
    let mut capture = Capture::default();
    leader.run(&mut capture, START, 5 * SECOND);
    let requester = port(0x30);
    let responder = port(0x31);
    for n in 0..20u16 {
        let asked = START + i64::from(n) * SECOND / 4;
        // The link is 2 us each way until the 12th exchange, then 9 us;
        // the responder turns each request round in 50 us (one step:
        // the turnaround is in the correction field).
        let link = if n < 12 { 2_000 } else { 9_000 };
        let header = |source, correction_ns: i64| Header {
            message_type: 0,
            domain: DOMAIN,
            flags: 0,
            correction: correction_ns << 16,
            source,
            sequence_id: n,
            log_interval: 0x7f,
        };
        let request = ptp::write(&header(requester, 0), &Message::PdelayReq { origin_ns: 0 });
        capture.udp(
            asked,
            requester_address,
            group,
            ptp::EVENT_PORT,
            46,
            &request.expect("a body"),
        );
        let response = ptp::write(
            &header(responder, 50_000),
            &Message::PdelayResp {
                request_receipt_ns: 0,
                requesting: requester,
            },
        );
        capture.udp(
            asked + 50_000 + 2 * link,
            responder_address,
            group,
            ptp::EVENT_PORT,
            46,
            &response.expect("a body"),
        );
    }
    let report = analyze(&capture, &[]);
    let p = &report.ptp[0];
    let path = p
        .path_delays
        .iter()
        .find(|d| d.requester == format!("{}-1", clock(0x30)))
        .expect("the requester's series");
    assert_eq!(
        path.mechanism,
        anyway_analyzer::ptp::DelayMechanism::PeerToPeer
    );
    assert_eq!(path.delay.spread.count, 20);
    assert_eq!(
        (path.delay.spread.min_ns, path.delay.spread.max_ns),
        (2_000, 9_000)
    );
    assert_eq!(path.delay.jump_count, 1);
    assert_eq!(
        (path.delay.jumps[0].from_ns, path.delay.jumps[0].to_ns),
        (2_000, 9_000)
    );
    assert_eq!(level(&p.verdicts, "ptp_path_delay_jumps"), Level::Warn);
    report
}

/// `capture` as a capture clock that steps by `step` at `at` would have
/// stamped it: every frame from then on is stamped that much later.
fn stepped(mut capture: Capture, at: i64, step: i64) -> Capture {
    capture.frames.sort_by_key(|(t, _)| *t);
    for (t, _) in &mut capture.frames {
        if *t >= at {
            *t += step;
        }
    }
    capture.as_put = true;
    capture
}

#[test]
fn a_capture_clock_step_the_ptp_saw_is_not_held_against_the_stream_or_the_leader() {
    for step in [30 * MS, 300 * MS, -50 * MS, 3 * SECOND, -3 * SECOND] {
        let (capture, rtp, _) = clean();
        let capture = stepped(capture, START + 2 * SECOND + 500 * MS + 60_000, step);
        let report = analyze(&capture, &[]);
        let s = &report.streams[0];
        let p = &report.ptp[0];
        assert_eq!(p.time_step_count, 1, "step {step}");
        assert_eq!(p.time_steps[0].by_ns, -step, "step {step}");
        assert_eq!(s.measures.sequence.lost, 0, "step {step}");
        assert_eq!(s.measures.clock_steps, 1, "step {step}");
        assert_eq!(s.measures.discontinuities, 0, "step {step}");
        let v = verdict(&s.verdicts, "sender_timing");
        assert_eq!(v.level, Level::Pass, "step {step}: {}", v.text);
        assert_eq!(s.sender_timing, Some(SenderTiming::Strict), "step {step}");
        let v = verdict(&s.verdicts, "sdp_sample_rate");
        assert_eq!(v.level, Level::Pass, "step {step}: {}", v.text);
        let hz = s.measures.measured_rate_hz.unwrap();
        assert!((hz - 48_000.0).abs() < 1.0, "step {step}: {hz}");
        let v = verdict(&s.verdicts, "continuity");
        assert!(v.text.contains("clock stepped 1 time"), "{}", v.text);
        // The timestamps are held against the leader's time on each
        // side of the step: 2 packet times and 300 us after.
        let v = verdict(&s.verdicts, "rtp_timestamp");
        assert_eq!(v.level, Level::Pass, "step {step}: {}", v.text);
        let latency = s.timestamp_latency.as_ref().unwrap();
        assert!(
            (latency.mean_ns - 2.3e6).abs() < 0.2e6
                && (latency.min_ns - 2_300_000).abs() < 200_000
                && (latency.max_ns - 2_300_000).abs() < 200_000,
            "step {step}: {latency:?}"
        );
        // And the leader's own intervals are not measured across it.
        for check in [
            "ptp_sync_interval",
            "ptp_announce_interval",
            "ptp_excess_traffic",
        ] {
            let v = verdict(&p.verdicts, check);
            assert_ne!(v.level, Level::Fail, "step {step}: {}", v.text);
            assert_ne!(v.level, Level::Warn, "step {step}: {}", v.text);
        }
        let _ = rtp;
    }
}

#[test]
fn a_shift_of_the_stream_alone_is_still_the_streams() {
    // The leader's time and the capture clock agree throughout; the
    // sender's packets come 30 ms later from the 2500th on.
    let mut capture = Capture::default();
    let leader = Leader {
        capture_minus_ptp_ns: 5 * MS,
        ..Leader::default()
    };
    leader.run(&mut capture, START, 5 * SECOND);
    let rtp = Rtp {
        first_timestamp: Rtp::default().timestamp_at(START + 100 * MS - 5 * MS),
        ..Rtp::default()
    };
    rtp.run(&mut capture, START + 100 * MS, 4500, |n| {
        Some(2 * MS + 300_000 + if n >= 2500 { 30 * MS } else { 0 })
    });
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let s = &report.streams[0];
    assert_eq!(report.ptp[0].time_step_count, 0);
    assert_eq!(s.measures.clock_steps, 0);
    assert_eq!(level(&s.verdicts, "sender_timing"), Level::Fail);
}

#[test]
fn a_capture_clock_that_drifts_does_not_move_the_timestamps_against_the_leader() {
    // The capture clock runs 50 ppm fast against the leader for 200 s:
    // 10 ms by the end. The stream's timestamps are the leader's time,
    // and its packets are seen 2 ms after it throughout.
    let mut capture = Capture::default();
    let leader = Leader::default();
    let drift = |at: i64| (at - START) / 20_000;
    let mut n = 0u16;
    let mut at = START;
    while at < START + 200 * SECOND {
        let here = Leader {
            capture_minus_ptp_ns: drift(at),
            ..leader.clone()
        };
        if n.is_multiple_of(16) {
            here.announce(&mut capture, at, n / 16);
        }
        here.sync(&mut capture, at + 10 * MS, n);
        if n % 8 == 4 {
            here.delay(&mut capture, at + 50 * MS, port(0x20), n / 8, true);
        }
        n += 1;
        at += 125 * MS;
    }
    let rtp = Rtp {
        frames: 192,
        channels: 1,
        bytes_per_sample: 2,
        first_timestamp: Rtp::default().timestamp_at(START + SECOND),
        ..Rtp::default()
    };
    for n in 0..49_000u32 {
        let sampled = START + SECOND + i64::from(n) * rtp.packet_time_ns();
        let seen = sampled + 2 * MS;
        rtp.put(&mut capture, n, seen + drift(seen));
    }
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let s = &report.streams[0];
    let v = verdict(&s.verdicts, "rtp_timestamp");
    assert_eq!(v.level, Level::Pass, "{}", v.text);
    let latency = s.timestamp_latency.as_ref().unwrap();
    assert!(
        (latency.mean_ns - 2.0e6).abs() < 0.1e6
            && (latency.min_ns - 2_000_000).abs() < 150_000
            && (latency.max_ns - 2_000_000).abs() < 150_000,
        "{latency:?}"
    );
}

/// A datagram to `rtp`'s address that reads as an RTP packet of another
/// synchronisation source.
fn junk(capture: &mut Capture, rtp: &Rtp, at: i64, ssrc: u32, sequence: u16) {
    let other = Rtp {
        ssrc,
        first_sequence: sequence,
        first_timestamp: ssrc.wrapping_mul(2_654_435_761),
        ..rtp.clone()
    };
    other.put(capture, 0, at);
}

#[test]
fn junk_sources_to_a_described_address_do_not_hide_its_stream() {
    // 6000 synchronisation sources, a packet each, to the address a
    // description names: before the stream begins and while it runs.
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    for n in 0..6000u32 {
        let at = START + i64::from(n) * 700_000;
        junk(&mut capture, &rtp, at, 0x9000_0000 + n, n as u16);
    }
    rtp.run(&mut capture, START + SECOND, 4000, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.streams.len(), 1, "{:?}", report.capture);
    let s = &report.streams[0];
    assert_eq!(s.measures.ssrc, rtp.ssrc);
    assert_eq!(s.measures.packets, 4000);
    assert_eq!(level(&s.verdicts, "sequence"), Level::Pass);
    assert_eq!(report.capture.flows_not_followed, 0);
    assert!(report.capture.flows_evicted > 0);
    assert_eq!(report.capture.other_udp, 6000);
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.len() < 100_000, "{} bytes of JSON", json.len());
}

#[test]
fn many_short_streams_do_not_keep_a_later_one_out_or_swell_the_report() {
    // 5000 sources, one after another over 15 s, that each send three
    // packets in order, as a stream does, and stop; then the stream
    // described.
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    for n in 0..5000u32 {
        let short = Rtp {
            ssrc: 0x9000_0000 + n,
            ..rtp.clone()
        };
        short.run(&mut capture, START + i64::from(n) * 3 * MS, 3, |_| Some(0));
    }
    rtp.run(&mut capture, START + 30 * SECOND, 4000, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let s = report
        .streams
        .iter()
        .find(|s| s.measures.ssrc == rtp.ssrc)
        .expect("the stream described is followed and reported");
    assert_eq!(s.measures.packets, 4000);
    assert_eq!(report.streams.len(), anyway_analyzer::STREAMS_REPORTED_MAX);
    let c = &report.capture;
    assert!(c.streams_evicted > 0, "{c:?}");
    assert!(c.streams_not_reported > 0, "{c:?}");
    // Every packet is counted, reported with its stream or not.
    assert_eq!(c.flows_not_followed, 0, "{c:?}");
    assert_eq!(c.rtp, 15_000 + 4000, "{c:?}");
    assert_eq!(c.rtp + c.other_udp + c.flows_not_followed, c.datagrams);
    // What is left out is said, and is not a pass.
    assert!(report.worst >= Level::Warn);
    let text = report.to_string();
    assert!(text.contains("not reported one by one"), "{text}");
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.len() < 2_000_000, "{} bytes of JSON", json.len());
}

#[test]
fn every_level_given_by_a_bound_of_the_tools_own_is_marked() {
    // A leader that misses three Syncs in a row: the longest interval
    // is over twice the stated one, which warns by this tool's bound.
    let mut capture = Capture::default();
    let leader = Leader::default();
    for n in 0..80u16 {
        if n % 16 == 0 {
            leader.announce(&mut capture, START + i64::from(n) * 125 * MS, n / 16);
        }
        if !(40..43).contains(&n) {
            leader.sync(&mut capture, START + i64::from(n) * 125 * MS + 10 * MS, n);
        }
    }
    // A stream with a packet of another size among its packets, seen
    // for less than one whole period of the delay factor.
    let rtp = Rtp::default();
    rtp.run(&mut capture, START, 400, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let v = verdict(&report.ptp[0].verdicts, "ptp_sync_interval");
    assert_eq!(v.level, Level::Warn, "{}", v.text);
    assert!(v.own_bound, "{}", v.text);
    assert!(v.text.contains("this tool"), "{}", v.text);
    let v = verdict(&report.streams[0].verdicts, "sender_timing");
    assert_eq!(v.level, Level::NotMeasured, "{}", v.text);
    assert!(v.own_bound, "{}", v.text);
    // A level a clause gives is not marked.
    let (capture, _, _) = clean();
    let report = analyze(&capture, &[]);
    let v = verdict(&report.ptp[0].verdicts, "ptp_sync_interval");
    assert_eq!(v.level, Level::Pass, "{}", v.text);
    assert!(!v.own_bound, "{}", v.text);
    let v = verdict(&report.streams[0].verdicts, "sender_timing");
    assert_eq!(v.level, Level::Pass);
    assert!(!v.own_bound);
    for name in anyway_analyzer::OWN_BOUNDS_IN_PART {
        assert!(!anyway_analyzer::OWN_BOUNDS.contains(&name));
    }
}

#[test]
fn an_outage_of_about_a_cycle_of_sequence_numbers_fails_as_its_loss() {
    // 125 us packets: the sequence numbers go round in 8.2 s.
    for lost in [62_000u32, 65_536, 70_000, 90_000] {
        let mut capture = Capture::default();
        let rtp = Rtp {
            frames: 6,
            ..Rtp::default()
        };
        rtp.run(&mut capture, START, 4000 + lost + 4000, |n| {
            (!(4000..4000 + lost).contains(&n)).then_some(0)
        });
        let report = analyze(&capture, &[&rtp.info().to_sdp()]);
        let s = &report.streams[0];
        let q = &s.measures.sequence;
        assert_eq!(
            (q.lost, q.duplicates, q.reordered, q.restarts),
            (u64::from(lost), 0, 0, 0),
            "{lost} lost"
        );
        assert_eq!(level(&s.verdicts, "sequence"), Level::Fail, "{lost} lost");
        assert_eq!(report.worst, Level::Fail, "{lost} lost");
        assert_eq!(level(&s.verdicts, "sdp_sample_rate"), Level::Pass);
    }
}

#[test]
fn a_described_stream_that_loses_every_other_packet_from_its_start_fails_as_loss() {
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    rtp.run(&mut capture, START, 4000, |n| (n % 2 == 0).then_some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.streams.len(), 1, "{report}");
    let s = &report.streams[0];
    assert_eq!(s.measures.packets, 2000);
    assert_eq!(s.measures.sequence.lost, 1999);
    assert_eq!(level(&s.verdicts, "sequence"), Level::Fail);
    assert_eq!(report.worst, Level::Fail);
    assert_eq!(report.outcome, Outcome::Fail);
    // With no description it is found too.
    let report = analyze(&capture, &[]);
    assert_eq!(report.streams.len(), 1, "{report}");
    assert_eq!(report.streams[0].measures.sequence.lost, 1999);
    assert_eq!(report.outcome, Outcome::Fail);

    // Two legs, one losing every other packet: both are streams, the
    // loss is counted on its leg.
    let mut capture = Capture::default();
    let second = Rtp {
        source: std::net::Ipv4Addr::new(198, 51, 100, 10).into(),
        destination: std::net::Ipv4Addr::new(239, 70, 1, 1).into(),
        ..Rtp::default()
    };
    rtp.run(&mut capture, START, 4000, |_| Some(0));
    second.run(&mut capture, START + 2 * MS, 4000, |n| {
        (n % 2 == 0).then_some(0)
    });
    let report = analyze(&capture, &[&rtp.info().to_sdp(), &second.info().to_sdp()]);
    assert_eq!(report.streams.len(), 2, "{report}");
    let lossy = report
        .streams
        .iter()
        .find(|s| s.measures.destination == second.destination)
        .unwrap();
    assert_eq!(lossy.measures.sequence.lost, 1999);
    assert_eq!(report.outcome, Outcome::Fail);
}

#[test]
fn packets_at_a_described_address_that_make_no_stream_are_a_verdict_of_their_own() {
    // Packets whose numbers follow no order, from one source, to the
    // address a description names: no stream can be followed.
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    for n in 0..500u32 {
        let wild = Rtp {
            first_sequence: (n.wrapping_mul(40_503) % 65_536) as u16,
            first_timestamp: n.wrapping_mul(2_654_435_761),
            ..rtp.clone()
        };
        wild.run(&mut capture, START + i64::from(n) * MS, 1, |_| Some(0));
    }
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.streams.len(), 0, "{report}");
    let v = verdict(&report.capture_verdicts, "described_traffic");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("500 packet"), "{}", v.text);
    assert_eq!(report.worst, Level::Fail);
    assert_eq!(report.outcome, Outcome::Fail);
    assert!(report.to_string().contains("described_traffic"), "{report}");

    // A good stream, and a packet each from 50 other sources to its
    // address: the stream passes its checks, and the packets that were
    // not judged are a warning, not nothing.
    let mut capture = Capture::default();
    for n in 0..50u32 {
        junk(
            &mut capture,
            &rtp,
            START + i64::from(n) * 7 * MS,
            0x9000_0000 + n,
            n as u16,
        );
    }
    rtp.run(&mut capture, START, 4000, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.streams.len(), 1);
    let v = verdict(&report.capture_verdicts, "described_traffic");
    assert_eq!(v.level, Level::Warn, "{}", v.text);
    assert!(v.text.contains("50 packet"), "{}", v.text);
    assert_eq!(report.outcome, Outcome::Warn);

    // Nothing but the stream: no such verdict.
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 4000, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert!(
        report.capture_verdicts.is_empty(),
        "{:?}",
        report.capture_verdicts
    );
}

#[test]
fn a_second_source_at_a_described_address_is_a_warning() {
    // The sender begins again with another source identifier, with no
    // pause: two streams, each clean, at the one address described.
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    rtp.run(&mut capture, START, 3000, |_| Some(0));
    let again = Rtp {
        ssrc: 0x0bad_cafe,
        first_sequence: 3000,
        first_timestamp: 3000 * 48,
        ..Rtp::default()
    };
    again.run(&mut capture, START + 3 * SECOND, 3000, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.streams.len(), 2);
    let v = verdict(&report.capture_verdicts, "described_sources");
    assert_eq!(v.level, Level::Warn, "{}", v.text);
    assert!(v.own_bound);
    assert_eq!(report.outcome, Outcome::Warn);
}

#[test]
fn of_more_streams_than_are_listed_the_worst_are_listed_first() {
    // 300 streams: 299 long and clean, and one short one that lost
    // packets, which has the fewest packets of all.
    let mut capture = Capture::default();
    for n in 0..300u32 {
        let stream = Rtp {
            ssrc: 0x5000_0000 + n,
            destination: std::net::Ipv4Addr::new(239, 71, (n / 250) as u8, (n % 250) as u8 + 1)
                .into(),
            ..Rtp::default()
        };
        match n {
            150 => stream.run(&mut capture, START, 40, |n| (n % 4 != 1).then_some(0)),
            _ => stream.run(&mut capture, START, 60, |_| Some(0)),
        }
    }
    let report = analyze(&capture, &[]);
    assert_eq!(report.streams.len(), anyway_analyzer::STREAMS_REPORTED_MAX);
    assert_eq!(report.capture.streams_not_reported, 44);
    let lossy = report
        .streams
        .iter()
        .find(|s| s.measures.ssrc == 0x5000_0000 + 150)
        .expect("the stream that lost packets is listed");
    assert_eq!(lossy.measures.sequence.lost, 10);
    assert_eq!(report.worst, Level::Fail);
    assert_eq!(report.outcome, Outcome::Fail);
    let v = verdict(&report.capture_verdicts, "streams_left_out");
    assert_eq!(v.level, Level::Warn);
}

#[test]
fn a_capture_with_nothing_to_judge_is_not_judged() {
    // Datagrams that are no stream and no PTP.
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    for n in 0..5u32 {
        junk(
            &mut capture,
            &rtp,
            START + i64::from(n) * MS,
            n,
            (n * 9000) as u16,
        );
    }
    let report = analyze(&capture, &[]);
    assert_eq!(report.worst, Level::NotMeasured);
    assert_eq!(report.outcome, Outcome::NotJudged);
    // A clean stream and leader are judged, and good.
    let (capture, _, _) = clean();
    let report = analyze(&capture, &[]);
    assert_eq!(report.outcome, Outcome::Good, "{report}");
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["outcome"], "good");
}

#[test]
fn with_no_ptp_a_break_says_a_stall_and_a_clock_step_cannot_be_told_apart() {
    let mut capture = Capture::default();
    let rtp = Rtp::default();
    // Every packet from 2000 on is seen 3 s later: the sender stalled,
    // or the capture's clock stepped.
    rtp.run(&mut capture, START, 4000, |n| {
        Some(if n < 2000 { 0 } else { 3 * SECOND })
    });
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    let v = verdict(&report.streams[0].verdicts, "continuity");
    assert_eq!(v.level, Level::Warn);
    assert!(v.text.contains("cannot be told apart"), "{}", v.text);
    assert_ne!(report.outcome, Outcome::Good);
    // With a leader's Syncs in the capture nothing of the kind is said.
    let (capture, _, _) = clean();
    let report = analyze(&capture, &[]);
    assert!(!report.to_string().contains("cannot be told apart"));
}

/// A small generator of numbers, the same on every run.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The rule the reviews kept finding broken in a new place, held for
/// captures: a described stream with a fault put in (packets lost from
/// the start or later, a stall or a step of the capture's clock, another
/// source in its place, packets in no order) is never "good", whatever
/// the fault's size and place; and the same stream with no fault is.
#[test]
fn no_capture_with_a_fault_reads_good() {
    let rtp = Rtp::default();
    let sdp = rtp.info().to_sdp();
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 6000, |_| Some(0));
    assert_eq!(analyze(&capture, &[&sdp]).outcome, Outcome::Good);

    // Two legs described, both there: good, so the faults below are
    // not caught by failing every pair.
    let leg = second_leg();
    let leg_sdp = leg.info().to_sdp();
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 6000, |_| Some(0));
    leg.run(&mut capture, START + MS / 2, 6000, |_| Some(0));
    assert_eq!(analyze(&capture, &[&sdp, &leg_sdp]).outcome, Outcome::Good);

    let mut dice = Dice(0x5eed);
    for run in 0..700u32 {
        let mut capture = Capture::default();
        let kind = dice.below(14);
        let at = dice.below(5000) as u32;
        let mut given = vec![sdp.as_str()];
        // Frames cut short leave the capture not judged: not good, and
        // not a warning.
        let mut not_judged = false;
        let what = match kind {
            0 => {
                // One packet in `every` lost from `at` on, or from the start.
                let every = 2 + dice.below(40) as u32;
                let from = if dice.below(2) == 0 {
                    0
                } else {
                    at.min(5000 - every)
                };
                rtp.run(&mut capture, START, 6000, |n| {
                    (n < from || n % every != 1).then_some(0)
                });
                format!("1 in {every} lost from {from}")
            }
            1 => {
                // A burst lost, with packets after it (a stream that
                // only ends early has no fault to see).
                let at = at.clamp(1, 5990);
                let length = 1 + dice.below(u64::from(5999 - at)) as u32;
                rtp.run(&mut capture, START, 6000, |n| {
                    (n < at || n >= at + length).then_some(0)
                });
                format!("{length} lost at {at}")
            }
            2 | 3 => {
                // Every packet from `at` on seen later (a stall, or the
                // clock forward) or earlier (the clock back).
                let size = (20 + dice.below(5000) as i64) * MS;
                let step = if kind == 2 { size } else { -size };
                let at = at.max(1);
                rtp.run(&mut capture, START + 6 * SECOND, 6000, |n| {
                    Some(if n < at { 0 } else { step })
                });
                format!("arrivals step {step} ns at {at}")
            }
            4 => {
                // Another source takes over, with or without a pause.
                let at = at.max(1);
                let pause = dice.below(3) as i64 * 700 * MS;
                rtp.run(&mut capture, START, at, |_| Some(0));
                let other = Rtp {
                    ssrc: 0x7000_0000 + run,
                    first_sequence: dice.below(65_536) as u16,
                    first_timestamp: dice.next() as u32,
                    ..Rtp::default()
                };
                other.run(
                    &mut capture,
                    START + i64::from(at) * MS + pause,
                    6000 - at,
                    |_| Some(0),
                );
                format!("another source from {at} after {pause} ns")
            }
            6 => {
                // The stream ends early, and the capture goes on.
                let count = 1100 + dice.below(3700) as u32;
                rtp.run(&mut capture, START, count, |_| Some(0));
                goes_on_to(&mut capture, 6);
                format!("ends after {count} packets of 6 s")
            }
            7 => {
                // Two legs described: the second absent, or dying.
                given.push(&leg_sdp);
                rtp.run(&mut capture, START, 6000, |_| Some(0));
                let count = match dice.below(2) {
                    0 => 0,
                    _ => 1100 + dice.below(3700) as u32,
                };
                leg.run(&mut capture, START + MS / 2, count, |_| Some(0));
                format!("second leg with {count} of 6000 packets")
            }
            8 => {
                // The stream changes shape: from `at` on, one packet in
                // `every` has six channels, or another payload type.
                let every = 1 + dice.below(400) as u32;
                let odd = match dice.below(2) {
                    0 => Rtp {
                        channels: 6,
                        ..Rtp::default()
                    },
                    _ => Rtp {
                        payload_type: 98,
                        ..Rtp::default()
                    },
                };
                let at = at.min(5999);
                for n in 0..6000 {
                    let shape = if n >= at && (n - at).is_multiple_of(every) {
                        &odd
                    } else {
                        &rtp
                    };
                    shape.put(&mut capture, n, START + i64::from(n) * MS);
                }
                format!("1 in {every} of another shape from {at}")
            }
            9 => {
                // Frames cut short by a snap length: all, or one in some.
                rtp.run(&mut capture, START, 6000, |_| Some(0));
                let every = 1 + dice.below(3000) as usize;
                let length = 60 + dice.below(200) as usize;
                for (n, (_, frame)) in capture.frames.iter_mut().enumerate() {
                    if n % every == 0 {
                        frame.truncate(length);
                    }
                }
                not_judged = true;
                format!("1 frame in {every} cut to {length} bytes")
            }
            10 => {
                // A fault of the PTP beside a stream that is good: the
                // leader changes, its identity is used from another
                // address, or its time steps.
                let (clean, _, leader) = clean();
                capture = clean;
                given.clear();
                let when = START + (1 + dice.below(3) as i64) * SECOND + MS;
                match dice.below(3) {
                    0 => {
                        let two = Leader {
                            port: port(2),
                            address: std::net::Ipv4Addr::new(192, 0, 2, 2).into(),
                            grandmaster: clock(2),
                            ..leader
                        };
                        two.run(&mut capture, START + 5 * SECOND, 5 * SECOND);
                        "the leader changes".to_string()
                    }
                    1 => {
                        let other = Leader {
                            address: std::net::Ipv4Addr::new(192, 0, 2, 66).into(),
                            ..leader
                        };
                        other.announce(&mut capture, when, 500);
                        "the leader's identity from another address".to_string()
                    }
                    _ => {
                        let stepped = Leader {
                            capture_minus_ptp_ns: leader.capture_minus_ptp_ns
                                - (2 + dice.below(50) as i64) * MS,
                            ..leader
                        };
                        stepped.run_numbered(&mut capture, START + 5 * SECOND, 5 * SECOND, 1000);
                        "the leader's time steps".to_string()
                    }
                }
            }
            12 => {
                // The stream, or the second of two described legs,
                // comes late: the capture began without it.
                let late = 1100 + dice.below(3700) as u32;
                let behind = |of: &Rtp| Rtp {
                    first_sequence: of.first_sequence.wrapping_add(late as u16),
                    first_timestamp: of.first_timestamp.wrapping_add(late * of.frames),
                    ..of.clone()
                };
                let from = START + i64::from(late) * MS;
                match dice.below(2) {
                    0 => {
                        goes_on_to(&mut capture, 0);
                        behind(&rtp).run(&mut capture, from, 6000 - late, |_| Some(0));
                        format!("begins {late} ms into 6 s")
                    }
                    _ => {
                        given.push(&leg_sdp);
                        rtp.run(&mut capture, START, 6000, |_| Some(0));
                        behind(&leg).run(&mut capture, from + MS / 2, 6000 - late, |_| Some(0));
                        format!("second leg begins {late} ms into 6 s")
                    }
                }
            }
            13 => {
                // Not described, two sources at one address: one dies
                // while the other runs all along, or one stops and the
                // other comes after a silence.
                given.clear();
                let other = Rtp {
                    ssrc: 0x7000_0000 + run,
                    first_sequence: dice.below(65_536) as u16,
                    first_timestamp: dice.next() as u32,
                    ..Rtp::default()
                };
                let count = 1100 + dice.below(2500) as u32;
                rtp.run(&mut capture, START, count, |_| Some(0));
                match dice.below(2) {
                    0 => {
                        other.run(&mut capture, START + MS / 3, 6000, |_| Some(0));
                        format!("one of two sources dies after {count} packets")
                    }
                    _ => {
                        let silent = 1100 + dice.below(1200) as u32;
                        other.run(
                            &mut capture,
                            START + i64::from(count + silent) * MS,
                            6000 - count - silent,
                            |_| Some(0),
                        );
                        format!("silent for {silent} ms after {count} packets, then another source")
                    }
                }
            }
            _ => {
                // The numbering in no order from the start.
                let count = 2 + dice.below(400) as u32;
                for n in 0..count {
                    let wild = Rtp {
                        first_sequence: dice.below(65_536) as u16,
                        first_timestamp: dice.next() as u32,
                        ..Rtp::default()
                    };
                    wild.run(&mut capture, START + i64::from(n) * MS, 1, |_| Some(0));
                }
                format!("{count} packets in no order")
            }
        };
        let report = analyze(&capture, &given);
        match not_judged {
            true => assert_eq!(
                report.outcome,
                Outcome::NotJudged,
                "run {run} ({what}):\n{report}"
            ),
            false => {
                assert!(
                    matches!(report.outcome, Outcome::Warn | Outcome::Fail),
                    "run {run} ({what}) reads {:?}:\n{report}",
                    report.outcome
                );
                assert!(report.worst >= Level::Warn, "run {run} ({what})");
            }
        }
    }
}

// The fourth review: what a judgement was not told.

fn second_leg() -> Rtp {
    Rtp {
        source: std::net::Ipv4Addr::new(198, 51, 100, 10).into(),
        destination: std::net::Ipv4Addr::new(239, 70, 1, 1).into(),
        ..Rtp::default()
    }
}

/// A leader for `seconds`, so that a capture goes on when a stream stops.
fn leader_for(capture: &mut Capture, seconds: i64) {
    Leader::default().run(capture, START, seconds * SECOND);
}

/// One datagram that is no stream's, `seconds` after the start: the
/// capture goes on to there.
fn goes_on_to(capture: &mut Capture, seconds: i64) {
    capture.udp(
        START + seconds * SECOND,
        SENDER,
        std::net::Ipv4Addr::new(192, 0, 2, 99),
        9,
        0,
        &[0; 4],
    );
}

fn capture_verdict<'a>(report: &'a Report, check: &str) -> &'a Verdict {
    verdict(&report.capture_verdicts, check)
}

/// A description that was given and whose stream is not in the capture
/// fails: the stream that was asked about is absent. One that was only
/// announced in the capture (SAP tells of every stream on the network,
/// and a capture holds the ones that reach its port) is said, and is
/// neither a failure nor a pass.
#[test]
fn a_described_stream_that_is_absent_fails() {
    let rtp = Rtp::default();
    // Only PTP in the capture.
    let mut capture = Capture::default();
    leader_for(&mut capture, 5);
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.outcome, Outcome::Fail, "{report}");
    let v = capture_verdict(&report, "described_absent");
    assert_eq!(v.level, Level::Fail);
    assert!(v.text.contains("239.69.1.1:5004"), "{}", v.text);
    // Nothing at all in the capture but the description.
    let report = analyze(&Capture::default(), &[&rtp.info().to_sdp()]);
    assert_eq!(report.outcome, Outcome::Fail, "{report}");

    // Two legs described, the second absent.
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 4000, |_| Some(0));
    let report = analyze(
        &capture,
        &[&rtp.info().to_sdp(), &second_leg().info().to_sdp()],
    );
    assert_eq!(report.outcome, Outcome::Fail, "{report}");
    let v = capture_verdict(&report, "described_absent");
    assert!(v.text.contains("239.70.1.1:5004"), "{}", v.text);
    assert!(!v.text.contains("239.69.1.1:5004"), "{}", v.text);

    // Announced in the capture and absent: said, and not held against
    // the stream that is there.
    let (mut capture, _, _) = clean();
    announce(
        &mut capture,
        START + 40 * MS,
        second_leg().source,
        &second_leg().info().to_sdp(),
    );
    let report = analyze(&capture, &[]);
    let v = capture_verdict(&report, "described_absent");
    assert_eq!(v.level, Level::NotMeasured, "{}", v.text);
    assert!(!v.required);
    assert_eq!(report.outcome, Outcome::Good, "{report}");
    assert!(
        report
            .checks_not_made
            .iter()
            .any(|c| c.contains("described_absent")),
        "{:?}",
        report.checks_not_made
    );
}

/// A stream that ends more than a second before the capture does: a
/// failure when it is described or a leg of a pair, a warning when
/// nothing says it should have gone on. One that another source takes
/// over from did not end: that is the warning of more than one source.
#[test]
fn a_stream_that_ends_before_the_capture_does_is_said() {
    let rtp = Rtp::default();
    let sdp = rtp.info().to_sdp();
    // Described, dies at 2 s of a 6 s capture.
    let mut capture = Capture::default();
    goes_on_to(&mut capture, 6);
    rtp.run(&mut capture, START, 2000, |_| Some(0));
    let report = analyze(&capture, &[&sdp]);
    let v = verdict(&report.streams[0].verdicts, "ended_early");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("4.0 s before"), "{}", v.text);
    assert_eq!(report.outcome, Outcome::Fail);
    // Not described: a warning.
    let report = analyze(&capture, &[]);
    assert_eq!(
        level(&report.streams[0].verdicts, "ended_early"),
        Level::Warn
    );
    assert_eq!(report.outcome, Outcome::Warn);
    // It ends with the capture, or within a second of its end: no verdict.
    let mut capture = Capture::default();
    goes_on_to(&mut capture, 5);
    rtp.run(&mut capture, START, 4300, |_| Some(0));
    let report = analyze(&capture, &[&sdp]);
    assert!(
        report.streams[0]
            .verdicts
            .iter()
            .all(|v| v.check != "ended_early"),
        "{report}"
    );
    assert_eq!(report.outcome, Outcome::Good, "{report}");

    // A pair, the second leg dying half way: that leg fails, described
    // or not.
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 4000, |_| Some(0));
    second_leg().run(&mut capture, START + MS / 2, 2000, |_| Some(0));
    let report = analyze(&capture, &[]);
    assert_eq!(report.redundant.len(), 1, "{report}");
    let dying = report
        .streams
        .iter()
        .find(|s| s.measures.packets == 2000)
        .unwrap();
    assert_eq!(level(&dying.verdicts, "ended_early"), Level::Fail);
    assert_eq!(report.outcome, Outcome::Fail);

    // Another source goes on at the address: the first did not "end".
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 2000, |_| Some(0));
    let other = Rtp {
        ssrc: 0x7000_0001,
        first_sequence: 9000,
        ..Rtp::default()
    };
    other.run(&mut capture, START + 2 * SECOND, 3000, |_| Some(0));
    let report = analyze(&capture, &[&sdp]);
    assert!(
        report
            .verdicts()
            .iter()
            .all(|(_, v)| v.check != "ended_early"),
        "{report}"
    );
    assert_eq!(report.outcome, Outcome::Warn, "{report}");
}

/// Frames the capture cut short (a snap length) are not read, so what
/// they held is not judged: the whole is "not judged", never good, and
/// a described stream that is not seen is not said to be absent.
#[test]
fn frames_cut_short_leave_the_capture_not_judged() {
    let rtp = Rtp::default();
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 4500, |_| Some(0));
    for (_, frame) in &mut capture.frames {
        frame.truncate(128);
    }
    for descriptions in [vec![], vec![rtp.info().to_sdp()]] {
        let given: Vec<&str> = descriptions.iter().map(String::as_str).collect();
        let report = analyze(&capture, &given);
        assert_eq!(report.capture.truncated, 4500);
        // Cut within the payload: each is read as far as its RTP
        // header, so the stream is there and nothing reads as lost.
        assert_eq!(report.capture.truncated_read, 4500);
        assert_eq!(report.streams.len(), 1, "{report}");
        let m = &report.streams[0].measures;
        assert_eq!((m.packets, m.sequence.lost), (4500, 0));
        assert_eq!(m.payload_lengths[0].value, 288);
        assert_eq!(m.udp_size_max, 308);
        assert_eq!(report.outcome, Outcome::NotJudged, "{report}");
        let v = capture_verdict(&report, "frames_truncated");
        assert_eq!(v.level, Level::NotMeasured);
        assert!(v.required);
        assert!(v.text.contains("4500"), "{}", v.text);
        assert!(
            report
                .not_judged
                .iter()
                .any(|c| c.contains("frames_truncated")),
            "{:?}",
            report.not_judged
        );
        assert!(
            report
                .capture_verdicts
                .iter()
                .all(|v| v.level != Level::Fail),
            "{report}"
        );
        let text = report.to_string();
        assert!(text.contains("Outcome: not judged"), "{text}");
        assert!(text.contains("frames_truncated"), "{text}");
    }
    // Cut within the headers: not read at all, and with a description
    // given the stream is not said to be absent.
    let mut headless = Capture::default();
    rtp.run(&mut headless, START, 4500, |_| Some(0));
    for (_, frame) in &mut headless.frames {
        frame.truncate(40);
    }
    let report = analyze(&headless, &[&rtp.info().to_sdp()]);
    assert_eq!(
        (report.capture.truncated, report.capture.truncated_read),
        (4500, 0)
    );
    assert!(report.streams.is_empty());
    assert_eq!(report.outcome, Outcome::NotJudged, "{report}");
    let v = capture_verdict(&report, "described_absent");
    assert_eq!(v.level, Level::NotMeasured, "{}", v.text);
    // A few frames cut short beside a stream that is whole: still not good.
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 4500, |_| Some(0));
    let big = Rtp {
        port: 5010,
        ssrc: 9,
        ..Rtp::default()
    };
    big.run(&mut capture, START, 10, |_| Some(0));
    for (_, frame) in capture.frames.iter_mut().rev().take(10) {
        frame.truncate(30);
    }
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.outcome, Outcome::NotJudged, "{report}");
}

/// Puts `count` packets of `rtp`, every third or so in the shape of
/// `odd` (the same stream: its numbering and timestamps go on).
fn mixed(rtp: &Rtp, odd: &Rtp, count: u32) -> Capture {
    let mut capture = Capture::default();
    for n in 0..count {
        let shape = if n >= 100 && n % 20 < 7 { odd } else { rtp };
        shape.put(&mut capture, n, START + i64::from(n) * MS);
    }
    capture
}

/// The most common value does not stand for every packet: any packet
/// unlike the description fails, with how many and when the first came.
/// With no description a stream of two shapes fails too.
#[test]
fn a_packet_unlike_the_rest_fails_and_is_counted() {
    let rtp = Rtp::default();
    let sdp = rtp.info().to_sdp();
    // 35 % of the packets with 6 channels.
    let six = Rtp {
        channels: 6,
        ..Rtp::default()
    };
    let capture = mixed(&rtp, &six, 4000);
    let report = analyze(&capture, &[&sdp]);
    let v = verdict(&report.streams[0].verdicts, "sdp_channels");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("1365 of 4000"), "{}", v.text);
    assert!(v.text.contains("0.100 s"), "{}", v.text);
    assert_eq!(report.outcome, Outcome::Fail);
    let report = analyze(&capture, &[]);
    let v = verdict(&report.streams[0].verdicts, "format_constant");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("1365"), "{}", v.text);

    // 35 % with payload type 98.
    let other = Rtp {
        payload_type: 98,
        ..Rtp::default()
    };
    let capture = mixed(&rtp, &other, 4000);
    let report = analyze(&capture, &[&sdp]);
    let v = verdict(&report.streams[0].verdicts, "sdp_payload_type");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("1365 of 4000"), "{}", v.text);
    let report = analyze(&capture, &[]);
    assert_eq!(
        level(&report.streams[0].verdicts, "format_constant"),
        Level::Fail
    );
    // One packet in 4000 is enough.
    let mut capture = Capture::default();
    for n in 0..4000 {
        let shape = if n == 2500 { &other } else { &rtp };
        shape.put(&mut capture, n, START + i64::from(n) * MS);
    }
    let report = analyze(&capture, &[&sdp]);
    let v = verdict(&report.streams[0].verdicts, "sdp_payload_type");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("1 of 4000"), "{}", v.text);
    assert!(v.text.contains("2.500 s"), "{}", v.text);

    // A packet in order whose timestamp advanced by another amount.
    let mut capture = Capture::default();
    let later = Rtp {
        first_timestamp: 48,
        ..Rtp::default()
    };
    for n in 0..4000 {
        let shape = if n >= 3000 { &later } else { &rtp };
        shape.put(&mut capture, n, START + i64::from(n) * MS);
    }
    let report = analyze(&capture, &[&sdp]);
    let v = verdict(&report.streams[0].verdicts, "sdp_packet_time");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("1 of"), "{}", v.text);
    let report = analyze(&capture, &[]);
    assert_eq!(
        level(&report.streams[0].verdicts, "packet_time"),
        Level::Fail
    );
}

/// Thin evidence is not good: a stream whose sender timing was not
/// measured over a whole second is not judged.
#[test]
fn a_stream_seen_for_less_than_a_second_is_not_judged() {
    let rtp = Rtp::default();
    for (count, described) in [(2, true), (8, false), (600, true), (900, false)] {
        let mut capture = Capture::default();
        rtp.run(&mut capture, START, count, |_| Some(0));
        let sdp = rtp.info().to_sdp();
        let given: Vec<&str> = if described { vec![&sdp] } else { vec![] };
        let report = analyze(&capture, &given);
        assert_eq!(report.streams.len(), 1, "{count}: {report}");
        let v = verdict(&report.streams[0].verdicts, "sender_timing");
        assert_eq!(v.level, Level::NotMeasured, "{count}: {}", v.text);
        assert!(v.required);
        assert_eq!(report.outcome, Outcome::NotJudged, "{count}: {report}");
        assert!(
            report
                .not_judged
                .iter()
                .any(|c| c.contains("sender_timing")),
            "{:?}",
            report.not_judged
        );
    }
}

/// With no PTP in the capture a stream can still be good, and the
/// report says beside the word which checks were not made, in the text
/// and in JSON.
#[test]
fn good_says_which_checks_were_not_made() {
    let rtp = Rtp::default();
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 4500, |_| Some(0));
    let report = analyze(&capture, &[&rtp.info().to_sdp()]);
    assert_eq!(report.outcome, Outcome::Good, "{report}");
    assert!(report.not_judged.is_empty());
    for check in ["rtp_timestamp", "sdp_ts_refclk"] {
        assert!(
            report.checks_not_made.iter().any(|c| c.ends_with(check)),
            "{check}: {:?}",
            report.checks_not_made
        );
    }
    let text = report.to_string();
    let outcome = text.lines().find(|l| l.starts_with("Outcome:")).unwrap();
    assert!(outcome.contains("good"), "{outcome}");
    // Those two, and what no capture shows: a stream that stopped in
    // its last second. It is said beside the word, in text and JSON.
    assert!(outcome.contains("3 check(s) were not made"), "{outcome}");
    assert!(text.contains("Checks not made:"), "{text}");
    let last = "the last 1 s of the capture: ended_early (a stream that stopped in it is not seen to have stopped: a stop is seen once no packet came for 1 s)";
    assert!(text.contains(last), "{text}");
    let json: serde_json::Value = serde_json::to_value(&report).unwrap();
    assert_eq!(json["checks_not_made"].as_array().unwrap().len(), 3);
    assert_eq!(json["checks_not_made"][2], last);
    assert_eq!(json["not_judged"].as_array().unwrap().len(), 0);
    // With a leader in the capture those two are made, and the line
    // counts what is left.
    let (capture, _, _) = clean();
    let report = analyze(&capture, &[]);
    assert_eq!(report.outcome, Outcome::Good);
    assert!(
        !report
            .checks_not_made
            .iter()
            .any(|c| c.ends_with("rtp_timestamp") || c.ends_with("sdp_ts_refclk")),
        "{:?}",
        report.checks_not_made
    );
    assert!(
        report.to_string().contains(&format!(
            "Outcome: good, of the checks that were made; {} check(s) were not made",
            report.checks_not_made.len()
        )),
        "{report}"
    );
}

/// Two streams a description says are one stream sent twice, and are
/// not (their packets differ): a failure.
#[test]
fn two_legs_described_as_a_pair_that_are_not_one_fail() {
    use anyway_stream_proto::sdp::Duplicates;
    let first = Rtp::default();
    let second = second_leg();
    let other = anyway_stream_proto::sdp::StreamInfo {
        destination: v4(second.destination),
        source: second.info().source,
        ..first.info()
    };
    let pair = Duplicates::new(
        vec!["primary".into(), "secondary".into()],
        vec![first.info(), other],
    )
    .unwrap()
    .to_sdp();
    // The same packets: a pair.
    let mut capture = Capture::default();
    first.run(&mut capture, START, 4000, |_| Some(0));
    second.run(&mut capture, START + MS / 2, 4000, |_| Some(0));
    let report = analyze(&capture, &[&pair]);
    assert_eq!(report.redundant.len(), 1, "{report}");
    assert_eq!(report.outcome, Outcome::Good, "{report}");
    // Unrelated streams on the two addresses.
    let unrelated = Rtp {
        fill: 0x55,
        first_sequence: 77,
        first_timestamp: 123_456,
        ..second_leg()
    };
    let mut capture = Capture::default();
    first.run(&mut capture, START, 4000, |_| Some(0));
    unrelated.run(&mut capture, START + MS / 2, 4000, |_| Some(0));
    let report = analyze(&capture, &[&pair]);
    assert!(report.redundant.is_empty(), "{report}");
    let v = capture_verdict(&report, "described_pair");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert_eq!(report.outcome, Outcome::Fail);
}

// The fifth review: a stream missing for part of the time, and what
// "taken over" may mean.

fn stream_verdict<'a>(report: &'a Report, ssrc: u32, check: &str) -> Option<&'a Verdict> {
    report
        .streams
        .iter()
        .find(|s| s.measures.ssrc == ssrc)
        .unwrap_or_else(|| panic!("no stream {ssrc:#x} in\n{report}"))
        .verdicts
        .iter()
        .find(|v| v.check == check)
}

/// A described stream that first comes half way through the capture
/// was missing until then: a failure, as one that ends early is. So is
/// the second leg of a described pair that comes late. With nothing
/// that says it should have been there it warns.
#[test]
fn a_stream_that_begins_after_the_capture_did_is_said() {
    let rtp = Rtp::default();
    let sdp = rtp.info().to_sdp();
    let late = |capture: &mut Capture, rtp: &Rtp| {
        rtp.run(capture, START + 3 * SECOND, 3000, |_| Some(0));
    };
    // Described, and there from 3 s of 6.
    let mut capture = Capture::default();
    goes_on_to(&mut capture, 0);
    late(&mut capture, &rtp);
    let report = analyze(&capture, &[&sdp]);
    let v = stream_verdict(&report, rtp.ssrc, "began_late").expect("said");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(
        v.text.contains("3.0 s after the capture's first frame"),
        "{}",
        v.text
    );
    assert_eq!(report.outcome, Outcome::Fail);
    // Not described: a warning.
    let report = analyze(&capture, &[]);
    let v = stream_verdict(&report, rtp.ssrc, "began_late").expect("said");
    assert_eq!(v.level, Level::Warn, "{}", v.text);
    assert_eq!(report.outcome, Outcome::Warn);
    // A described pair whose second leg comes at 3 s.
    let leg = second_leg();
    let mut capture = Capture::default();
    rtp.run(&mut capture, START, 6000, |_| Some(0));
    let behind = Rtp {
        first_sequence: rtp.first_sequence.wrapping_add(3000),
        first_timestamp: rtp.first_timestamp.wrapping_add(3000 * rtp.frames),
        ..second_leg()
    };
    behind.run(&mut capture, START + 3 * SECOND + MS / 2, 3000, |_| Some(0));
    let report = analyze(&capture, &[&sdp, &leg.info().to_sdp()]);
    assert_eq!(report.redundant.len(), 1, "{report}");
    let v = report
        .streams
        .iter()
        .find(|s| s.measures.destination == leg.destination)
        .and_then(|s| s.verdicts.iter().find(|v| v.check == "began_late"))
        .expect("said");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert_eq!(report.outcome, Outcome::Fail);
    // Within the first second it is not said.
    let mut capture = Capture::default();
    goes_on_to(&mut capture, 0);
    rtp.run(&mut capture, START + 900 * MS, 5000, |_| Some(0));
    let report = analyze(&capture, &[&sdp]);
    assert!(stream_verdict(&report, rtp.ssrc, "began_late").is_none());
    assert_eq!(report.outcome, Outcome::Good, "{report}");
}

/// "Taken over" is one source beginning where another has just
/// stopped, within a second: that warns, and neither ended early nor
/// began late. A source that ran beside the one that died did not take
/// over from it, and neither did one that came after a long silence:
/// those read as what they are, and none is good.
#[test]
fn another_source_takes_over_only_where_the_first_just_stopped() {
    let a = Rtp::default();
    let b = Rtp {
        ssrc: 0x0bad_cafe,
        first_sequence: 100,
        first_timestamp: 777,
        ..Rtp::default()
    };
    // B begins 20 ms after A's last packet.
    let mut capture = Capture::default();
    a.run(&mut capture, START, 2500, |_| Some(0));
    b.run(&mut capture, START + 2520 * MS, 3480, |_| Some(0));
    let report = analyze(&capture, &[]);
    let v = stream_verdict(&report, a.ssrc, "source_changed").expect("said");
    assert_eq!(v.level, Level::Warn, "{}", v.text);
    assert!(stream_verdict(&report, a.ssrc, "ended_early").is_none());
    assert!(stream_verdict(&report, b.ssrc, "began_late").is_none());
    assert_eq!(report.outcome, Outcome::Warn, "{report}");

    // A dies at 2.5 s while B ran all along (to another port of the
    // group it could not be the same address: here the same address,
    // as two senders misconfigured alike).
    let mut capture = Capture::default();
    a.run(&mut capture, START, 2500, |_| Some(0));
    b.run(&mut capture, START + MS / 3, 6000, |_| Some(0));
    let report = analyze(&capture, &[]);
    let v = stream_verdict(&report, a.ssrc, "ended_early").expect("said");
    assert_eq!(v.level, Level::Warn, "{}", v.text);
    assert!(stream_verdict(&report, a.ssrc, "source_changed").is_none());
    assert_ne!(report.outcome, Outcome::Good, "{report}");
    // Described, the address was never without a stream: a warning.
    let report = analyze(&capture, &[&a.info().to_sdp()]);
    let v = stream_verdict(&report, a.ssrc, "ended_early").expect("said");
    assert_eq!(v.level, Level::Warn, "{}", v.text);
    assert!(v.text.contains("Another source went on"), "{}", v.text);

    // A silent for 3 s, then back with another source identifier.
    let mut capture = Capture::default();
    a.run(&mut capture, START, 1500, |_| Some(0));
    b.run(&mut capture, START + 4500 * MS, 1500, |_| Some(0));
    let report = analyze(&capture, &[]);
    assert!(
        stream_verdict(&report, a.ssrc, "ended_early").is_some(),
        "{report}"
    );
    assert!(
        stream_verdict(&report, b.ssrc, "began_late").is_some(),
        "{report}"
    );
    assert!(stream_verdict(&report, a.ssrc, "source_changed").is_none());
    assert_ne!(report.outcome, Outcome::Good, "{report}");
    // Described, the address had no stream for 3 s: a failure.
    let report = analyze(&capture, &[&a.info().to_sdp()]);
    assert_eq!(report.outcome, Outcome::Fail, "{report}");
}

/// A stream sent in IP fragments is not read at all. With a leader
/// beside it that is good the whole must not read good: not judged.
#[test]
fn fragments_that_were_not_read_leave_the_capture_not_judged() {
    let mut capture = Capture::default();
    leader_for(&mut capture, 5);
    let clean = analyze(&capture, &[]);
    assert_eq!(clean.outcome, Outcome::Good, "{clean}");
    let mut stream = Capture::default();
    Rtp::default().run(&mut stream, START, 4500, |_| Some(0));
    for (time, mut frame) in stream.frames {
        // More fragments follow.
        frame[14 + 6] |= 0x20;
        capture.frames.push((time, frame));
    }
    let report = analyze(&capture, &[]);
    assert_eq!(report.capture.fragments, 4500);
    assert!(report.streams.is_empty());
    let v = capture_verdict(&report, "frames_not_read");
    assert_eq!(v.level, Level::NotMeasured);
    assert!(v.required);
    assert_eq!(report.outcome, Outcome::NotJudged, "{report}");
    assert!(
        report
            .not_judged
            .iter()
            .any(|w| w.ends_with("frames_not_read"))
    );
}

/// A false alarm is as bad as a missed fault: every good stream shape
/// (packet times from 125 µs to 14 ms, one leg and two, described and
/// not) reads good, and the line that says so says what it cannot.
#[test]
fn every_good_stream_shape_reads_good() {
    for (frames, channels, bytes_per_sample) in [
        (6u32, 2u32, 3u32),
        (12, 2, 3),
        (16, 2, 3),
        (48, 2, 3),
        (192, 2, 3),
        (240, 2, 3),
        (384, 1, 2),
        (480, 1, 2),
        (672, 1, 2),
    ] {
        let shape = Rtp {
            frames,
            channels,
            bytes_per_sample,
            ..Rtp::default()
        };
        let leg = Rtp {
            frames,
            channels,
            bytes_per_sample,
            ..second_leg()
        };
        let count = (6 * SECOND / shape.packet_time_ns()) as u32;
        for legs in [1, 2] {
            for described in [true, false] {
                let mut capture = Capture::default();
                // Each packet at its exact time: frames at 48 kHz.
                for n in 0..count {
                    let at = START + (i64::from(n) * i64::from(frames) * SECOND) / 48_000;
                    shape.put(&mut capture, n, at);
                    if legs == 2 {
                        leg.put(&mut capture, n, at + 300_000);
                    }
                }
                let (one, two) = (shape.info().to_sdp(), leg.info().to_sdp());
                let given: Vec<&str> = match (described, legs) {
                    (false, _) => vec![],
                    (true, 1) => vec![&one],
                    (true, _) => vec![&one, &two],
                };
                let report = analyze(&capture, &given);
                let said =
                    format!("{frames} frames a packet, {legs} leg(s), described {described}");
                assert_eq!(report.outcome, Outcome::Good, "{said}:\n{report}");
                assert_eq!(report.redundant.len(), legs - 1, "{said}");
                let line = report.outcome_line();
                assert!(
                    line.starts_with("Outcome: good, ")
                        && line.ends_with("; a stop in the last second is not seen"),
                    "{line}"
                );
            }
        }
    }
    // Only PTP: there is no stream to have stopped.
    let mut capture = Capture::default();
    leader_for(&mut capture, 5);
    let line = analyze(&capture, &[]).outcome_line();
    assert!(!line.contains("last second"), "{line}");
}

// The sixth point: which source is the described one.

/// Another sender, to the same address and port as [`Rtp::default`].
fn intruder() -> Rtp {
    Rtp {
        source: std::net::Ipv4Addr::new(192, 0, 2, 77).into(),
        ssrc: 0x0bad_cafe,
        first_sequence: 100,
        first_timestamp: 777,
        ..Rtp::default()
    }
}

/// Where a description names its source (`a=source-filter`), that
/// source is the described stream: missing, late or ended early it
/// fails, whatever else sends to the address. The other source is a
/// finding of its own, and does not stand in for it.
#[test]
fn the_source_a_description_names_is_expected_whatever_else_sends_there() {
    let a = Rtp::default();
    let b = intruder();
    let sdp = a.info().to_sdp();
    assert!(
        sdp.contains("a=source-filter: incl IN IP4 239.69.1.1 192.0.2.10"),
        "{sdp}"
    );
    let other_says = |report: &Report| {
        let v = stream_verdict(report, b.ssrc, "sdp_source").expect("said");
        assert_eq!(v.level, Level::Warn, "{}", v.text);
        assert!(v.text.contains("not the described stream"), "{}", v.text);
    };

    // A dies at 2.5 s of 6 while B sends all along.
    let mut capture = Capture::default();
    a.run(&mut capture, START, 2500, |_| Some(0));
    b.run(&mut capture, START + MS / 3, 6000, |_| Some(0));
    let report = analyze(&capture, &[&sdp]);
    let v = stream_verdict(&report, a.ssrc, "ended_early").expect("said");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(
        v.text
            .contains("the source the description names (by its source filter)"),
        "{}",
        v.text
    );
    assert_eq!(report.outcome, Outcome::Fail);
    other_says(&report);

    // A comes first at 3 s of 6.
    let mut capture = Capture::default();
    b.run(&mut capture, START, 6000, |_| Some(0));
    a.run(&mut capture, START + 3 * SECOND + MS / 3, 3000, |_| Some(0));
    let report = analyze(&capture, &[&sdp]);
    let v = stream_verdict(&report, a.ssrc, "began_late").expect("said");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert_eq!(report.outcome, Outcome::Fail);

    // A is never there: the described stream is absent, though a
    // stream is at its address.
    let mut capture = Capture::default();
    b.run(&mut capture, START, 6000, |_| Some(0));
    let report = analyze(&capture, &[&sdp]);
    let v = capture_verdict(&report, "described_absent");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(
        v.text.contains("a source the description does not name"),
        "{}",
        v.text
    );
    assert_eq!(report.outcome, Outcome::Fail);
    other_says(&report);
    // The other source is not itself expected: when it ends early that
    // warns, and the absence is what fails.
    let mut capture = Capture::default();
    b.run(&mut capture, START, 2500, |_| Some(0));
    goes_on_to(&mut capture, 6);
    let report = analyze(&capture, &[&sdp]);
    let v = stream_verdict(&report, b.ssrc, "ended_early").expect("said");
    assert_eq!(v.level, Level::Warn, "{}", v.text);

    // The named source began again with a new identifier: that is the
    // described stream going on, as before.
    let again = Rtp {
        ssrc: 0x0102_0304,
        first_sequence: 9,
        first_timestamp: 99,
        ..Rtp::default()
    };
    let mut capture = Capture::default();
    a.run(&mut capture, START, 2500, |_| Some(0));
    again.run(&mut capture, START + 2520 * MS, 3480, |_| Some(0));
    let report = analyze(&capture, &[&sdp]);
    assert!(stream_verdict(&report, a.ssrc, "ended_early").is_none());
    assert_eq!(report.outcome, Outcome::Warn, "{report}");
}

/// With no source filter the `o=` line names the source only when a
/// source heard at the address is that one: then the text says so. An
/// `o=` address nothing was heard from (a management address, often)
/// says nothing, and is never a reason to fail.
#[test]
fn the_o_line_names_the_source_only_when_a_source_heard_there_matches_it() {
    let a = Rtp::default();
    let b = intruder();
    let mut capture = Capture::default();
    a.run(&mut capture, START, 2500, |_| Some(0));
    b.run(&mut capture, START + MS / 3, 6000, |_| Some(0));

    // o= is A's address.
    let mut info = a.info();
    info.source = None;
    let sdp = info.to_sdp();
    assert!(!sdp.contains("source-filter"), "{sdp}");
    let report = analyze(&capture, &[&sdp]);
    let v = stream_verdict(&report, a.ssrc, "ended_early").expect("said");
    assert_eq!(v.level, Level::Fail, "{}", v.text);
    assert!(v.text.contains("(by the o= line)"), "{}", v.text);

    // o= is an address nothing was heard from: no source is named, and
    // with another source going on the early end warns.
    info.origin = std::net::Ipv4Addr::new(192, 0, 2, 200);
    let sdp = info.to_sdp();
    let report = analyze(&capture, &[&sdp]);
    let v = stream_verdict(&report, a.ssrc, "ended_early").expect("said");
    assert_eq!(v.level, Level::Warn, "{}", v.text);
    assert!(
        v.text.contains("does not say which is its stream"),
        "{}",
        v.text
    );
    assert_eq!(report.outcome, Outcome::Warn, "{report}");
    // And a stream from any source makes the described one present.
    let mut only_b = Capture::default();
    b.run(&mut only_b, START, 6000, |_| Some(0));
    let report = analyze(&only_b, &[&sdp]);
    assert!(
        !report
            .capture_verdicts
            .iter()
            .any(|v| v.check == "described_absent")
    );
    assert_eq!(report.outcome, Outcome::Good, "{report}");
}

/// A leg of a found pair is expected to the end, and from the start,
/// whatever else sends to its address: another source there does not
/// stand in for it.
#[test]
fn a_leg_of_a_pair_that_dies_fails_though_another_source_sends_there() {
    let a = Rtp::default();
    let leg = second_leg();
    let other = Rtp {
        source: std::net::Ipv4Addr::new(192, 0, 2, 77).into(),
        ssrc: 0x0bad_cafe,
        first_sequence: 100,
        first_timestamp: 777,
        ..second_leg()
    };
    // No source is named: no filter, and an o= address of no sender.
    let unnamed = |rtp: &Rtp| {
        let mut info = rtp.info();
        info.source = None;
        info.origin = std::net::Ipv4Addr::new(192, 0, 2, 200);
        info.to_sdp()
    };
    for (what, check, from, count) in [
        ("dies at 2.5 s", "ended_early", 0u32, 2500u32),
        ("comes at 3 s", "began_late", 3000, 3000),
    ] {
        let mut capture = Capture::default();
        a.run(&mut capture, START, 6000, |_| Some(0));
        other.run(&mut capture, START + MS / 3, 6000, |_| Some(0));
        let part = Rtp {
            first_sequence: leg.first_sequence.wrapping_add(from as u16),
            first_timestamp: leg.first_timestamp.wrapping_add(from * leg.frames),
            ..second_leg()
        };
        part.run(
            &mut capture,
            START + i64::from(from) * MS + MS / 2,
            count,
            |_| Some(0),
        );
        for given in [vec![unnamed(&a), unnamed(&leg)], vec![]] {
            let given: Vec<&str> = given.iter().map(String::as_str).collect();
            let report = analyze(&capture, &given);
            assert_eq!(report.redundant.len(), 1, "{what}: {report}");
            let of_leg = report
                .streams
                .iter()
                .find(|s| {
                    s.measures.destination == leg.destination && s.measures.source == leg.source
                })
                .and_then(|s| s.verdicts.iter().find(|v| v.check == check))
                .unwrap_or_else(|| panic!("{what}: {check} is not said of the leg:\n{report}"));
            assert_eq!(of_leg.level, Level::Fail, "{what}: {}", of_leg.text);
            assert!(
                of_leg.text.contains("a leg of a redundant pair"),
                "{}",
                of_leg.text
            );
            assert_eq!(report.outcome, Outcome::Fail, "{what}");
        }
    }
}

/// Every form of source filter (RFC 4570), who sends, and what the
/// report comes to. A filter is read as a receiver reads it
/// (`Sdp::include_sources`, `Sdp::exclude_sources`): only a source it
/// lets send can be the described stream; a filter that cannot be
/// followed names nobody; and a good stream is good under each.
#[test]
fn every_form_of_source_filter_is_read_as_a_receiver_reads_it() {
    const OURS: &str = "192.0.2.10";
    const OTHER: &str = "192.0.2.77";
    let ours = Rtp::default();
    let other = intruder();
    let leg = second_leg();
    assert_eq!(
        (ours.source.to_string(), other.source.to_string()),
        (OURS.into(), OTHER.into())
    );
    // The o= line is an address nobody sends from: it names nothing.
    let media = |group: &str, lines: &str| {
        format!(
            "m=audio 5004 RTP/AVP 97\r\nc=IN IP4 {group}/32\r\n{lines}a=rtpmap:97 L24/48000/2\r\na=ptime:1\r\n\
             a=ts-refclk:ptp=IEEE1588-2008:02-00-00-FF-FE-00-00-01:110\r\na=mediaclk:direct=0\r\n"
        )
    };
    let one = |session: &str, lines: &str| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.200\r\ns=Filter\r\nt=0 0\r\n{session}{}",
            media("239.69.1.1", lines)
        )
    };
    let two = |session: &str, first: &str, second: &str| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.200\r\ns=Filter\r\nt=0 0\r\n{session}{}{}",
            media("239.69.1.1", first),
            media("239.70.1.1", second)
        )
    };
    let f = |words: &str| format!("a=source-filter: {words}\r\n");
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Sends {
        Ours,
        Other,
        Both,
        /// Ours stops at 2.5 s and the other goes on from there.
        OursThenOther,
        /// Ours and its second leg.
        Pair,
    }
    use Sends::*;
    // The form, the description, who sends, the outcome, and a check
    // that must be at a level (with words its text must hold).
    type Row<'a> = (
        &'a str,
        String,
        Sends,
        Outcome,
        Option<(&'a str, Level, &'a str)>,
    );
    let absent = "described_absent";
    let table: Vec<Row> = vec![
        (
            "incl of ours",
            one("", &f("incl IN IP4 239.69.1.1 192.0.2.10")),
            Ours,
            Outcome::Good,
            Some(("sdp_source", Level::Pass, "names 192.0.2.10")),
        ),
        (
            "incl of another",
            one("", &f("incl IN IP4 239.69.1.1 192.0.2.10")),
            Other,
            Outcome::Fail,
            Some((
                absent,
                Level::Fail,
                "the filter names 192.0.2.10; 192.0.2.77 is sending there: is the filter out of date?",
            )),
        ),
        (
            "incl, another beside ours",
            one("", &f("incl IN IP4 239.69.1.1 192.0.2.10")),
            Both,
            Outcome::Warn,
            Some(("sdp_source", Level::Warn, "not the described stream")),
        ),
        (
            "excl of another",
            one("", &f("excl IN IP4 239.69.1.1 192.0.2.77")),
            Ours,
            Outcome::Good,
            Some(("sdp_source", Level::Pass, "shuts out 192.0.2.77")),
        ),
        (
            "excl of the only sender",
            one("", &f("excl IN IP4 239.69.1.1 192.0.2.10")),
            Ours,
            Outcome::Fail,
            Some((
                absent,
                Level::Fail,
                "the filter shuts out 192.0.2.10, the only one sending there",
            )),
        ),
        (
            "excl beside a right one",
            one("", &f("excl IN IP4 239.69.1.1 192.0.2.77")),
            Both,
            Outcome::Warn,
            Some(("sdp_source", Level::Warn, "shuts out 192.0.2.77")),
        ),
        (
            "two included, ours first",
            one("", &f("incl IN IP4 239.69.1.1 192.0.2.10 192.0.2.77")),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "two included, ours second",
            one("", &f("incl IN IP4 239.69.1.1 192.0.2.77 192.0.2.10")),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "two included, the other alone",
            one("", &f("incl IN IP4 239.69.1.1 192.0.2.10 192.0.2.77")),
            Other,
            Outcome::Good,
            None,
        ),
        (
            "two included, one takes over from the other",
            one("", &f("incl IN IP4 239.69.1.1 192.0.2.10 192.0.2.77")),
            OursThenOther,
            Outcome::Warn,
            Some(("source_changed", Level::Warn, "")),
        ),
        (
            "only ours included, another takes over",
            one("", &f("incl IN IP4 239.69.1.1 192.0.2.10")),
            OursThenOther,
            Outcome::Fail,
            Some(("ended_early", Level::Fail, "by its source filter")),
        ),
        (
            "ours on a second line",
            one(
                "",
                &format!(
                    "{}{}",
                    f("incl IN IP4 239.69.1.1 192.0.2.77"),
                    f("incl IN IP4 239.69.1.1 192.0.2.10")
                ),
            ),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "a filter for another group",
            one("", &f("incl IN IP4 239.9.9.9 192.0.2.77")),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "a session-level filter for another group",
            one(&f("incl IN IP4 239.9.9.9 192.0.2.77"), ""),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "session-level filters for each leg of a pair",
            two(
                &format!(
                    "{}{}",
                    f("incl IN IP4 239.69.1.1 192.0.2.10"),
                    f("incl IN IP4 239.70.1.1 198.51.100.10")
                ),
                "",
                "",
            ),
            Pair,
            Outcome::Good,
            None,
        ),
        (
            "a media-level filter for each leg of a pair",
            two(
                "",
                &f("incl IN IP4 239.69.1.1 192.0.2.10"),
                &f("incl IN IP4 239.70.1.1 198.51.100.10"),
            ),
            Pair,
            Outcome::Good,
            None,
        ),
        (
            "a media-level filter on one leg only",
            two("", &f("incl IN IP4 239.69.1.1 192.0.2.10"), ""),
            Pair,
            Outcome::Good,
            None,
        ),
        (
            "a media-level filter over a session-level one",
            one(
                &f("incl IN IP4 239.69.1.1 192.0.2.77"),
                &f("incl IN IP4 239.69.1.1 192.0.2.10"),
            ),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "a host name",
            one("", &f("incl IN IP4 239.69.1.1 sender.example.com")),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "a host name, another sender",
            one("", &f("incl IN IP4 239.69.1.1 sender.example.com")),
            Other,
            Outcome::Good,
            None,
        ),
        (
            "IN IP6",
            one("", &f("incl IN IP6 ff3e::4501:2 2001:db8::10")),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "* for the destination",
            one("", &f("incl IN IP4 * 192.0.2.10")),
            Ours,
            Outcome::Good,
            Some(("sdp_source", Level::Pass, "")),
        ),
        (
            "* for the destination, another sender",
            one("", &f("incl IN IP4 * 192.0.2.10")),
            Other,
            Outcome::Fail,
            Some((absent, Level::Fail, "is the filter out of date?")),
        ),
        (
            "* for the address type",
            one("", &f("incl IN * 239.69.1.1 192.0.2.10")),
            Ours,
            Outcome::Good,
            None,
        ),
        (
            "both modes on one group",
            one(
                "",
                &format!(
                    "{}{}",
                    f("incl IN IP4 239.69.1.1 192.0.2.77"),
                    f("excl IN IP4 239.69.1.1 192.0.2.10")
                ),
            ),
            Ours,
            Outcome::Good,
            None,
        ),
        ("no filter", one("", ""), Other, Outcome::Good, None),
    ];
    for (form, sdp, sends, expected, check) in table {
        let mut capture = Capture::default();
        match sends {
            Ours => ours.run(&mut capture, START, 6000, |_| Some(0)),
            Other => other.run(&mut capture, START, 6000, |_| Some(0)),
            Both => {
                ours.run(&mut capture, START, 6000, |_| Some(0));
                other.run(&mut capture, START + MS / 3, 6000, |_| Some(0));
            }
            OursThenOther => {
                ours.run(&mut capture, START, 2500, |_| Some(0));
                other.run(&mut capture, START + 2520 * MS, 3480, |_| Some(0));
            }
            Pair => {
                ours.run(&mut capture, START, 6000, |_| Some(0));
                leg.run(&mut capture, START + MS / 2, 6000, |_| Some(0));
            }
        }
        let report = analyze(&capture, &[&sdp]);
        assert_eq!(report.outcome, expected, "{form}:\n{sdp}\n{report}");
        assert_eq!(report.redundant.len(), usize::from(sends == Pair), "{form}");
        if let Some((name, level, words)) = check {
            let found = report
                .verdicts()
                .into_iter()
                .map(|(_, v)| v)
                .find(|v| v.check == name && v.level == level && v.text.contains(words));
            assert!(
                found.is_some(),
                "{form}: no {name} at {level:?} with {words:?}:\n{report}"
            );
        }
        // A stream that is good under its filter has no finding of an
        // absence or of its source.
        if expected == Outcome::Good {
            assert!(
                !report.verdicts().iter().any(|(_, v)| {
                    v.check == absent || (v.check == "sdp_source" && v.level != Level::Pass)
                }),
                "{form}:\n{report}"
            );
        }
    }
}
