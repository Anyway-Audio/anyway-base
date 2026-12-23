// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A measurement, not a check of this crate: what a sender that wakes
//! once for every 1, 2 or 4 packets, and sends them back to back, looks
//! like on the wire at packet times of 1 ms, 333 µs and 125 µs (48, 16
//! and 6 samples at 48 kHz), by AES67-2023 clause 7.5's bounds. The
//! sender is this file's own loop (it sleeps to 200 µs before each wake
//! and spins the rest); tcpdump captures on loopback, and the analyzer
//! reads its file. Prints one row a case. To be run where capturing on
//! `lo` is allowed and reaches no network:
//!
//! ```text
//! cargo test -p anyway-analyzer --test burst_capture --no-run
//! unshare -rn sh -c 'ip link set lo up && ANYWAY_ANALYZER_CAPTURE_TESTS=1 \
//!     cargo test -p anyway-analyzer --test burst_capture -- --ignored --nocapture'
//! ```
//!
//! What it requires is only what holds on any machine: the largest
//! TS-DF is not under (packets a wake - 1) packet
//! times, less a tenth of one. The figures above that floor are the
//! machine's own scheduling and belong in a report with its load: the
//! least TS-DF of the seconds measured (given in packet times too) is
//! the nearest to what the burst alone does. The last column is the
//! packets tcpdump did not get (a busy machine): a row with any is the
//! capture's own trouble and says nothing of the sender.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::BufReader;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyway_analyzer::{Analyzer, Options, read_capture};
use anyway_stream_proto::rtp::RtpHeader;

const SECONDS: u64 = 8;

/// Sends `SECONDS` of a 48 kHz stream of `frames` samples a packet,
/// `burst` packets at each wake, and returns the analyzer's report of
/// tcpdump's capture of it.
fn measure(frames: u32, burst: u32) -> anyway_analyzer::Report {
    let path =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("burst-{frames}-{burst}.pcap"));
    let _ = std::fs::remove_file(&path);
    let mut tcpdump = Command::new("tcpdump")
        .args([
            "-i",
            "lo",
            "-U",
            "--immediate-mode",
            "-B",
            "65536",
            "-Z",
            "root",
            "--time-stamp-precision=nano",
            "-w",
        ])
        .arg(&path)
        .arg("udp and dst port 5004")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("tcpdump is installed");
    let began = Instant::now();
    while std::fs::metadata(&path).map_or(0, |m| m.len()) < 24 {
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "tcpdump did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(200));

    let _listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 5004)).expect("port 5004 on loopback");
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket on loopback");
    let packet_ns = u64::from(frames) * 1_000_000_000 / 48_000;
    let packets = (SECONDS * 1_000_000_000 / packet_ns) as u32 / burst * burst;
    let mut packet = vec![0u8; 12 + frames as usize * 6];
    let start = Instant::now();
    let mut n = 0u32;
    while n < packets {
        // The wake at which packet n is due; the burst's later packets
        // go out with it, early by up to (burst - 1) packet times.
        let due = Duration::from_nanos(u64::from(n + burst - 1) * packet_ns);
        if let Some(wait) = due.checked_sub(start.elapsed()) {
            if wait > Duration::from_micros(200) {
                std::thread::sleep(wait - Duration::from_micros(200));
            }
            while start.elapsed() < due {
                std::hint::spin_loop();
            }
        }
        for _ in 0..burst {
            RtpHeader {
                marker: false,
                payload_type: 97,
                sequence: n as u16,
                timestamp: n.wrapping_mul(frames),
                ssrc: 0xb0a5_7000 + burst,
            }
            .write(&mut packet);
            socket
                .send_to(&packet, (Ipv4Addr::LOCALHOST, 5004))
                .expect("a send on loopback");
            n += 1;
        }
    }
    std::thread::sleep(Duration::from_millis(300));
    let stopped = Command::new("kill")
        .args(["-INT", &tcpdump.id().to_string()])
        .status()
        .expect("kill");
    assert!(stopped.success());
    tcpdump.wait().expect("tcpdump ends");

    let mut analyzer = Analyzer::new(Options::default());
    read_capture(
        &mut analyzer,
        BufReader::new(File::open(&path).expect("the capture")),
    )
    .expect("tcpdump's file reads");
    let _ = std::fs::remove_file(&path);
    analyzer.report()
}

#[test]
#[ignore = "captures on the loopback interface: see the file's head"]
fn packets_sent_in_bursts_are_measured_against_aes67s_bounds() {
    if std::env::var_os("ANYWAY_ANALYZER_CAPTURE_TESTS").is_none() {
        eprintln!("ANYWAY_ANALYZER_CAPTURE_TESTS is not set: nothing captured");
        return;
    }
    println!(
        "| packet time | packets a wake | wakes a second | TS-DF least | TS-DF median | TS-DF max | max, packet times | sender_timing | over a 3 packet time buffer | not captured |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for frames in [48u32, 16, 6] {
        for burst in [1u32, 2, 4] {
            let report = measure(frames, burst);
            assert_eq!(report.streams.len(), 1, "{report}");
            let s = &report.streams[0];
            let m = &s.measures;
            let packet_ns = f64::from(frames) * 1e9 / 48_000.0;
            let ts_df = m.ts_df.as_ref().expect("TS-DF");
            let mut periods = ts_df.series_ns.clone();
            periods.sort_unstable();
            let median = periods[periods.len() / 2] as f64;
            let max = ts_df.max_ns as f64;
            let over = periods
                .iter()
                .filter(|p| **p as f64 > 3.0 * packet_ns)
                .count();
            let verdict = s
                .verdicts
                .iter()
                .find(|v| v.check == "sender_timing")
                .expect("the verdict");
            println!(
                "| {:.0} µs | {burst} | {:.0} | {:.0} µs ({:.2}) | {:.0} µs | {:.0} µs | {:.2} | {} ({}) | {over} of {} s | {} |",
                packet_ns / 1e3,
                48_000.0 / f64::from(frames) / f64::from(burst),
                periods[0] as f64 / 1e3,
                periods[0] as f64 / packet_ns,
                median / 1e3,
                max / 1e3,
                max / packet_ns,
                s.sender_timing
                    .map_or("none".to_string(), |t| format!("{t:?}").to_lowercase()),
                verdict.level.word(),
                periods.len(),
                m.sequence.lost,
            );
            assert!(
                max >= (f64::from(burst) - 1.1) * packet_ns,
                "{burst} packets a wake cannot vary less than {} packet times: {report}",
                burst - 1
            );
        }
    }
}
