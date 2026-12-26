<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# Fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) targets
for every parser of network input in this repository. A workspace of its
own, not published; it uses only the public API of `anyway-stream-proto`,
`anyway-dns`, `anyway-link-core`, `anyway-http` and `anyway-trust` (which
also reads a clipboard and the disk).

The targets for what interprets those messages statefully (the AM824
reader, the receiver, the ordinary clock's management and peer delay
handling, the description server) are in Anyway Stream's repository,
with the code they test.

## Run

```sh
rustup toolchain install nightly-2026-12-01 --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
cd fuzz
cargo +nightly-2026-12-01 fuzz build                       # every target
cargo +nightly-2026-12-01 fuzz run sdp -- -max_total_time=60
```

`cargo fuzz run` adds what it finds to `corpus/<target>/`; to keep the
checked-in seeds as they are, name a scratch directory first:
`cargo +nightly-2026-12-01 fuzz run sdp /some/scratch/sdp corpus/sdp`.
Nothing here touches the network: inputs are bytes in memory. CI runs
each target for 10 s on a pull request and 60 s on main (job "Fuzz
targets"), and the workflow "Fuzz nightly"
(`.github/workflows/fuzz-nightly.yml`) runs each for 5 minutes every
night. Its results are in that workflow's run log, one job per target;
the corpus is carried between nights in the Actions cache
(`fuzz-corpus-<target>-*`). A crash fails the job and names the target,
and that is all: CI neither prints nor keeps the input
(`scripts/fuzz-quiet.sh`), because an input that crashes a parser of
network input is a way to crash a device that runs it. To get it, run
the target here as above, with the same pinned nightly: from the same
seeds the fuzzer finds it again. If it is a fault in a released crate,
report it privately (SECURITY.md) before a fix is public.

## Targets

Each must never panic, overflow or allocate without bound. Where the
crate has a writer, a successful parse is also written and parsed again,
and the two values must be equal.

| Target | Entry point | Round trip |
| --- | --- | --- |
| `rtp` | `rtp::RtpPacket::parse` | header `write` |
| `rtcp` | `rtcp::Compound::read` | none: RTCP is written from figures, not from bytes; what is read is inside the input |
| `sdp` | `sdp::Sdp::parse`, then `streams`, `left_out`, `groups`, `duplicates`, `include_sources` | each `StreamInfo::to_sdp` |
| `sap` | `sap::SapPacket::parse` | `sap::write` (IPv4 origins) |
| `ptp` | `ptp::parse`; `ptp::signaling::parse` and every TLV | `ptp::write` (not `Message::Other`); `ptp::signaling::write` |
| `rtsp` | `rtsp::Response::parse` | none (no writer) |
| `pcm_decode` | `pcm::Encoding::whole_frames` and `decode_f32_counted`, any encoding, channel count and payload | `encode_f32_counted` |
| `analyzer` | `anyway_analyzer::analyze_capture` on a capture file's bytes (pcap, pcapng), and `Analyzer::frame` of frames of any link type at any times, with and without a session description; then `report` and its text. Also records through a `live::tap` into a `LiveAnalyzer` | none; every frame given is counted once (the capture's counts add up); every record is measured or counted as missed |
| `dns_wire` | `dns::Message::parse_counting_skipped` (anyway-dns `wire`) | `Message::write` |
| `dns_message` | `anyway_dns::Message::parse` | `Message::write` |
| `dns_unicast` | `anyway_dns::unicast::UnicastBrowser` against DNS servers that say anything, in any order | what is held stays in its bounds and is what was told; an address is one a host can have; it never asks without end |
| `dns_unicast_found` | the same, at a site of `crates/anyway-dns/tests/support/dns_site.rs`: servers that are slow, dead, silent about a family or about what is not there, that cut answers short and add NS, SOA and CNAME records, and are honest from some time on | whoever is there is found, where it is, and whoever has gone is told as gone, within the times that file states |
| `link` | what a link between sites takes from its port: `anyway_link_core::wire::Message::read` and `rtcp::read_nacks`; two ends of `session::Link`, brought up first, given lost, repeated, changed and made-up datagrams from several ports at any times; `timeline::Timeline`, `repair::Repair` and `history::History` under any headers, gaps and requests | `Message::write`; no answer is longer than a hello, the path moves only to an address that answered, only sent packets are sent again and never more than twice as many |
| `http_head` | `anyway_http::head::parse_head` | `encode` of an answer that echoes the `Origin`: one head, no control character |
| `http_host` | `anyway_http::authority::authority` and `host_allowed`, and `guard::check` with the text as `Host` and `Origin` | a served host's text reads again as the same host |
| `http_page` | `anyway_http::page::serve`: one connection of a page listener on an in-memory stream | none: one whole answer, or an upgrade handed over unanswered |
| `http_token` | `anyway_http::auth::Unverified::parse` (the text as a token, and as the claims of one) and `KeySet::parse`, then `good_at`, `is_for` and `allows` | none: no made-up token verifies, and what may be written at an API's base path is nothing |
| `http_answer` | `anyway_http::client::read_answer` and `Url::parse` | none written: an answer read whole and a byte at a time is the same, its body is within what was asked for, and a URL written out is read as itself |
| `pairing_line` | `anyway_trust::Invite::from_line`, a pasted pairing line | `to_line` |
| `pairing_messages` | the four messages of a pairing, and typed digits | each message's `encode` |
| `pairing_limits` | `Approver` under any order of requests, codes, refusals and waiting | none: its bounds hold, and only digits revealed in their own channel, in time, approve |
| `key_change` | `PeerBook::rotate` and `Rotation::decode_chain`, a chain of signed key changes | `Rotation::encode`; one that leads from nobody approved changes nothing |
| `trust_book` | `PeerBook::from_json`, the store of approved peers | `to_json` |

A new parser gets its target, its seeds and its row here in the pull
request that adds it, and its name in the lists of
`.github/workflows/ci.yml` and `fuzz-nightly.yml`.

## Seeds

`corpus/<target>/` holds the crates' own unit-test examples
(documentation addresses and made-up clock identities, as in the tests):
the Dante, RAVENNA and DUP descriptions of `anyway-stream-proto`'s SDP
tests and `tests/hostile.rs`, the RTSP responses of `rtsp.rs`'s tests,
the DNS-SD answer and EDNS query of `wire.rs`'s tests, and the
request heads and hosts of `anyway-http`'s tests. Binary seeds
are written by the crates' own writers. No capture of a real network is
used. To make them again:
`cargo +nightly-2026-12-01 run --example make_seeds -- corpus`, and for
`anyway-trust`'s five targets `cargo +nightly-2026-12-01 run --example
make_trust_seeds` (the same at every run, with no real key).

### Grown corpora

Besides those hand-written seeds, `corpus/<target>/` holds the corpora
that campaigns grew while these targets were in Anyway Stream's
repository, reduced with libFuzzer's `-merge=1` (what `cargo fuzz cmin`
runs) so that each file adds coverage; files are named by the SHA-1 of
their content. They are mutations of the seeds above, so they hold only
the seeds' made-up addresses, and each was checked with
`scripts/privacy-scan.sh` (a mutation that made a private-looking
address was dropped). To stay small the `sdp` corpus keeps only files of
at most 1 KiB. Do not commit what a run adds as it is: run with a
scratch directory first (see Run), merge it with `cargo fuzz cmin
<target>`, drop files over 1 KiB for `sdp`, and run the scan before
adding any.
