<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# anyway-stream-proto

AES67 wire formats with no I/O: bytes in, values out, and back. Part of
[Anyway Audio](https://anyway.audio). Anyway Stream, Anyway Route and the
routing page (as WebAssembly) all read and write the network with this
one crate.

- `rtp`: the RTP fixed header and packet (RFC 3550).
- `pcm`: linear PCM payloads (L16, L20, L24 and Anyway Stream's 32-bit
  float) to and from samples, with no allocation.
- `am824`: the AM824 subframe layout of SMPTE ST 2110-31.
- `sdp`, `fmtp`: session descriptions as AES67, RAVENNA and Dante devices
  write them, the ST 2110 format parameters, and writers for our own.
- `sap`: session announcements (RFC 2974).
- `describe` and `rtsp`: serving a session description over HTTP and
  RTSP, and fetching one over RTSP.
- `ptp`: PTPv2 messages (IEEE 1588), `ptp::management` (management
  messages and their data fields), `ptp::signaling` (Signaling messages
  and the unicast negotiation TLVs), `ptp::quality` (clock class, accuracy
  and variance: the encodings and their text) and `ptp::Rank` (which
  clock is better).
- `ts_df`: the time-stamped delay factor of a stream's arrivals (EBU
  Tech 3337).
- `dns` and `text`: re-exports from
  [`anyway-dns`](https://crates.io/crates/anyway-dns), kept for the
  programs that already use them here. New code takes them from
  `anyway-dns`.

The crate is `no_std` with `alloc`, and builds for microcontrollers and
for WebAssembly. Every parser is fuzzed (the repository's `fuzz/`
folder) and must never panic, overflow or allocate without bound on any
input.

Its API is frozen: within `0.1` it only grows. Depend on it with an
ordinary requirement (`anyway-stream-proto = "0.1.0-beta.8"`), not `=`.

To send or receive audio, use
[Anyway Stream](https://github.com/Anyway-Audio/anyway-stream), which is
built on this crate.

Licence: AGPL-3.0-or-later. Commercial exceptions and the contributor
agreement are described in the
[repository](https://github.com/Anyway-Audio/anyway-base).
