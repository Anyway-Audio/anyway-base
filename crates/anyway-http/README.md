<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# anyway-http

HTTP/1.1 for a device on a LAN, serving only: what every Anyway program
that answers HTTP needs before its own handler runs, written once. Part
of [Anyway Audio](https://anyway.audio).

It is not a web framework and not a client. It reads a request under
fixed bounds, decides whether the request may be served at all, and
writes an answer. There is no TLS in it yet (a later feature), no HTTP/2,
no chunked bodies, and no WebSocket: an upgrade that passes the checks is
handed to the program, which brings its own.

With no features it does no I/O and needs no standard library (`alloc`
only), so the same rules run on a microcontroller, in a browser page
(WebAssembly) and on a desktop:

- `authority`: an authority (`host` or `host:port`) read strictly, only
  in the forms a browser reads the same way, and the one `Host` rule
  (`host_allowed`): private, link-local and loopback address literals,
  `.local` names, `localhost`, and the hosts the program lists. It is the
  defence against DNS rebinding.
- `guard`: the three checks that keep a web page of another site from
  changing a device through its API (`Host`, `Origin`, `Content-Type`),
  and the CORS policy (`Cors`) that says which pages may read and write.
- `head`: `parse_head`, one request head read under bounds (8 KiB, 64
  fields, a body of at most 256 KiB), refusing what the crate will not
  handle and any control character in the request line or in a header's
  value; `encode`, an answer written.
- `prefix`: `IpPrefix`, and how an address is compared and counted
  (IPv4-mapped addresses, an IPv6 /64).
- `seats`: how many connections one address, and one IPv6 /64, hold.

The `tokio` feature adds the I/O, on tokio:

- `io`: `read_request`, requests read one after another from a stream,
  each head and each body under a deadline, with `100 Continue`.
- `peers`: `PeerFilter`, which peers a listener serves at all (loopback,
  the local subnets, prefixes the program adds).
- `page`: a listener for the page a device serves: files from a table in
  memory with ETags and gzip, per-address bounds that a silent or slow
  client cannot use against other clients, and the WebSocket upgrade,
  checked and then handed over (`Upgrade`).

## The limits

| What | Limit | Then |
|---|---|---|
| Request head | 8,192 bytes, 64 fields | 431 (page), 400 or 431 (API reader) |
| Request body (API reader) | 262,144 bytes, `Content-Length` only | 413; chunked 411 |
| Whole head (API reader) | 5 s from its first byte; 15 s idle before it | closed, or 408 |
| Whole body (API reader) | 5 s | 408 |
| Whole head (page) | 5 s from the accept | 408 |
| Answer (page) | 30 s; a refusal 250 ms | closed |
| Page connections before a session | 16 per listener | the newcomer waits |
| Page connections with no head, one address | 4 | its oldest is closed |
| Page connections being answered, one address | 8 | 503 with `Retry-After: 1` |
| Seats (`seats::SeatLimits::default`) | 64 an address, 256 an IPv6 /64 | the listener's choice |

## Where it came from

The page listener was `web.rs` of Anyway Control's `anyway-control-net`;
the API reader, the guard, the peer filter and the seats were the
listener of Anyway Control's NMOS registry. They are one crate here so
that there is one `Host` rule and one strictness for every program, and
so that a process can come to have one HTTP listener for all of its
paths. That last step (mounting several programs' paths on one listener)
is not in this crate yet: today it has the two readers side by side on
one set of rules.

Licence: AGPL-3.0-or-later (see LICENSE).
