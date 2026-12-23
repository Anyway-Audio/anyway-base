<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# anyway-http

HTTP/1.1 for a device on a LAN: what every Anyway program that answers
HTTP needs before its own handler runs, and, as a feature, a client under
the same bounds, written once. Part
of [Anyway Audio](https://anyway.audio).

It is not a web framework. It reads a request under
fixed bounds, decides whether the request may be served at all, and
writes an answer. HTTPS, access tokens and the client are features, off
by default. There is no HTTP/2, no chunked bodies, and no WebSocket: an upgrade that passes the checks is
handed to the program, which brings its own.

With no features it does no I/O and needs no standard library (`alloc`
only), so the same rules run on a microcontroller, in a browser page
(WebAssembly) and on a desktop:

- `authority`: an authority (`host` or `host:port`) read strictly, only
  in the forms a browser reads the same way, and the one `Host` rule
  (`host_allowed`, `HostRule`). A listener open to the LAN (`Reach::Lan`)
  serves private, link-local and loopback address literals, `.local`
  names, `localhost`, and the hosts the program lists. A listener for
  this computer or for named peers (`Reach::Narrow`) serves loopback
  literals, `localhost` and the listed hosts only: a hostile mDNS
  responder can point a `.local` name at it in the owner's browser. For
  both, a `Host` that is an address literal equal to the address the
  connection came to is served (a routable address, a VPN's): a
  rebinding attack needs a name. A connection that came in on a
  loopback address gets the narrow rule whatever the listener was told
  (a wildcard bind is reached on 127.0.0.1 too). It is the defence
  against DNS rebinding.
- `guard`: the three checks that keep a web page of another site from
  changing a device through its API (`Host`, `Origin`, `Content-Type`),
  the `Origin` rule of a WebSocket upgrade (a browser applies no CORS to
  one), and the CORS policy (`Cors`) that says which pages may read and
  write, or that none may come at all (`Cors::NoPages`). `admit` turns an
  `UncheckedRequest` into a `Request`; nothing else does, and neither
  type passes for the other. `Request::read_only` says that the request
  comes from a page that may read and not write: a service takes no
  command on a WebSocket opened by such a request.
- `head`: `parse_head`, one request head read under bounds (8 KiB, 64
  fields, a body of at most 256 KiB), refusing what the crate will not
  handle and any control character in the request line or in a header's
  value; `encode`, an answer written.
- `prefix`: `IpPrefix`, and how an address is compared and counted
  (IPv4-mapped addresses, an IPv6 /64).
- `seats`: how many connections one address, one IPv6 /64, and
  everybody together hold.

The `tokio` feature adds the I/O, on tokio:

- `api`: **the ordinary way in for an API**. `serve` accepts on a
  listener and makes every check before the program's `Service` is
  asked: the peer filter, the seats, the reader's bounds and deadlines,
  and the guard with the connection's own address. A `Service` is given
  a `guard::Request`, which only the guard makes, so a host that forgets
  a check does not compile. It runs off the runtime's own threads, so it
  may block. What was turned away is counted (`Server::counters`).
- `goodbye`: the end of a connection, so that what was written last
  arrives: `Goodbye`, one connection's, polled, and `Goodbyes`, a
  server's, which bounds how many wait at once. For a program's own
  WebSockets too (feature `tokio`).
- `io`: `read_unchecked`, requests read one after another from a stream,
  each head and each body under a deadline, with `100 Continue`. What it
  returns is an `UncheckedRequest`: for a program that must put the
  parts together itself. `Pieces`, a stream written at most 64 KiB at a
  time (Windows takes one write whole, whatever its size).
- `hosts`: `HostList`, the hosts a listener serves beside its rule's,
  changeable while it runs.
- `peers`: `PeerFilter`, which peers a listener serves at all (loopback,
  the local subnets, prefixes the program adds).
- `page`: a listener for the page a device serves: files from a table in
  memory with ETags and gzip, per-address bounds that a silent or slow
  client cannot use against other clients, and the WebSocket upgrade,
  checked and then handed over (`Upgrade`).
- `conn`: `Conn`, an accepted connection, plain or under TLS: what an
  upgrade is handed over on.

## HTTPS (feature `tls`)

For AMWA BCP-003-01 (v1.0), with rustls and ring:

```rust,ignore
let tls = Tls::new(vec![Identity::from_files(ecdsa_chain, ecdsa_key)?,
                        Identity::from_files(rsa_chain, rsa_key)?])?;
let reload = tls.clone();           // reload.replace(new)? while it runs
Server::new(options, service).tls(tls).serve(listener).await;
```

- A listener speaks HTTPS or HTTP, never both. For both, use two ports.
- TLS 1.3 and 1.2, with the seven of the suites BCP-003-01 lists that
  rustls has. Its CBC and DHE suites, which it says a server SHOULD have,
  are not there. Its one mandatory TLS 1.2 suite needs an RSA certificate
  (`tls::meets_the_mandatory_suite`).
- `Strict-Transport-Security` is off until asked for: a browser applies
  it to every port of the name, for as long as it says, and then lets
  nobody pass a certificate it does not trust. `tls::Hsts` has the whole
  of it.
- `self-signed` (a feature of its own) makes a device a certificate where
  there is no authority. A browser warns of it on a full page; the
  module `self_signed` says what it is worth.
- Not here: getting certificates from a plant's server (BCP-003-03),
  fetching OCSP responses (`Identity::with_ocsp` sends one it is given),
  client certificates.

## Access tokens (feature `auth`)

The resource server's side of AMWA IS-10 (v1.0) and BCP-003-02 (v1.0),
over HTTPS only:

```rust,ignore
let keys = Keys::new(vec![AuthServer::new("https://auth.example.com")?], &plant_ca_pem)?;
tokio::spawn(keys.clone().run(|issuer, result| log_fetch(issuer, result)));
let authorizer = Authorizer::new(own_names, keys, |audit| log_line(audit));
Server::new(options, service).tls_and_tokens(tls, authorizer).serve(listener).await;
```

Every request needs a token that allows its method and path, but for the
base paths IS-10 opens and what the program names. When the crate cannot
tell (no keys yet, no clock), it answers 503 and lets nobody in. Keys
fetched from an authorization server stay in use while it is away, for
24 h at most (`Keys::keep_while_away`). Keys the program loads itself, from
a file say (`Keys::insert`), do not age and no fetch replaces them, unless
it asks for an end (`Keys::insert_for`). The two are kept apart, whatever
the keys are called. (Ages stand still while a Linux or macOS machine
sleeps.) A token good for longer than 24 h is refused
(`Authorizer::longest_token`). The trusted issuers are named by the
program: a token of any other is refused, and nothing is looked up for
it. The module `auth` has the rules in order, and what is left to the program: finding servers by DNS-SD,
closing a WebSocket at its token's end (`Access::ended`), naming the ones
that take commands (`Authorizer::write_to_open`), and the claims
BCP-003-02 asks for on what is behind a path.

One departure from IS-10: a token whose `iat` or `nbf` is up to 5 s ahead
of the device's clock is taken, since small devices' clocks differ.
`Authorizer::leeway` of zero is IS-10's letter.

## The client (feature `client`)

The module `client` sends a request and reads its answer, and opens a
WebSocket; with `tls` on too, over HTTPS. The other side is treated as a
listener's peer is: every read has a bound in bytes, every call one
deadline for all of it, and an answer that can be read two ways is
refused.

- It connects only to addresses the program's filter admits
  (`Client::new`), asked right before the connection and after any
  look-up: a name is no way inside.
- It never connects to this machine, whatever the filter says: a URL is
  often somebody else's text (a registry's), and this program's own API
  trusts a caller from here. `Client::with_loopback` and
  `Client::with_own_addresses` open it, by name. The unspecified, group and
  broadcast addresses stay closed.
- An answer is read while the request is still being sent, so a refusal in
  the middle of it (a 413) is heard.
- **No redirect is followed**: the caller gets the 3xx.
- Names are looked up only by who the program says (`Names`,
  `SystemNames`). A `.local` name cannot be looked up yet and is refused
  with that reason, unless the `Url` carries the address a browse found
  (`Url::found_at`).
- Under TLS only the authorities and the keys the operator named are
  believed (`Trust`), never the system's list.
- An access token goes over TLS only. The environment's proxies are not
  read.
- `Session` keeps one connection for a caller that asks one host many
  times. It may send a `GET` once more, on a new connection, when the kept
  one had been closed; a request that changes something always gets a new
  connection, which is not used again, and is never sent twice.

How many calls run at once is the caller's, and so is JSON: weigh a text
before it becomes a tree of values, which can take a hundred times its
length. The design is in
[`docs/design/http-client.md`](https://github.com/Anyway-Audio/anyway-base/blob/main/docs/design/http-client.md).

## The limits

| What | Limit | Then |
|---|---|---|
| Request head | 8,192 bytes, 64 fields | 431 (page), 400 or 431 (API reader) |
| Request body (API reader) | 262,144 bytes, `Content-Length` only | 413; chunked 411 |
| Whole head (API reader) | 5 s from its first byte; 15 s idle before it | closed, or 408 |
| Whole body (API reader) | 5 s | 408 |
| Whole head (page) | 5 s from the accept | 408 |
| Answer (page): its head and first 64 KiB | 30 s; a refusal 250 ms | closed |
| Answer (page): each further 64 KiB | 16 KiB/s at least (4 s a piece) | closed |
| One write to a socket | 65,536 bytes | the rest is offered next |
| Page connections before a session | 16 per listener | see below |
| Page connections with no head, one address | 4 | its oldest is closed |
| Page connections being answered, one address | 8 | 503 with `Retry-After: 1` |
| Upgrades in the program's hands, one address | 2 | 503 with `Retry-After: 1` |
| A place kept by the program after an upgrade | 10 s | the pool takes it back |
| Seats (`seats::SeatLimits::default`) | 64 an address, 384 an IPv6 /64, 512 in all | an address past its share: 503; else a connection that waits is closed for the newcomer (below), or 503 (`api`) |
| Connections closed for newcomers (`api`) | after 1 s without a request, only of an address that holds 2 more than the newcomer's; if it holds fewer than 8, 4 a second for one newcomer's address, 64 for all that hold no seat, 64 for the others | 503 |
| WebSockets (`api`) | half of the seats, 16 an address, half of all an IPv6 /64; loopback's counted apart | 503 with the reason, counted, and told to the program for its log |
| Seats only loopback gets (`api`) | 4, at most one in eight | the others are told 503 |
| Answers of a service worked out at once (`api`) | 16, on the runtime's blocking threads, with no limit on their time | the next waits, addresses in turn; 503 at once while all 16 have run for 5 s |
| TLS handshakes begun (`tls`) | 10 a second and 20 at once for each `Tls`, settable; loopback has as many of its own | they wait: addresses in turn, those served in the last 10 minutes first |
| Connections before the end of their handshake (`api`) | 256, 64 an address, 64 more for loopback; 5 s for the first message, 10 s for the turn, 5 s for the handshake | one whose client is slow, or of the address with the most, is closed for a newcomer, or the newcomer is; none holds a seat |
| TLS handshake of a page listener | within the 5 s of its head | counts as a connection with no head |
| Access token | what the request head holds (8 KiB) | 431 |
| An authorization server's keys | 16 used, 64 KiB, 5 s a fetch; 8 servers | the rest is not used |
| Fetches a stranger's token can cause | one in 10 s for each issuer | 401 or 503 |
| Hosts in a `HostList` | 64 | not added |
| An answer read by the `client`: its head | 16,384 bytes, 64 fields; 4 interim (1xx) ones before it | `Error::Unreadable` |
| Its body | 262,144 bytes, settable for each request | `Error::TooLarge`, with the head |
| A whole call of the `client` | 5 s, settable; within it 3 s for each address connected to, 8 addresses of a name | `Error::Timeout` |
| The end of its connection | 250 ms | closed |

When all 16 page places are taken and a connection comes: a silent
connection goes first (of the address with the most; of equals, the
oldest). If every place is being answered, the address that holds the
most gives up its oldest answer when it holds at least two more than the
newcomer's address. Otherwise the newcomer waits, for at most one
piece's time when nobody reads (measured on loopback: 3.8 s with 16
addresses each holding one unread 8 MiB answer). What is not bounded
here: 16 or more addresses that each read slowly but above the least
rate hold the places for as long as their files last.

## What it does not defend

- **A proxy on the same machine that rewrites `Host`.** A reverse proxy
  that sends every request on with `Host: 127.0.0.1` (or `localhost`)
  makes every request look local: the `Host` rule then sees nothing of
  the name the browser used, and a rebinding page passes. Behind a
  proxy, have it pass `Host` through unchanged, or check the name in the
  proxy.
- **Memory on a small device, at the defaults.** An API's server holds
  at most 79.1 MB with them (`api::Server::memory`; 72.3 MB measured with
  everything full at once, under TLS). A small device sets lower ones
  with `api::Server::limits`: 16 seats, 4 handlers and shorter bodies and
  answers come to 4.6 MB. What the service itself holds, and what its
  WebSockets do, is not in it.

How the API listener's rule for newcomers does at its defaults (512
seats; measured in a network namespace, every hostile address opening a
new connection 20 ms after one is refused or closed; newcomers that ask
50 ms after they connect; "strangers" are 20 connections a second, each
from a new address, that say nothing):

| Who holds the seats | Newcomers lost | From loopback |
|---|---|---|
| 8 addresses, 64 silent connections each | 0 of 40 | 0 of 20 |
| the same, and strangers | 0 of 40 | 0 of 20 |
| the same, but each sends one byte and stops | 0 of 40 | 0 of 20 |
| 73 addresses, 7 each, and strangers | 0 of 40 | 0 of 20 |
| 73 addresses, 7 each, that send one byte and stop | 0 of 40 | 0 of 20 |
| the same, that send a byte of a body each 0.9 s | 0 of 40 | 0 of 20 |
| 600 addresses, one each | 37 of 40 | 0 of 20 |

How the limit on handshakes does (10 a second, an RSA 2048 certificate, a
server of one thread on a laptop; hostile connections send a real first
message and stop). 40 tries each of a client that was served before and
asks for one connection at a time, of 40 new clients, and of one on
loopback:

| Hostile connections | Served before: lost | New: lost | Loopback: lost |
|---|---|---|---|
| 4 addresses that were served before, 64 kept open each | 0 | 0 | 0 |
| 8 of them | 0 | 0 | 0 |
| 400 a second from 50 addresses | 0 | 0 | 0 |
| 800 a second from 1000 addresses | 0 | 33 to 37 | 0 |
| the same, with no limit set | 4 | 1 | 0 |

The limit saves the processor (such a handshake takes 11 to 15 ms of a
small ARM core, worked out and not measured) at the cost of new clients
when hundreds of addresses ask at once. A machine that has the processor
time, or many clients, should have a higher one (`Tls::with_limit`): a
registry 100 a second, say.

## Two readers

There are two readers of a request head in this crate: `head::parse_head`
(under `api::serve`) and the page listener's own, which hands a
connection over whole for a WebSocket. They share the `Host` rule, the
authority reader and the control-character rule, and one test
(`both_readers_take_and_refuse_the_same_heads`) reads one table of heads
through both. They differ where their jobs differ: the page listener
answers only `GET` and `HEAD` and closes after each answer; the API
reader takes bodies and keeps a connection.

## Where it came from

The page listener was `web.rs` of Anyway Control's `anyway-control-net`;
the API reader, the guard, the peer filter and the seats were the
listener of Anyway Control's NMOS registry. They are one crate here so
that there is one `Host` rule and one strictness for every program, and
so that a process can come to have one HTTP listener for all of its
paths. That last step (mounting several programs' paths on one listener)
is not in this crate yet.

Licence: AGPL-3.0-or-later (see LICENSE).
