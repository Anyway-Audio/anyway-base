<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Chase Fiore
-->

# Design: HTTPS and access tokens in anyway-http (2026-12-22)

What `anyway-http`'s features `tls`, `self-signed` and `auth` do, why, and
what was measured. The code's own documentation has the details.

Specifications read (AMWA, public): BCP-003-01 v1.0.1, BCP-003-02 v1.0.0,
BCP-003-03 v1.0.0, IS-10 v1.0.1, each at the head of its `v1.0.x` branch
of 2026-11-20.

## Choices

| Question | Choice | Why, and what it costs |
|---|---|---|
| TLS library | rustls 0.23 on ring, through tokio-rustls | Anyway Control's secure transport has the same two, so a program that has both features builds one TLS library. ring has no post-quantum key exchange (rustls marks its ring provider deprecated for that); traffic recorded now could be read by a large quantum computer later |
| Suites | The seven BCP-003-01 lists that rustls has, in its order, the server's order deciding | The eight others (CBC, DHE) are SHOULD; rustls leaves them out on purpose. A client with only those cannot connect; one that meets the document has the mandatory suite |
| HTTP or HTTPS | Said for each listener. Both: two ports. No guessing on one port, no redirect | A program that wants both opens two listeners |
| Operator's certificates | PEM files, several at once (RSA and ECDSA), replaced while running | The program watches the files or takes a signal; the crate reads no path by itself |
| No authority on the LAN | A certificate the device makes, only when the program asks | Every browser warns on a full page, and a WebSocket to the device fails without a word until that was passed. It keeps out who listens, not who stands between. So it is not a default, and the routing page stays on plain HTTP unless the operator chooses otherwise |
| Provisioning (BCP-003-03, EST) | Later. `Tls::replace` is where it will hand its certificates | Certificates are installed by hand until then |
| HSTS | Off until asked for | BCP-003-01 says SHOULD, and that the user can turn it off. It binds the host name on every port (RFC 6797 section 8.3), so it would shut a routing page on plain HTTP under the same name, and it cannot be taken back by a device that lost its certificate. Left off, the AMWA suite's HSTS test says "optional, not done" |
| Tokens without TLS | Not possible in the API | A bearer token sent in the clear is anybody's. A test bench without TLS cannot use tokens |
| Token library | None: ring checks the signature, serde_json and base64ct read the text | IS-10 has one algorithm (RS512) and forbids others, so the choice an attacker gets from a general library is not there. Our own code reads three base64 parts and the claims; it is fuzzed |
| Which issuers | Those the program names. A token of another is refused with nothing looked up | IS-10 (a SHOULD) would have a device fetch keys from whatever `iss` says when its certificate is good: then every holder of a plant certificate can let anybody in. The AMWA test "No Matching Public Keys" expects that and will warn unless its second server is named too |
| A server found by DNS-SD | Only where to connect; its certificate must be for the issuer's own host | The found name is anybody's word. A server whose certificate has only the name DNS-SD gives cannot be used until the operator names that as the issuer |
| Keys while the issuer is away | Used for 24 h after it last gave them, then 503; settable | IS-10 says SHOULD go on, with no end: a stolen signing key would then be good for ever to who blocks the way to the issuer. An issuer down for longer than a day shuts the plant's tokens out |
| Keys the program loads itself | No age, and no fetch replaces them; an end only if asked for | A plant that works from a file is not shut out after a day. A stolen or withdrawn key of these is taken until the operator changes the file |
| Longest token | 24 h ahead, settable | IS-10 says SHOULD be an hour at most. An authorization server that gives longer ones needs the setting raised |
| Path form | A path not in its normal form is refused (400), not normalised | The path checked is then the path the service sees. A client that encodes what needs no encoding is refused |
| Clock | `iat` and `nbf` may be 5 s ahead, settable; `exp` has no grace; a clock before 2026 is no clock (503) | **A departure from IS-10**, which has a token refused whose `iat` is later than now. A device a second behind its authorization server would refuse every token just made. `Authorizer::leeway` of zero is IS-10's letter, for a strict setting |

## Who may take what from whom

**An address is not a machine.** A machine on the LAN gives itself IPv6
addresses at will, so they cannot each count; but a LAN is commonly one
/64 with every page and controller of a plant in it, so a /64 cannot count
as one address either. Where hosts are weighed against each other **an
IPv6 /64 counts as 16 addresses**. A machine can also take unused IPv4
addresses, some 250 in a /24, and nothing here sees that. So read the
numbers as what a crowd, a fault or a small attacker runs into, not as
what stops somebody who is on the network and means it: against him there
are the peer filter and access tokens.

Seven things are scarce. For each, who gets it from whom, and how many
addresses it takes to keep a new honest client out for as long as one
likes: this decides where such a server can be put. Three rounds of review
found the same kind of hole, a place that nobody could take, so each line
has a test of its own that counts the addresses (`shape_of_*`,
`room_among_the_handshakes`).

| Scarce | Who may take it from whom | Addresses it takes to shut a new client out |
|---|---|---|
| **Waiting place** for a TLS handshake (256, half of them for one /64; 64 more for loopback) | A slow client's goes first. Else the address with the most gives its latest up, known or not, to one with two fewer. A known address with none gets a stranger's. One that has had its turn is left to end | 256, a place each |
| **Turn** of a handshake (10 a second; as many more for loopback) | None is taken: addresses take turns, those served in the last 10 minutes first but for every fourth turn, a new client before strangers that had one | 100 that had no turn yet, for the 10 s a client is given (25 beside known ones that ask too); for longer, as many new ones each 10 s |
| **Seat** of a connection (512, 384 of them for one /64; 4 are loopback's) | From an address with two more: first who waits, then a request that stopped, then one that comes slowly. Not from a request being answered, nor from a WebSocket | 268: 16 with the WebSockets there may be, 252 with a seat each (508 where there are no WebSockets) |
| **WebSocket** (half of the seats, 16 an address, half of all for one /64; as many more for loopback) | None is taken: it lasts until it ends | 16, and then only new WebSockets are kept out |
| **Handler place** for the service's answer (16) | None is taken: addresses take turns | **1**, where a client may ask 16 times for what takes the service over 5 s; else none can, one waits for others' quick answers |
| **Bytes for requests' bodies** (8 MB) | While there is room, one address may have all of it. Then from who comes at less than 16 KiB a second and is 2 s behind that; after half a second also from an address that has more than a quarter, its latest first. Not from one that is whole | 4, that have a quarter each and send at 16 KiB a second or more: a body has 5 s to arrive, so they come back all the time |
| **Bytes for answers to reads** (4.5 MB) | The same, of a client that reads so slowly; what the system's buffers took at once pays for up to 4 s more. Its answer is cut, counted and told | 4, with one answer of 1 MB each, read at 16 KiB a second: **half a megabit a second together**. An honest phone on weak Wi-Fi reads no faster, so it cannot cost more. Answers of up to 1 KiB always go |
| **Bytes for answers to changes** (1.5 MB, apart from the reads') | The same, and from one whose status and first 8 KiB are sent and whose client has taken nothing for 1 s. Not from one being worked out | 4, that make changes with long answers and go on reading them. Answers to changes are mostly short: 23 of the longest usual ones (64 KiB) fit |

Inside one /64 its addresses are weighed against each other, so there **one
machine can shut out new clients of its own /64** (128 addresses for the
waiting places, 384 for the seats, 8 for the WebSockets), and nobody else.

**What an honest site gets** that has 50 pages and controllers, all in one
IPv6 /64, each opening six connections at once and keeping two WebSockets:

| Scarce | The site gets | Before a /64 counted as 16 |
|---|---|---|
| Waiting places | 128 of the 300 asked for; every client has at least two | the same |
| Turns | A first handshake for each within 3 s when alone, within 10 s beside ten IPv4 addresses that never stop asking | 54 s beside those ten |
| Seats | All 300. With every seat taken, a crowd of a few addresses gives way to it, not it to the crowd | 256: eight clients refused |
| WebSockets | All 100 (128 for one /64) | 16 |
| Handler places | Its requests take turns as 16 addresses do; quick answers make nobody wait for long | as one address |
| Bytes | Six bodies of 16 KiB and six answers of 12 kB at once for every client, or one of 64 KiB | no limit |

A site of hundreds needs higher numbers, on IPv4 as on IPv6, and all of
them can be set: seats (`ApiOptions::seats`), WebSockets
(`Server::websockets`), handshakes a second (`Tls::with_limit`), waiting
places and bytes (`Server::limits`). With the usual waiting places, 300
clients that come at once are served in several rounds of trying again.

Measured, one machine with 254 addresses in each of two /64s, a silent
connection each, every seat taken: a client that comes back from one IPv4
address lost 0 of 40, clients of a third /64 0 of 40, loopback 0 of 40,
and twenty browsers with six connections at once 0 of 120. New addresses
of the machine's own /64 lost 11 and 24 of 40 in two runs.

**Accepted (2026-12-22):** 800 handshakes a second from 1000 addresses keep
33 to 37 of 40 new clients out at the default limit. Clients served in the
last 10 minutes and loopback lose none, and a higher limit
(`Tls::with_limit`) on a machine that can pay for it lets the new ones in
too.

Known means: a handshake finished and a good request answered in the last
10 minutes. It costs one `GET` where no token is asked for, so it gives an
earlier turn and never a place that cannot be taken.

A handshake that has had its turn is left to end, since the limit on turns
bounds how many there are. Only where a high limit lets such ones hold
over half of the places does a slow one give way: one that took over four
times what the latest did (their median), between 250 ms and 2 s, as a
small device with an RSA key is slower than a desktop.

What is not bounded here: the processor time of answers. The page
listener (`page::Pool`) has rules of its own, older ones, and hands its
WebSockets to the program, whose they are to bound.

**Later.** A list of address ranges the operator calls known for ever, so
that after a restart in the middle of a flood the plant's own controllers
still go first.

## Memory

`api::Limits` sets what a server may hold, and `Server::memory` says what it
comes to. The usual limits, and a set for a small device (16 seats, 4
handlers, 16 and 4 waiting places, bodies of 64 KiB and 328 kB in all,
answers of 256 kB and 1.1 MB in all):

| Under TLS, x86-64 | Each, measured | Usual | Small |
|---|---:|---:|---:|
| Seats at their worst, and those being told that there is none (32; 4) | 72.4 kB | 39.7 MB | 1.5 MB |
| Waiting places, 8 kB of a first message there | 28.2 kB | 9.3 MB | 0.6 MB |
| Bodies | | 8.0 MB | 0.3 MB |
| Answers being sent, to reads and to changes | | 6.0 MB | 1.1 MB |
| Answers being made, one for each handler | | 16.0 MB | 1.0 MB |
| The server itself | | 0.1 MB | 0.1 MB |
| **Promised** | | **79.1 MB** | **4.6 MB** |
| **Measured, all full at once** (`tests/memory.rs`) | | **72.0 MB** | **3.5 MB** |

A seat that only waits takes 18.8 kB. At its worst it has a request of 8 kB
that waits for its turn, more behind it in the same TLS record, and all but
the last byte of the next record. The TLS library keeps a record until it is
whole, in a buffer that grows to 32 KiB, and opens all of it at once, 16 KiB:
that is in the sum, as nothing here can have it keep less.

A client may send 8 KiB before its handshake is done: the library would keep
64 KiB of a first message that never ends. At the usual limit on turns only
some 70 connections at once are so far, so the waiting places cannot all come
to that.

Not in it: the threads' stacks, the system's socket buffers, what a
WebSocket's program holds (its request has no body: an upgrade with one is
400), the page listener, and what the service holds beside its answer: a
buffer that grows while an answer is written into it takes up to three times
the answer for a moment.

A request that finds no room waits a second for some, a change two, and is
then told 503 with `Retry-After: 1`. A browser that opens six connections to
an idle small device waits for none in vain (`tests/pressure.rs`).

An answer that is cut is counted (`Counts::cut`) and told
(`Server::lost_answers`), whoever wanted its memory. With room for all it is
cut only when its client is 5 s behind 16 KiB a second.

### Whether a change was made

**A 503 never hides a change.** Before the service is asked for anything but
a `GET`, `HEAD` or `OPTIONS`, room is held for the longest answer that it says
it may give (`Service::longest_answer`; where it says nothing,
`Limits::answer_to_change`, 64 KiB), and the rest given back afterwards. No
room is 503, an answer that could be longer than any may be is 413, and in
both nothing was done. An API that answers with what it was sent, as a
registry does, has to say so there. The answer to a read is worked out first,
and may then find no room.

What can still leave a client not knowing that its change was made, as on any
server:

- it goes, or the network does, before the answer came. A change that waits
  for its turn is made all the same;
- it stops reading: the answer is cut after its status and first 8 KiB, so it
  has the status if it reads what arrived;
- the service changes something for a `GET`, `HEAD` or `OPTIONS`, or in
  `Service::upgrade` before the WebSocket is open: **it must not**. For these
  no room is held beforehand, so the client can be told 503 (or 404, for an
  upgrade) after it;
- the service panics half way: 500, whatever it had done by then;
- the server is stopped while the service works: the call runs to its end, and
  nobody is told;
- the service gives a longer answer than it said: the client is told the true
  status and `Location`, without the body, and the program is told of it;
- a connection closed with bytes of its client unread is reset by the system,
  which drops an answer on its way. So the last answer's connection is read
  for up to 1 s more, up to one body and 16 KiB, until the client closes; one
  that goes on sending past that can lose it. Its seat is free by then: it
  waits in one of the 32 places for those that are told there is no seat,
  of which it may have half, and past that in its seat.

## Size

A program of one listener and nothing else, x86-64 Linux, `opt-level =
"z"`, LTO, one codegen unit, `panic = "abort"`, stripped (rustc 1.100.1):

| Features | Bytes | Added |
|---|---:|---:|
| `tokio` | 471,024 | |
| `tls` | 1,305,008 | 833,984 |
| `tls`, `self-signed` | 1,359,376 | 54,368 over `tls` |
| `auth` (has `tls`) | 1,585,544 | 280,536 over `tls` |
| all | 1,636,152 | 1,165,128 over `tokio` |

A 32-bit or ARM device: not measured. Measured before the limits on
memory (above) were there.

## Tested with other people's tools

The example `https`, in a network namespace, with an RSA 2048 and an ECDSA
P-256 certificate under an intermediate authority made for the run, OCSP
responses stapled, HSTS on:

- testssl.sh 3.2.2, every check: no fault in the server; grade A+ by its
  own rating. What it marks is the throwaway certificates' short life, no
  CAA record, and no security headers on the example's JSON.
- AMWA NMOS Testing Tool 017b7d8, suite BCP-003-01 (testssl.sh 3.0.7): of
  9 tests 8 pass, none fails, and test_02 (ciphers) says "Not
  Implemented", its word for a SHOULD: the eight CBC and DHE suites.
- Chromium, a self-made certificate: refused with
  `ERR_CERT_AUTHORITY_INVALID`; served when told to ignore that.

testssl.sh found that rustls agreed keys on P-384 with every browser it
imitates. That costs a second round trip and the dearest arithmetic of
the three curves, so the crate offers X25519 and P-256 only. A client that
allows only P-384 cannot connect. rustls's own client on ring begins with
P-384 and now needs the second round trip.

Not tried: the tool's authorization tests (they need a whole NMOS node),
a real authorization server, Firefox, Safari and phones.

The fuzz target `http_token` ran 10 minutes in 4 processes (3.3 million
inputs in the one counted) with no finding.
