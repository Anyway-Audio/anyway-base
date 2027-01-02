<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# Changes

One list for every crate here: they share one version. A change that
breaks a public API starts with **Breaking** and names the crate.
Releases up to `0.1.0-beta.7` (`anyway-stream-proto`, `anyway-ptp-servo`)
and `0.1.0-beta.4` (`anyway-dns`) were made from Anyway Stream's
repository and are in
[its CHANGELOG](https://github.com/Anyway-Audio/anyway-stream/blob/main/CHANGELOG.md).

## Unreleased

Clocks are leader and follower in every name and text; where the standard's
own roles are named, they are time transmitter and time receiver (IEEE 1588g).
No bytes on the wire change.

- **Breaking** `anyway-stream-proto`: `ptp::management::DefaultDs::slave_only`
  is now `follow_only`, `CurrentDs::offset_from_master` is
  `offset_from_leader`, `ptp::quality::CLASS_SLAVE_ONLY` is
  `CLASS_FOLLOW_ONLY`, and `port_state::{PRE_MASTER, MASTER, SLAVE}` are
  `PRE_TIME_TRANSMITTER`, `TIME_TRANSMITTER` and `TIME_RECEIVER` (same
  values).
- `anyway-conformance`: the row `aes67.master-ranges` is now
  `aes67.leader-ranges`; `Id::from_name` still reads the old spelling, so a
  statement written before keeps resolving. The texts of rows that used the old word
  say "leader".
- `anyway-analyzer`: the check `ptp_master_contested` is now
  `ptp_leader_contested` in the report's JSON. Nothing here reads it back;
  a reader of an older report looks for the old id.
- `scripts/check-words.sh` fails a tracked line with the old words, with an
  allowlist (`scripts/check-words-allowlist.txt`) for names that linuxptp and
  other programs fix.

- **Fixed** (`anyway-dns`) browsing through DNS servers: a host's IPv6 addresses could stay unknown beside its IPv4 ones, for as long as the browse ran, where the first server says nothing about addresses a host does not have and the servers behind it are dead. The host was found by its IPv4 address all the same. Of a host that is found, the server that gave the list is now asked for them once a round.
- **Fixed** (`anyway-dns`) browsing through DNS servers in several domains: where a domain's records live so shortly that its list was due again before all in it were asked about, the domains after it had next to no turns, and a service there was found only after many minutes. They take turns then too.

## 0.1.0-beta.17

Nine crates, at one number; the eight that are published are published
with this release, by the "Publish" run. `anyway-analyzer` stays for the
owner to publish by hand. Only `anyway-stream-proto` carries a change of its
own; the others change their number only. Moving from 0.1.0-beta.16,
nothing breaks.

- `anyway-stream-proto`: a description can carry keywords and channel names, as
  a Dante device writes them (`a=keywds:Dante`, `i=2 channels: Amp L, Amp R`):
  `sdp::Words`, written by `StreamInfo::write_sdp_described` and
  `Duplicates::write_sdp_described` (no words: byte for byte what the other
  writers write), and read by `Sdp::keywords`. `sdp::check_channel_name` (1 to
  31 bytes, no comma, NUL, CR or LF) and `sdp::check_keywords` (at most 64 bytes,
  no NUL, CR or LF) say whether a word may be written.

## 0.1.0-beta.16

Nine crates, at one number; the eight that are published are published
with this release, by the "Publish" run. `anyway-analyzer` stays for the
owner to publish by hand. Only `anyway-dns`, `anyway-stream-proto`,
`anyway-link-core` and `anyway-conformance` carry a change of their own;
the others change their number only.

Moving from 0.1.0-beta.15, nothing breaks (`cargo semver-checks`: no break
found). Two things change what a program sees: `anyway-dns` on Linux and
Android no longer sets `SO_REUSEPORT` on port 5353, so a program that shares
the port by that option alone and starts after ours can no longer bind it
(`DriverStats::port_shared_by_reuse_port_only` says when one that started
before ours is shared with), and the conformance row
`aes67.unicast-keepalive` is narrower and has a switch.

What is in it: two multicast DNS drivers on two interfaces of one computer
that no longer take each other's packets; a link over a long line that
follows the other end to a new path; PTP Signaling messages and the unicast
TLVs (`ptp::signaling`); RTCP reports for the keep-alive of unicast streams
(`rtcp`).

- **Fixed** (`anyway-link-core`) a link with a round trip of 50 ms or more did not follow the other end to a new address or port, as a router gives one: the check of the new address was made again every 50 ms with a new number, and each answer came to the number before. Audio one way was gone for 2 to 31 s, until the link was called again. A check made again keeps its number now, for ten seconds from the first, and the link moves within a round trip and a half. When both ends moved at once, one or both could stay with the old address on a line of any length, because an end's own check used up its answer to the other's: the two are limited apart now, checks to twenty a second and answers to fifty as before.

- **Fixed** (`anyway-dns`, `std`, Linux and Android) two drivers on two interfaces of one computer, in one program or in two of the same user: each could be given the other's multicast DNS packets and not its own, and then found nothing and was not found (the packets were dropped, never listed). The driver's socket has no `SO_REUSEPORT` on Linux and Android now; it shares port 5353 by `SO_REUSEADDR`, as before with Avahi and systemd-resolved, and with a program that has both options. **Changed:** a program that shares port 5353 by `SO_REUSEPORT` alone and starts after ours can no longer bind it (its bind is refused). One that started before ours is still shared with: the driver then sets `SO_REUSEPORT` too and says so in `DriverStats::port_shared_by_reuse_port_only` (the library writes nothing itself; a program should say it in its own log); in that case the fault above can come back.

- `anyway-stream-proto`: `ptp::signaling` reads and writes PTP Signaling
  messages and the four TLVs by which a clock asks another for messages
  sent to it alone (IEEE 1588-2019 13.12, 16.1.4), and tells whom one is
  for (`is_for`). New constants `ptp::SIGNALING` and `ptp::FLAG_UNICAST`.
  `ptp::parse` still reads such a message as `Message::Other`.

- **Added** `anyway-stream-proto`: the module `rtcp`, sender and receiver
  reports with their CNAME and the goodbye (RFC 3550 section 6), read and
  written without allocation. For the keep-alive of unicast streams
  (AES67-2023 6.3).
- `anyway-conformance`: `aes67.unicast-keepalive` is narrower and has a
  switch: a send whose receiver *never* gave a sign of life goes on, and
  strict stops it; one to a machine that answers pings but never says that
  a port is closed goes on under strict too. `aes67.rtcp` is narrower: multicast streams only.
  A Stream older than the release after this one still departs as the rows
  said before.

## 0.1.0-beta.15

Nine crates, at one number; the eight that are published are published
with this release, by the "Publish" run. `anyway-analyzer` stays for the
owner to publish by hand. Only `anyway-conformance`, `anyway-dns` and
`anyway-http` carry a change of their own; the others change their number
only.

Moving from 0.1.0-beta.14, **Breaking** first:

- `anyway-conformance`, feature `statement`: `Section` has the new public
  field `document` and is `#[non_exhaustive]` now, so that code that builds
  a `Section` by a literal no longer compiles, and will not again when a
  field comes. Read sections with `Facts::parse`; build none yourself.
- Nothing else breaks. Two things change what a program sees: on Windows
  `anyway-dns` and `anyway-http` list a card with a 169.254 address (and
  `if-addrs`' feature `link-local` is on for the whole build, which lists
  link-local IPv6 addresses everywhere: see the entry), and
  `anyway-dns` (`unicast`) tells what is whole after 2 s where it waited for
  the slowest name before.

What is in it: a browse through DNS servers (`unicast`) with a subtype, with
TXT left out, that is not held back by names nobody answers about, that is
not ended by a list it could not read, and that keeps to its bound on
addresses; Windows' cards with a 169.254 address, and its cards that are
down; a state that is there before the event that tells of it; a statement
for a family of documents (NMOS) that names its documents.


- **Breaking** `anyway-conformance`, feature `statement`: `Section` has the
  new public field `document` and is `#[non_exhaustive]`. **Change:** read
  sections with `Facts::parse`; build none yourself.
- `anyway-conformance` (`statement`): where a standard is a family of
  documents, a section says with `document` which one it is of. The title
  names every document with rows; the claim, as delivered and under strict,
  those with at least one requirement answered yes on evidence there; a line
  "Not implemented" (every answer no) or "Not claimed" the others. Pages of facts without `document` stay as
  they were.
- `anyway-conformance`: `Standard::Nmos.document()` is "AMWA NMOS", where it
  was a list of documents that went stale. A statement for NMOS names its
  documents in its facts.
- **Added** `anyway-dns`: a browse through DNS servers (`unicast`,
  `driver::DnsBrowse`) takes a subtype, as the service's whole name:
  `_ravenna_session._sub._rtsp._tcp`. And it can leave TXT records out
  (`UnicastBrowser::leave_txt_out`, `DnsBrowseConfig::no_txt`), for services
  whose zones have none.
- `anyway-dns` (`unicast`): names in a zone that nobody answers about hold
  the others back no longer. Until now nothing was told before each had
  timed out. Now what is whole is told once 2 s have passed, the list is
  asked for again when it is due: what is being asked about then goes on, and
  of the others those who have waited longest come first. Where all answer,
  all is told together, as before.
- **Fixed** `anyway-dns` (`unicast`): a host that has only an IPv6 address is
  found through a server that says nothing about IPv4 addresses, and also
  where nobody answers about one name and the next server is dead: until now
  all others were then asked of the dead one only.
- **Added** `anyway-dns`: `UnicastBrowser::awaits`, whether a question is
  still open. A program that puts the questions itself may close the socket of
  one that is not; `driver::DnsBrowse` does.
- **Fixed** `anyway-dns` (`unicast`, in 0.1.0-beta.13 and beta.14): when one
  record of a DNS server's list could not be read, every service missing from
  what was read was taken to be gone. In Anyway Control a registry that is
  there would disappear, for up to five minutes, until a list came that could
  be read. Now nobody is ended by such a list; who is missing from it is
  marked as not confirmed (`unconfirmed_since`), and it is asked for again
  after 30 s.

- **Fixed** `anyway-dns`, `anyway-http` (Windows): a card whose address is
  in 169.254/16 is listed: what a computer gives itself on a network with no
  router, a switch and some devices. Multicast DNS did not use such a card at
  all, so nothing was found there and nothing was announced. Linux and macOS
  had it.
  **For a program that uses `if-addrs` 0.16 itself:** both crates turn on its
  feature `link-local`, for the whole build. `get_if_addrs` then lists
  link-local IPv6 addresses on every system, and 169.254 ones on Windows:
  look at what you do with an IPv6 address from it. A peer filter that takes
  each address's subnet as local admits every link-local IPv6 peer from then
  on. Of ours: Anyway Control (`anyway-control-nmos-net` and
  `anyway-control-net`, `peer.rs`) and Anyway Clock (`http.rs`) have to leave
  them out first; Anyway Route's phone app would take link-local IPv6
  devices from an engine's list, which is to be decided there; Anyway Stream
  lists such cards on Windows too, also one with nothing connected if the
  system gives it (`net::interfaces`).
- **Fixed** `anyway-dns` (`std`): `DnsBrowse::state` has a service by the time
  its `Found` event arrives. For a moment it could still say `Asking`.
- `anyway-dns` (Windows): an interface that the system calls down (nothing
  plugged in) is not used. It was taken to be up.
- **Fixed** `anyway-http` (`client`): this machine's link-local IPv6 address
  on an interface that has no other address is known as its own, called
  through another interface too. And of an `Interface` whose address is a
  link-local one it is noticed that its link was lost while a connect waited.
  A link-local IPv6 address with more than zeros between `fe80` and its last
  64 bits (RFC 4291 §2.5.6) is not called: the BSD systems take an
  interface's number from there.
- **Fixed** `anyway-dns` (`unicast`, in 0.1.0-beta.13 and beta.14): a
  service could be listed with up to twice as many addresses as
  `UnicastLimits::max_addresses`, when its server failed for IPv4 or IPv6
  only and addresses of that kind were known from before. What the server
  says now comes first, and what was known only as far as there is room.

## 0.1.0-beta.14

Nine crates, at one number; the eight that are published are published
with this release, by the "Publish" run. `anyway-analyzer` stays for the
owner to publish by hand. Only `anyway-conformance` and `anyway-http` carry a change of their own; the
others change their number only.

Moving from 0.1.0-beta.13, **Breaking** first:

- `anyway-conformance`, feature `statement`: `Facts` has the new public
  fields `part` and `part_asks` and is `#[non_exhaustive]` now, so that code
  that builds it by a literal no longer compiles, and will not again when a
  field comes. Build it from a file as the generator does, or read it. And
  `Facts::unanswered` gives `Option<Vec<&str>>`, borrowed from the facts,
  where it gave `&'static str`. The entry below says it again.
- Nothing else breaks. `anyway-http` (`client`) has new things
  (`Client::with_interfaces`, `Through`, `Interface`, `Error::Interface`,
  the enum being `#[non_exhaustive]`), and asks `admits` a second time when
  a connection stands and refuses this machine's own link-local addresses
  unless `with_own_addresses`.

What is in it: `anyway-http` `goodbye`, the end of a connection whose last
words arrive; a client that goes out of a named interface; rows of the
conformance registry for Anyway Control's DNS registry first (a switch) and
for what Anyway Route does differently in NMOS channel mapping and status
monitoring; and claims for a part of a standard.

- **Breaking** `anyway-conformance`, feature `statement`, for code that
  builds `Facts` itself: it has the new public fields `part` and `part_asks`,
  and it is `#[non_exhaustive]` now, so that this is the last time a field
  breaks it (code that only reads facts from files needs no change). And
  `Facts::unanswered` gives `Option<Vec<&str>>`, borrowed from the facts,
  where it gave `&'static str`. No repository of ours builds `Facts` outside
  the crate.
- `anyway-http` (`client`): whether an address may be called is asked once
  more when the connection stands, before anything is sent. A connect may
  wait for 3 s, and a computer that was carried to another network meanwhile
  sent its request to whoever had that address there.
- `anyway-http` (`client`): this machine's link-local addresses are known as
  its own, and not called without `with_own_addresses`; but not the IPv6 one
  of an interface that has no other address, called through another one.
- `anyway-http` (`client`): `Client::with_interfaces`, for a connection that
  has to go out of one interface (`Through`, `Interface`: its index and an
  address it has) whatever the routes say, and `Error::Interface` where the
  system refuses or that interface is not there now. The crate has one `unsafe`
  block, on Windows only, for the socket option there.
- `anyway-conformance`: four rows for what Anyway Route does differently in
  NMOS channel mapping (IS-08) and status monitoring (IS-12, BCP-008), from
  its release that has them: `nmos.map-sends-routed`,
  `nmos.map-answered-early`, `nmos.monitor-new-start` and
  `nmos.monitor-not-measured`; none has a switch. A shortfall,
  `nmos.leap-seconds-built-in`: on Windows and mostly on macOS the offset
  between TAI and UTC is built in. `nmos.labels-refused` records a choice
  MS-05-02 leaves open. `nmos.cors-listed` names IS-08 too, and
  `nmos.unicast-dns-sd` IS-09.
- **Added** `anyway-http`: `goodbye` (feature `tokio`), the end of a
  connection, so that what was written last arrives. A socket closed with
  bytes of its peer unread is reset, and on Windows the peer then loses what
  it had not read yet, the reason a WebSocket is closed with, say.
  `Goodbye::new(within, bytes)` ends the sending side, then reads and drops
  what still comes until the peer closes or a bound is reached (1 s and 1 MiB
  by default). `Goodbyes::new(most)` lets only so many wait at once, apart
  from the places of a server: when one more comes, one is dropped, first the
  longest waiting that has sent nothing since. The listeners of `api` and
  `page` use it, with the bounds they had.
- `anyway-conformance`: the departure `nmos.dns-registry-first`, for Anyway
  Control: registries that a DNS server names come before those found by
  multicast, whatever their priority, and multicast is browsed too while
  none of them responds or can be used. Strict follows IS-04.
- `anyway-conformance` (`statement`): facts about one part of a standard
  say so with `part`, and the claim names that part, also in the index.
  `part_asks` then lists all that the part asks, and the claim says how much
  of it is not answered; `scope` says what is left out. `Facts` has the new
  public fields `part` and `part_asks`.

## 0.1.0-beta.13

Nine crates, at one number; the eight that are published are published
with this release, by the "Publish" run. `anyway-analyzer` stays for the
owner to publish by hand. Only `anyway-dns` and `anyway-http` carry a change
of their own; the others change their number only.

Moving from 0.1.0-beta.12: nothing **Breaking**. What is new is below.

- `anyway-http` (`client`): before a `Session` uses its connection again it
  asks the system itself whether anything came on it. An answer nobody
  asked for, or a 408, that came while the caller worked without yielding
  was taken for the next answer.
- **Added** `anyway-dns`: `unicast`, browsing for a service through DNS
  servers (RFC 6763 in a network's own domains) as a state machine with no
  I/O: random numbers, one question about a name at a time, an answer
  believed only about what was asked, TCP when it is cut short, the next
  server when one is silent. A name of a private network (`lan`,
  `home.arpa`, `internal`...) is not asked of a server on the internet, and
  one under `local` of none; a domain only of the servers it came with
  (`DnsNetwork`). What no server confirms any more stays and is marked
  (`unconfirmed_since`). DNSSEC is not checked.
- **Added** `anyway-dns`, feature `std`: `driver::DnsBrowse`, that browse on
  real sockets, each question from a port of its own, on a thread; it starts
  without a network and asks until there is one. `driver::system_dns` reads
  the computer's DNS servers and search domains (Linux and macOS:
  `/etc/resolv.conf`; Windows: each adapter that is up).

## 0.1.0-beta.12

Nine crates, at one number. Eight are published with this release, by the
"Publish" run. `anyway-analyzer` is a new name on crates.io and is not
published yet: the owner publishes it by hand, so it may come some days
after the others, from this tag.
`anyway-clock-discipline`, `anyway-link-core`, `anyway-ptp-servo`,
`anyway-trust` and `anyway-analyzer` carry no change of their own.

Moving from 0.1.0-beta.11:

- **Breaking** `anyway-conformance`, for code that matches on `Evidence`
  or builds `ProductFacts`: statements can name a run as evidence (`run:`)
  and a product may be without a statement (`without_statement`). The list
  of changes is below, by crate.
- `anyway-http` has a limit on memory (`Server::limits`) and, behind the
  feature `client`, a client; a request that finds no room is answered 503
  with `Retry-After`. A program that moves to this server reads the entry
  "a program that moves to this server must" below.
- `anyway-dns` can look up the addresses of one host name
  (`Mdns::lookup`), and a browse that loses a device gives its place to a
  new one.

- `anyway-stream-proto`: a channel order reads and writes `AES3`, the
  symbol SMPTE ST 2110-31 adds for one AES3 signal (`ChannelGroup::Aes3`).
  An order with it used to be refused, so every channel read as Undefined.
  `ChannelOrder::needs_am824` says whether an order has one: only an AM824
  stream may declare it.
- `anyway-conformance`: a new row, `st2110-10.fragments`, with the switch
  `--conformance`: a stream whose packets are larger than its interface
  takes is sent in fragments. A statement for ST 2110-10 has to name it.
- `anyway-conformance`: `ptp.records-kept`, `ptp.stated-interval`,
  `ptp.listen-floor` and `ptp.first-delay-req` have a switch,
  `--conformance`: off under strict in Anyway Stream from 0.1.0-beta.11.
  A product that takes this version must carry the rows out, or show them
  as residual.
- `anyway-conformance`: `ptp.priority2-fixed`, `ptp.leap-flags`,
  `st2059-2.fixed-values` and `st2059-2.pdelay-interval` are retired for
  Anyway Stream from 0.1.0-beta.11. `st2059-2.fixed-values` names
  priority1 and priority2 too, which could not be set before that. `ptp.port-states` names the states that are missing:
  FAULTY, DISABLED and PASSIVE.
- `anyway-conformance`: `nmos.second-leg` is retired for Anyway Route from
  0.1.0-beta.4: a Receiver's second leg is received.
- `anyway-conformance`, statements: evidence of a new kind, `run:`, is a
  recorded run of software alone (a test tool, say), which had to be
  called `hardware:`. `without_statement = "left out"` in `product.toml`
  leaves the tables of the standards that have no statement off the page,
  for a product that has few of the switches they name. **Breaking** for
  code that matches on `Evidence` or builds `ProductFacts` itself.
- `anyway-conformance`: the name of the NMOS standards, which a claim is
  made of, no longer has BCP-003-01 and IS-10 in it: no product has built
  either. Their rows stay.
- `anyway-conformance`: `ptp.clock-identity` and `ptp.profile-identifier`
  are retired for Anyway Route from 0.1.0-beta.4, which runs the PTP
  service of Anyway Stream 0.1.0-beta.9.
- `anyway-conformance`: `ptp.follower-priority` is retired for Anyway
  Route from 0.1.0-beta.4 too, with Anyway Stream 0.1.0-beta.10.
- `anyway-conformance`: `nmos.no-reapply` says what is left of it in
  Anyway Route from 0.1.0-beta.4: the same activation again starts the
  stream again, with a bound on how often.
- `anyway-conformance`: `aes67.late-burst` is against ST 2110-31 5.6 too,
  which asks for the sender timing of AES67 7.5. Strict for `st2110-31`
  alone now turns it off, and a statement for ST 2110-31 has to name it.
- `anyway-dns`: the addresses of one host name can be looked up, for a
  program that was given a `.local` name and never browsed for the device:
  `Mdns::lookup(host, purpose, within)`, `Mdns::start_lookup`, and
  `lookup::Lookups`, the state machine with no I/O. It asks for A and AAAA
  records together and gives every address it is told, with its interface;
  two IPv4 or two link-local IPv6 addresses on one network are a
  `conflict`, not chosen between. `LookupFor::Reading` is quick; `LookupFor::Changing` listens for
  1.1 s, for a caller about to change something on the device.
- `anyway-dns`, browsing: **devices that lose their power give their
  places to new ones.** An instance's SRV and address live two minutes,
  its PTR and TXT 75, and until those ran out it held its place in a full
  table: where whole crews of devices come and go, new ones were not
  found for more than an hour. One that has not resolved for 10 s now
  gives way when there is no room otherwise, the longest silent first; one
  that resolves never does. A device that was reached once gives way only
  to one that says how it is reached, not to a name alone, so that forged
  names take no places of devices that are cut off for some minutes. A
  name alone is asked beside the table, where a quarter of
  `max_resolving` more are held for it. Forged devices complete with
  their addresses still take the places of silent ones.
- `anyway-dns`, browsing: a device that found no place, or gave its place,
  **is asked for again** once there is one, 10 s later, and then less and
  less often for 75 minutes. It was only found again when it spoke up
  itself or at the next regular question, up to an hour later.
- `anyway-dns`: `BrowseLimits::max_bytes` bounds what a browser holds in
  bytes (default: no bound but the counts), so that a program that must
  hold thousands of instances need not let a hostile host fill each of
  them with 12 KB. At the bound, a device's changed record replaces the
  old one at once and needs room for the difference only; where a longer
  TXT record finds none, the old one is kept, so the device stays. Sending the
  questions of a large browse no longer copies all known answers at once
  (1.17 MB at 4,389 instances, now 0.13).
- `anyway-dns`: what a browse drops can be told. `Dropped::refused` counts
  the instances that found no place (while it rises, some on the network
  are missing) and `Dropped::gave_way` those that gave theirs;
  `Browser::held` says how much is held; `DriverStats::browses` gives both
  for each browse that runs. The driver told nothing of it before.
- `anyway-http`: `api::Limits`, set by `Server::limits`, says what an API's
  server may hold at once: seats, handlers, connections that wait for
  their TLS handshake, the longest body and all bodies, the longest answer
  and all answers being sent. `Server::memory` adds them up: 79.1 MB as
  they are, 4.6 MB for a small device; with all of it full 72.3 and 3.4 MB
  were measured. `Server::handlers` goes before `Limits::handlers`,
  whichever is given first.
- `anyway-http`, limits a program may now meet, each with a setting: all
  bodies being received or worked on may take 8 MB (`Limits::bodies`) and
  all answers 22 MB (`Limits::answers`), of which room is held for the
  longest that a request may get before the service is asked: what the
  service says (`Service::longest_answer`), or else 1,000,000 bytes for a
  `GET`, `HEAD` or `OPTIONS` (`Limits::answer`) and 64 KiB for any other
  (`Limits::answer_to_change`). Who finds no room for two seconds is told
  503, and nothing was done. An answer that is longer than that is not
  sent: the client is told 500, and for a change the true status with no
  body. The page listener has no limit on an answer, as before.
- `anyway-http`: **a slow body or answer can be cut** when the memory for
  them is used up: one that moves at less than 16 KiB a second and is two
  seconds behind that, or, after half a second, one of an address that has
  more than a quarter of it. With nobody waiting an answer is given up when its client is
  five seconds behind that rate; until now each had five seconds in all, so
  a slow client now gets a long one whole. What is cut is counted
  (`Counts::cut`) and told (`Server::lost_answers`).
- `anyway-http`: an API's server answers a WebSocket upgrade that has a body
  with 400. The body was the program's to hold, counted by nobody.
- `anyway-http`: after the last answer to a change, or with bytes of the
  client unread, an API's server waits for up to a second until its client
  closes, so that the answer is not lost. It holds no seat from others
  meanwhile.
- `anyway-http`, **a program that moves to this server must**:
  - say in `Service::longest_answer` how long an answer may be. **Its
    lists do**, as they know their length: a list that says nothing holds
    a megabyte, of which there are 16 for all. A registry answers a
    `POST` with the resource it was sent, so it says the length of the
    request's body and what it adds; without that the client gets the
    status and no body when that is over 64 KiB;
  - change nothing in `Service::upgrade`: its client can be told 404
    afterwards;
  - set `Limits::answer` where a list can be over 1,000,000 bytes, as one
    that grows with the number of devices.
- **Security** `anyway-http`: a client may send 8 KiB before its TLS
  handshake is done, and is closed after that. In 0.1.0-beta.11 it could
  have the server keep 64 KiB of a first message that never ended, about
  4 MB in all at the usual limit on turns (estimated). Only a program that
  turned TLS on is affected. With no setting; for both listeners.
- **Added** `anyway-http`: a client (feature `client`, off by default):
  requests, a kept connection (`Session`) and the opening of a WebSocket,
  each under a bound in bytes and one deadline; HTTPS with `tls` on too,
  believing only the authorities and keys the operator names. No redirect
  is followed, a request that changes something is never sent twice, and an
  access token goes over TLS only. It never connects to this machine, by
  loopback or by one of its own addresses, unless the program opens that by
  name.
  A connection that carried a request body is closed on our side after its
  answer, whatever the server does: no request follows a body on it. Not
  tried on Windows or under TLS.
- **Changed** `anyway-http` (`auth`): an authorization server's answers are
  read by the client's reader. Refused now, and read before: an answer in a
  content coding (nobody asked for one), one whose status line comes after
  an empty line, a `Content-Length` with a sign (`+2`), and a chunked body
  without the empty line at its end.
- `anyway-http`: `head::without_token` also takes an `access_token` out that
  follows a `;`, so that it does not reach a log.

## 0.1.0-beta.11

Nine crates. Eight are published with this release: `anyway-dns`,
`anyway-stream-proto`, `anyway-ptp-servo`, `anyway-conformance`,
`anyway-clock-discipline`, `anyway-link-core`, `anyway-http` and
`anyway-trust`. `anyway-dns`, `anyway-ptp-servo`,
`anyway-clock-discipline`, `anyway-link-core` and `anyway-trust` are as
they were in 0.1.0-beta.10, under the new number.

The ninth, `anyway-analyzer`, is new. A new name on crates.io is
published by hand, so its first version may appear some days after the
other eight, at this version and from this tag. No crate here depends
on it.

Moving from 0.1.0-beta.10:

- **Breaking** `anyway-http`: an upgrade is handed over on a
  `conn::Conn`, which may be under TLS, not on a `TcpStream`
  (`api::Upgrade`, `page::Upgraded`), and `UncheckedRequest` has a new
  field, `authorization`.
- `anyway-http`, limits a program may now meet, each with a setting: an
  API's `Service` is called on the runtime's blocking threads, at most
  16 calls at once, and while all 16 are slow a request is answered 503
  (`Server::handlers`); with every seat taken the connection that has
  waited longest for a request may be closed for a newcomer
  (`Server::evictions`); at most half of a listener's seats are
  WebSockets, 16 of one address (`Server::websockets`); an IPv6 /64 is
  weighed as 16 addresses for seats, waiting places, turns and
  handlers, and may hold 384 seats; two `Authorization` headers are 400. The
  plain-text body of a refusal is now its reason, not the status's
  name.
- **Breaking** `anyway-conformance`, for code that builds `Facts` or
  `ProductFacts` itself: each has a new field.
- `anyway-conformance` has 17 new departures and one changed. Of the
  new ones 16 have no switch and show as residual, and
  `nmos.cors-listed` is on by default. `ptp.sync-required` now has a
  switch: a product that takes this version must carry it out (turn it
  off under strict) or show it as residual, and so for
  `aes67.late-burst` of 0.1.0-beta.10 where that is not done yet. A
  product's statement for AES67, IEEE 1588, ST 2059-2 or NMOS fails its
  check until it names the new rows against its standard.
- `anyway-conformance`, the statement check is stricter in three ways
  that can fail a statement which passed: a CI step counts only in a
  job whose every key is known; a step name that is in two workflow
  files is refused; and every setting and line a statement prints is
  tried.
- `anyway-conformance`: `ptp.foreign-window-floor` switches by itself.
  A product that turned it off together with
  `aes67.announce-interval` and `aes67.announce-timeout` must switch it
  on its own.
- `anyway-stream-proto` (frozen) has one addition and no change.

### `anyway-conformance`

- `anyway-conformance`: `ptp.sync-required` has a switch,
  `--conformance`: off under strict in Anyway Stream from 0.1.0-beta.10.
  A product that takes this version must carry the row out, or show it as
  residual.
- `anyway-conformance`, statements: `strict_with` in a standard's facts,
  the flags that strict for it needs besides the setting
  (`--ptp-profile st2059-2`), is said in the line that says how strict is
  given. The check now tries a whole printed line: a flag that departs is
  refused as the command refuses it, and where `flags` in `product.toml`
  names the document that lists the command's flags (`strict_with` needs
  it), a flag that is not there fails. `statement::printed_lines` gives
  the lines, for a product to try with its own command. **Breaking** for
  code that builds `Facts` or `ProductFacts` itself: each has a new field.
- `anyway-conformance`: `ptp.follower-priority` is retired for Anyway
  Stream from 0.1.0-beta.10: a clock that only follows reports priority1
  and priority2 128.
- `anyway-conformance`: overrides may stand alone (`aes67=strict`). They
  have no global then, so they are over what the lower sources give, or
  the built-in `anyway`: over a file that says `strict`,
  `ptp.serve-hold=on` is strict with that one departure. They were
  refused, though the statements print them. A global after an override
  has a reason of its own, `ParseErrorKind::GlobalNotFirst`.
- `anyway-conformance`: `st2059-2.fixed-values` names only the two
  intervals: Anyway Stream takes `--ptp-announce-timeout` under ST 2059-2
  from 0.1.0-beta.10.
- `anyway-conformance`, feature `statement`: the check fails when a
  statement or the page prints a setting that the parser or the resolver
  refuses, in the product's own notes too. `statement::printed_settings`
  gives the settings a text prints, for a product to try with its own
  command.
- `anyway-conformance`: `ptp.leap-flags` is about a clock on its own time:
  Anyway Stream from 0.1.0-beta.10 announces the leap second of a master
  it has lost while it carries that one's time on.
- `anyway-conformance`: `ptp.foreign-window-floor` switches by itself; it
  no longer goes with `aes67.announce-interval` and
  `aes67.announce-timeout`, which go with `aes67.priority1`.
- `anyway-conformance`, statements: a CI step in a job with one
  condition now counts as evidence, the one that keeps a job from running
  for a draft pull request or one of dependabot's:
  `if: ${{ github.event_name != 'pull_request' || (!github.event.pull_request.draft && github.event.pull_request.user.login != 'dependabot[bot]') }}`,
  word for word. Every other condition on a job, and any on a step but
  `${{ !cancelled() }}`, still fails the check. A statement that rests
  on such a step says so in its head, in a new line "When the evidence
  runs", so a product whose workflows take the condition makes its
  statements again. The generator does not read `on:`: when the
  workflow runs outside pull requests is not in the statement. The line
  also says that a change merged from one of dependabot's own pull
  requests was not tested by such a step before the merge.
- `anyway-conformance`, statements, stricter: a CI step counts only in
  a job whose every key is known not to keep the job from running:
  `name`, `runs-on`, `permissions`, `timeout-minutes`, `env`,
  `container`, `defaults` that only set `shell: bash`, and a `strategy`
  of `fail-fast` and a `matrix` of plain lists (`name: [a, b]`). Until
  now only `if` and `continue-on-error` were judged, so a step in a job
  with `needs:`, a job-level `uses:`, or a matrix with everything
  excluded counted as evidence. A workflow's own `defaults:` are judged
  the same way. No statement made so far rested on such a job.
- `anyway-conformance`, statements, stricter: a step name that is in
  more than one workflow file is refused as evidence. Evidence names a
  step without its workflow, so a namesake in a workflow that runs at
  other times, or never, could stand in for the one meant. The same
  name in two jobs of one workflow is as before.
- `anyway-conformance`: 17 new rows in the departure registry, each for
  something Anyway Stream or Anyway Route does today that no row said.
  For PTP: `ptp.sync-required`, `ptp.records-kept`,
  `ptp.stated-interval`, `ptp.listen-floor`, `ptp.first-delay-req`,
  `ptp.follower-priority`, `ptp.management-read-only`, `ptp.leap-flags`
  and `ptp.priority2-fixed`; for ST 2059-2, `st2059-2.fixed-values` and
  `st2059-2.pdelay-interval`; for NMOS, `nmos.no-reapply`,
  `nmos.sends-left-out`, `nmos.second-leg`, `nmos.source-port` and
  `nmos.unicast-dns-sd`. None of those has a switch, so strict shows
  them as residual and no product has to carry them out. One has:
  `nmos.cors-listed`, that Anyway Route answers a web page only if its
  origin is listed, with `--nmos-allow-origin '*'`, which lets any web
  page change the node. It is on by default. A statement for AES67,
  IEEE 1588, ST 2059-2 or NMOS has to name the rows against its standard
  before it can be made again. `nmos.second-leg` and
  `nmos.no-reapply` describe faults that Anyway Route is fixing: they
  stay, as Route's released versions have them, and Route retires them
  when its fix is released.

### `anyway-http`

- **Breaking** `anyway-http`: an upgrade is handed over on a `conn::Conn`,
  which may be under TLS, where it was a `TcpStream`: in `api::Upgrade`
  (`Pieces<Conn>`) and `page::Upgraded`. `UncheckedRequest` has a new
  field, `authorization`; its `Debug` shows neither that nor an
  `access_token` in the target. Two `Authorization` headers are 400.
- `anyway-http`: HTTPS as AMWA BCP-003-01 asks (feature `tls`:
  `api::Server::tls`, `page::Pool::with_tls`), certificates changed with
  no restart (`Tls::replace`), and a device's own certificate (feature
  `self-signed`). A connection holds no seat before its handshake is
  done, and so many handshakes begin in a second (`Tls::with_limit`): the
  others wait, addresses in turn. Off by default.
- `anyway-http`: access tokens, the resource server's side of AMWA IS-10
  (feature `auth`: `auth::Authorizer`, `api::Server::tls_and_tokens`).
  Over HTTPS only. Off by default. A token's `iat` and `nbf` may be 5 s
  ahead of the device's clock, where IS-10 allows nothing
  (`Authorizer::leeway`).
- `anyway-http`: an API's `Service` is called on the runtime's blocking
  threads, at most 16 calls at once (`Server::handlers`), so it may wait
  for a lock or write a file; one that panics is a 500. It was called on
  the connection's task, and a slow one held up every other connection of
  a small device. One that runs for 5 s is counted; while all 16 do, the
  program is told once (`Server::slow_handlers`) and requests are answered
  503 at once.
- `anyway-http`: with every seat of an API listener taken, the connection
  that has waited longest for a request is closed for a newcomer, where
  the newcomer was told 503: not before it has waited 1 s, only of an
  address that holds two more than the newcomer's, and within a budget
  where that holds only a few (`Server::evictions`). A request that has
  begun gives way after those that wait, when it stops or takes over two
  seconds. A few seats are loopback's alone
  (`Server::loopback_seats`).
- `anyway-http`: at most half of an API listener's seats are WebSockets,
  16 of one address, and half of all of one IPv6 /64
  (`Server::websockets`); one more is told 503 and the program is told for
  its log (`Server::websocket_refusals`). The
  plain-text body of a refusal is now its reason, not the status's name.
- `anyway-http`: `Server::counters` counts what a listener turned away:
  peers, connections, requests, handshakes, and connections closed for
  newcomers; and the service's slow answers.

### `anyway-stream-proto`

- `anyway-stream-proto`: `Sdp::exclude_sources` gives the sources an
  exclude-mode source filter shuts out for a group, as
  `Sdp::include_sources` gives the ones an include filter names.
  `StreamInfo::source` says in its description that it is not for
  deciding who may send.

### `anyway-analyzer` (new)

- New crate `anyway-analyzer`: measures AES67 and ST 2110-30/-31 audio
  streams and the PTP beside them from packets (or, with the `pcap`
  feature, a pcap or pcapng file's bytes), and reports each check as a
  verdict that names its clause. Written in Anyway Stream's repository
  (its pull request 158) and moved here before its first release,
  because Anyway Route uses it too. `no_std` with `alloc` without the
  `pcap` feature. Settling: the report's types may still change. The
  `anyway analyze` command stays in Anyway Stream. Design:
  `docs/design/analyzer.md`.
  From its second review, before any release: an outage of about one
  cycle of sequence numbers or more is counted as its loss, by the RTP
  timestamp and the time gone; a step of the capture clock that the
  PTP leader's Syncs show is not held against a stream or the leader's
  intervals; RTP timestamps are held against the leader's time as each
  packet comes, so a capture clock that drifts does not move them; a
  flow to a described address is a stream from its second packet, not
  its first, silent streams give way when 4096 are followed, and a
  report gives 256 streams at most one by one; a report that leaves a
  stream out is never a pass; and every level a bound of the tool's
  own gives is marked (`OWN_BOUNDS_IN_PART`).
  From its fourth review: a verdict says whether the whole can be
  good without its check (`Verdict::required`), and the report lists
  what was not judged (`not_judged`) and, beside "good", the checks
  that were not made (`checks_not_made`); a stream seen for less than
  a whole second is not judged; a described stream that is absent
  fails (`described_absent`), and one that ends over 1 s before the
  capture does (`ended_early`); every packet is held against the
  description, so one packet of another payload type, length or
  timestamp step fails with its count and time (`format_constant`
  with no description); two addresses described as one stream sent
  twice that do not carry the same packets fail (`described_pair`);
  a frame cut short within its payload is read to its RTP header
  (`Datagram::cut`) and any frame cut short leaves the whole not
  judged (`frames_truncated`). From its fifth review: a stream that
  begins over 1 s after the capture did is said as one that ends early
  is (`began_late`); another source "took over" only when it began
  within 1 s after the first stopped, which warns (`source_changed`);
  IP fragments leave the whole not judged (`frames_not_read`); the
  source a description names (its source filter, read by
  `Sdp::include_sources` and `Sdp::exclude_sources`, or its `o=` line
  when a source heard there matches it) is the described stream, so
  its absence, late start or early end fails whatever else sends to
  the address; and a leg of a found pair is expected whole whatever
  else sends to its address.
  From its third review: a flow is a stream when its packets go
  further on in one numbering, not when each is the next, so a stream
  that loses every other packet from its first is reported with its
  loss; packets to a described address that belong to no stream that
  was followed are a verdict of the capture (`described_traffic`), as
  are a second source there (`described_sources`) and streams left out
  (`streams_left_out`); every stream is judged and the 256 listed are
  the worst, not the ones with the most packets; and a report has an
  `outcome` (`good`, `warn`, `fail`, `not_judged`) made in one place,
  `Judgement`, which is good only by evidence: a capture with nothing
  to judge is "not judged". With no PTP in the capture a break's text
  says that a clock step and a stall cannot be told apart.
- `anyway-analyzer`: `live`, measuring a stream as a program receives
  it: a lock-free tap of packet records (`tap`, `TapWriter`,
  `TapReader`) and `LiveAnalyzer`, which gives a rolling report in
  windows and says what this way does not see. Windows run on the
  caller's clock (`poll(now)`), so they close when no packet comes and
  when the packets' clock steps; a leg with no packet for 1 s fails
  (`live_arrival`), and so does a window a leg had no packet in; a
  window the tap dropped records in is said to be not judged
  (`last_closed`); sequence state is carried between windows, so a
  packet late across a window's end is not a loss; a report gives 4
  streams a leg at most. From its third review: a leg is judged
  by the packets of a stream on it, so packets that make no stream
  fail it; each window and the totals keep every leg's longest
  silence and its changes of source, and a silence of over 1 s
  anywhere in a window fails it (`live_silence`,
  `live_source_changed`); a poll that comes over 1 s late, or a
  caller's clock that goes back, leaves its window not judged and is
  counted (`late_polls`, `caller_clock_back`), and windows go on; and
  `LiveReport::outcome` is the whole, made by `Judgement`: one window
  not judged keeps it from being good. From its fourth review: the
  outcome never turns back (one `Judgement` for the run, shown every
  judged window, every window that will not be judged, a silence and
  a change of source when they happen, and what stands for half a
  second in the windows not yet judged), so a run that ends just
  after a fault is not good; two legs that do not carry the same
  packets fail when described as a pair and are otherwise not judged
  (`live_pair`); `LiveReport` has `not_judged` and `checks_not_made`;
  `LiveAnalyzer::outcome` gives the outcome without the report; and
  every report says beside "good" that a stop in its last second is
  not seen (`LAST_SECOND`, `LIVE_LAST_SECOND`, and the outcome line).
  From its fifth review: a pair is found within a few packets of a
  window's start, so a good pair of long packets no longer fails or
  goes "not judged" there; a window the caller's clock left unjudged
  still fails for the packets lost in it; a window not judged for a
  receiver clock that changed says so.
  PTP path delay is kept
  as a series for each requester, with a new verdict,
  `ptp_path_delay_jumps`. A measurement of senders that send 2 or 4
  packets a wake (`tests/burst_capture.rs`; the answer is in the
  design document, "Packets sent in bursts").

### The repository

- The gates: `scripts/check-doc-links.py` fails when a Markdown file
  links to a file that is not in the repository. It does not check
  headings (`#...`) or addresses outside the repository. The same file
  as Anyway Stream's.
- Releasing: `publish.yml` has a new input, `ref`, for a dry run before
  the tag exists: the full id of a commit on main, checked in place of
  the tag's code. A run that publishes refuses it.
  `scripts/check-release-tag.sh` takes the commit as a second argument.

## 0.1.0-beta.10

Eight crates. Two are new: `anyway-http` and `anyway-trust`.
`anyway-dns`, `anyway-stream-proto` and `anyway-ptp-servo` are as they
were in 0.1.0-beta.9, under the new number.

Moving from 0.1.0-beta.9:

- `anyway-conformance` has a new departure, `aes67.late-burst`. A
  product that takes this version must carry the row out (turn it off
  under strict) or show it as residual. Until it does one of them its
  own check of unknown rows fails, on purpose: Anyway Stream's test
  `a_row_this_program_does_not_know_is_residual` does.
- Nothing else needs a change: no API of 0.1.0-beta.9 breaks.
  `anyway-clock-discipline` and `anyway-link-core` have additions and a
  fix each.
- `anyway-http` and `anyway-trust` have no earlier release to move from.

### `anyway-conformance`

- `anyway-conformance`: a new departure, `aes67.late-burst` (AES67-2023
  7.5; Stream and Route, on by default, off under strict). A sender woken
  late sends every packet that is due, up to 100 ms late; the clause's
  limit is 17 packet times, or 17 ms if less. A product that takes this
  version must carry the row out, or show it as residual.

### `anyway-clock-discipline`

- `anyway-clock-discipline`: `SysStatus::estimated_error_ns` is how far
  off the clock is estimated to be, to be said beside "locked" (none
  with the PI servo, which has no model of its error); with
  noisy readings "locked" also needs it to be within
  `locked_within_max_ns`. `SysSync::status_after` gives both some time
  after the last reading.
- `anyway-clock-discipline`: `phc::PhcReader` reads a card's clock (from
  Anyway Stream's `RealtimeReader`; a passing failure no longer ends the
  use of the best method), `pps::PpsReader` a kernel PPS source, and
  `linux::SystemClock::set_errors` tells the kernel how good the clock
  is, or that it has no time.

### `anyway-link-core`

- `anyway-link-core`: a link's delay no longer begins to grow for a round
  trip that was long for a moment. The rule is that too little of the delay
  was left for ten seconds, and the round trip was judged only as it was at
  the end of them.

### `anyway-http` (new)

- New crate `anyway-http` (settling; a new name, so the owner publishes
  its first version by hand: RELEASING.md, "A new crate"): HTTP/1.1 for a device on a LAN, serving only. It is
  the listener parts of two crates of Anyway Control made one: the page
  listener of `anyway-control-net` (`web.rs`) and the API listener of
  `anyway-control-nmos-net` with the guard of `anyway-control-nmos`.
  With no features (no standard library, no I/O): `authority` (an
  authority read strictly, and the one `Host` rule), `guard` (the
  `Host`, `Origin` and `Content-Type` checks of an API, and its CORS
  policy), `head` (a request head read under bounds, an answer
  written), `prefix` (IP prefixes) and `seats` (connections per address
  and per IPv6 /64). With the `tokio` feature: `io` (requests read
  under deadlines, keep-alive, `100 Continue`), `peers` (which peers a
  listener serves) and `page` (a page's files with ETags and gzip, the
  per-address bounds, and the WebSocket upgrade).
  What differs from the two it came from:
  - One `Host` rule, the stricter of the two wherever they differed: a
    public, documentation, multicast, unspecified or IPv4-mapped address
    literal, a trailing dot, and a port that is 0, over 65535 or written
    with a leading zero are refused (the API listener served them). A
    `.local` name stays served (the page listener's answer; the API
    listener refused it unless listed). Every case is in the test
    `the_stricter_host_rule_is_kept_case_by_case`.
  - A control character in the request line or inside any header's
    value is refused with 400 by both readers (a tab between words
    included), and `encode` writes none: an echoed `Origin` cannot
    carry one.
  - The page listener has no WebSocket in it. An upgrade that passes its
    checks is handed to the program unanswered (`page::Upgrade`) with
    its place in the pool (`page::Place`), which the program gives back
    when its handshake is done. The subprotocol it checks is an option
    (`WebOptions::ws_protocol`, `ws_reserved`), and `WebOptions` has no
    `private` field.
  - Both readers take at most 64 header fields in 8 KiB (the API reader
    took 48).
  - `head::refusal` answers in plain text; the JSON error body of an
    NMOS API is its caller's.
- `anyway-http`, after its security review, before any program uses
  it. The ordinary way in for an API is `api::serve`, which makes every
  check (peer filter, seats with a total, reader, guard) before a
  `Service` is asked; the bare reader is `io::read_unchecked` and returns
  an `UncheckedRequest`, which only `guard::admit` turns into a
  `Request`. The guard refuses a WebSocket upgrade whose `Origin` the
  policy does not let read, and `Cors::NoPages` refuses every request
  that has an `Origin`. `host_allowed` takes a `HostRule`: a listener on
  loopback or for named peers (`Reach::Narrow`) no longer serves
  `.local` names or private literals, and a `Host` that is the address
  the connection came to is always served. The page listener: a body is
  written in 64 KiB pieces, each at 16 KiB/s at least; with every place
  being answered, the address that holds the most gives one up to a
  newcomer; a `Place` is taken back after 10 s and an address has 2 in
  the program's hands; of equal silent addresses the oldest connection
  goes; HTTP/1.0 without a `Host` is 400, and two `Origin` fields are
  400. Every accepted stream is written at most 64 KiB at a time
  (`io::Pieces`). A control character above 0x7f in a request target is
  refused (found by the fuzzer).
- `anyway-http`, second round: a connection that came in on a loopback
  address gets the narrow `Host` rule whatever its listener was told (a
  page listener left at its default, a wildcard bind reached on
  127.0.0.1). `guard::Request` no longer derefs to `UncheckedRequest`;
  it has methods, and `read_only()` says that its page may read and not
  write, for what a service takes on a WebSocket. The `tokio`
  feature turns on tokio's `rt`, which `api::serve` needs: with that
  feature alone the crate did not build outside this workspace.

### `anyway-trust` (new)

- **New crate `anyway-trust`** (settling), from Anyway Control before its
  first release: a device's identity key, pairing by six digits and by a
  pasted line, the store of approved peers, removal, and changing a key
  without pairing again; `no_std` with `alloc`, no I/O. The design is
  `docs/design/pairing.md`. Against the crate as it was in Anyway Control,
  the roles, the mode and the device lock are gone from it: `PeerBook<T,
  S>` takes them as the host's own types (`Use::Control(T)`, `settings:
  S`), and the file has them under `settings`. The store does not rely on
  those types being strict: what they would not write back as it was is not
  known, and what would not read back is refused (`BookError::HostPart`;
  `to_json` gives a `Result`). A chain of key changes that comes to a key
  twice is refused; it damaged the store.
  What is read as a host's type is checked on every read (written again
  and compared, with no field twice), so a loose type of the host's
  cannot let more through than the file says; and `to_json` can refuse.
  A new name: the owner publishes its first version by hand
  (RELEASING.md, "A new crate").

## 0.1.0-beta.9

Six crates: `anyway-dns`, `anyway-stream-proto` and `anyway-ptp-servo`,
and three new ones, `anyway-conformance`, `anyway-clock-discipline` and
`anyway-link-core`.

Moving from 0.1.0-beta.8:

- `anyway-dns` and `anyway-stream-proto` (frozen): nothing to change in
  code that builds today. Three behaviours differ. `Responder::register`
  and `Txt::push` now refuse names and keys the RFCs forbid, where they
  took them before, so handle the error if such input can reach them. A
  description with no `a=ptime` at 44.1 kHz or 88.2 kHz is read as 48 or
  96 frames a packet, not 44 or 88. With the `std` feature, `anyway-dns`
  brings `socket2` 0.6 and, on Windows, `windows-sys` 0.101.
- `anyway-ptp-servo` (settling) has three breaks, each marked below. Add
  a `_` arm to any `match` on `ServoKind`, `ServoState`, `StampSource`,
  `replay::Program`, `sim::Mode`, `sim::Pdv` or `sim::Event`. End any
  `KalmanConfig { .. }` literal with `..KalmanConfig::default()`. A
  crate with that `_` arm should require `anyway-ptp-servo` as
  `"0.1.0-beta.9"`: against 0.1.0-beta.8 the arm is an unreachable
  pattern.
- The three new crates have no earlier release to move from.

### `anyway-dns`

- `anyway-dns`: a reply to a legacy query (a resolver not on port 5353)
  writes the name inside SRV and NSEC data in full; it was compressed,
  which RFC 6762 §18.14 forbids there. No change to the API. Multicast
  is as it was.
- `anyway-dns`: `Responder::register` refuses an instance name holding
  an ASCII control character (`ResponderError::BadInstance`; RFC 6763
  §4.1.1). `Txt::push` refuses a key that is empty, holds `=`, or is not
  printable US-ASCII (`Error::Unwritable`; RFC 6763 §6.4); both took
  them before.
- `anyway-dns` (`std` feature): the socket driver is built on `socket2`
  0.6 (was 0.5) and, on Windows, `windows-sys` 0.101 (was 0.61).
  Neither is part of the crate's API. A program that also uses `socket2`
  0.5 or `windows-sys` 0.61 itself builds both versions until it moves.

### `anyway-stream-proto`

- `anyway-stream-proto`: a description's `s=` line is never empty (no
  name is written `s=-`; RFC 8866 clause 5.3), and a NUL, CR or LF in a
  session's name is written as a space, so a name cannot add lines to a
  description.
- `anyway-stream-proto`: a description with no `a=ptime` is read as
  AES67-2023 7.2.1's required packet, 48 frames at 44.1 kHz too (and 96
  at 88.2 kHz); it was a millisecond's 44 (and 88).

### `anyway-ptp-servo`

- `anyway-ptp-servo`: `sim` gains what the NTP poll tests need (from
  the same pull request); additions only.
- **Breaking** (`anyway-ptp-servo`, settling): one of those additions
  is the variant `sim::Mode::Ntp`, on an enum that was exhaustive in
  0.1.0-beta.8. No Anyway product matches on it.
- **Breaking** (`anyway-ptp-servo`, settling): `ServoKind`,
  `ServoState`, `StampSource`, `replay::Program`, `sim::Mode`,
  `sim::Pdv` and `sim::Event` are `#[non_exhaustive]`: a `match` on any
  of them outside the crate needs a `_` arm. Each of them is expected to
  grow, and a new variant is then no break.
- `anyway-ptp-servo`: `Servo::set_measurement_std` (does nothing by
  default), `KalmanConfig::unknown_noise` (off by default) and
  `KalmanConfig::ntp()`, whose documentation says which false servers no
  servo can see through. PTP's settings behave as they did.
- **Breaking** (`anyway-ptp-servo`, settling): `KalmanConfig` has the
  new field `unknown_noise`, so a `KalmanConfig` literal without
  `..KalmanConfig::default()` no longer builds.

### `anyway-conformance` (new)

- New crate `anyway-conformance` (settling): the conformance switch
  every Anyway product reads its setting with. Written in Anyway
  Stream's pull request 157 and brought here before it merged there.
- `anyway-conformance`, for Stream's phase 2: rows retired once Stream
  carries them out (`ptp.clock-identity`, `aes67.master-ranges`,
  `ptp.profile-identifier`) are never on for Stream, and stay live for
  Route and Clock until they do the same (`Departure::retired`,
  `status(product)`, `is_live(product)`); each election row names
  `--conformance` as its own switch.
- `anyway-conformance`: nine rows of Stream's library are Route's too
  (PTP states, time source and allow-list, the PTP domain, RTCP, TSMODE,
  SAP), so a statement for Route no longer leaves them out.
- `anyway-conformance`: a row a product has on by default with nothing to
  turn it off is residual under strict (Route's private listener); the
  built-in default cannot be replaced (`SettingRefused`, which was
  `Pinned`).
- `anyway-conformance`, feature `statement` and the tool
  `anyway-conformance`: writes a product's conformance statement for each
  standard from the registry and the product's facts, as Markdown, and
  `--check` fails when a committed one is stale. "Conforms to" needs
  every statement of the standard's form (`statement::forms`) answered,
  on evidence that is there to look at. Off by default, so the
  library stays `no_std` with no dependencies.
- `anyway-conformance`: `Standard`, `PtpParam`, `Profile`, `PtpRefusal`,
  `IdentityRefusal` and `ParseErrorKind` are `#[non_exhaustive]`, so a
  standard, a constrained value, a profile or a reason can be added
  without a break. `Product` is not: a new product is meant to stop the
  build wherever products are listed.

### `anyway-clock-discipline` (new)

- New crate `anyway-clock-discipline` (settling): the system-clock
  discipline of Anyway Stream's `anyway phc sys` and of Anyway Clock's
  NTP daemon. Written in Anyway Stream's pull request 156 and brought
  here before it merged there. It gains a `std` feature (on by default)
  that holds all of it for now.
  Since that pull request, from an independent review of it:
  `SysSync::set_interval` keeps the holdover delay to the same number of
  readings (with NTP's settings, holdover comes at the third missed poll
  at any poll interval; it was the fourth, and as few as two or as many
  as 48 once the interval had changed); `reading_with` passes over a
  reading near a leap second for a reference on UTC as it does for one
  on TAI; `SysConfig`, `SysStatus`, `SysState`, `sys::Method`,
  `OffsetSource`, `Action` and `Tuning` are `#[non_exhaustive]`; no type
  of `libc` is in the API.
  Its `steerers` module, from Anyway Stream's `phc_tools::linux`, finds
  another program that already steers the clock. Since Anyway Stream's:
  it says so when it runs in a container, which sees its own processes
  only, and when a process cannot be read; an unreadable `/proc` is an
  error (`steerers()`, which hid it, is gone, and `look_for_steerers`
  returns a `Look`); it knows `anyway-ntpd`, ntpd-rs, `busybox ntpd` and
  `ptp4l --time_stamping software`; it reads options as getopt does
  (`chronyd -uproxy` is not `-x`); `phc2sys -c eth1` and an ended
  program not yet reaped are no steerers of the system clock.
  With NTP's settings the Kalman servo starts from the readings' noise as
  the caller measures it (`SysSync::set_noise`): assuming microseconds, it
  threw out most readings of a public server, whose jitter is
  milliseconds, and the clock left (13.6 ms RMS on a recorded run, 1.0
  now). From there it learns the noise both ways, which is for noise that
  changes later and for a first figure that was wrong. "Locked" allows
  for the noise, up to 5 ms off and no more
  (`SysConfig::locked_within_max_ns`).
- `anyway-clock-discipline`: `make_servo_tuned` panics for a
  `ServoKind` it does not know, now that the enum can grow, and never
  makes another servo in its place.

### `anyway-link-core` (new)

- New crate `anyway-link-core` (settling): the logic of audio links between two
  sites, with no I/O: the address rule (private networks and VPNs only),
  calling and answering, the messages (version 2), requests for lost
  packets and the cap on copies, the delay that is measured and then held,
  and the breaker for a line that carries too little. `no_std` with
  `alloc`, no dependencies. Written in Anyway Stream (its pull request
  166), which uses it for `anyway link`; never published from there. It
  has been through a security review there.

## 0.1.0-beta.8

The first release from this repository.

- The three crates are released from this repository
  (https://github.com/Anyway-Audio/anyway-base), with one version for all
  of them. Their names, their APIs and their features are as they were.
- `anyway-dns`: `0.1.0-beta.4` to `0.1.0-beta.8`. No change to its code;
  the version joins the others'.
- `anyway-stream-proto`: `ptp` gains the peer delay messages (Pdelay_Req,
  Pdelay_Resp, Pdelay_Resp_Follow_Up) and the identifiers of IEEE 1588's
  default profiles; `ptp::management` gains the matching fields. Written
  in Anyway Stream after its `0.1.0-beta.7`; additions only.
- `anyway-stream-proto` depends on `anyway-dns` by an ordinary
  requirement, not `=`. It has a README of its own on crates.io (it
  showed Anyway Stream's before).
- `anyway-ptp-servo`: no change to its code.
