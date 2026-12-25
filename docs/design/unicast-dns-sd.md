<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Chase Fiore
-->

# DNS-SD over unicast DNS: a plan

Written 2026-12-23. U1 to U3 are built (`anyway_dns::unicast`, `driver::system_dns`,
`driver::DnsBrowse`), the rest is not. For finding NMOS registries
through a site's DNS server, which AMWA IS-04 v1.3 prefers ("Discovery",
"Unicast vs. Multicast DNS-SD"; "Discovery: Registered Operation"). Today it
is the departure `nmos.unicast-dns-sd`: a registry in another subnet must be
named by a person.

## What there is

Anyway Stream finds RAVENNA sessions through a DNS server
(`anyway-stream`, `ravenna::Browser::in_domain`, `ask_over_tcp`,
`net::system_dns_server`). It asks for PTR, SRV and A records, goes to TCP
when an answer is cut short, and is bounded. It is not enough as it is: it
knows one service, asks the first server of `/etc/resolv.conf` only (none on
Windows), reads IPv4 addresses only, and numbers its questions 1, 2, 3, so
somebody who forges an answer has to guess the port alone.

So it is lifted, not written a second time: the browse goes into
`anyway-dns` for any service, and Stream's RAVENNA code moves onto it later.
`anyway-dns` is frozen: this only adds to it.

## Which server is asked, and for what

- **The system's own resolvers, for the system's own search domains.**
  Nothing else: no public resolver, no guessed domain. On Linux both are in
  `/etc/resolv.conf` (with systemd-resolved its local stub, 127.0.0.53,
  which is why a server on loopback is allowed). On Windows
  `GetAdaptersAddresses` gives the servers and the suffix of each adapter.
- **A domain is asked only of the servers it came with.** A VPN's domain is
  not asked of the café's router. Where a person names a domain and no
  server, and the system has several with none for it, nothing is asked and
  the state says why.
  On macOS `/etc/resolv.conf` is written by the system for its first
  resolver; whether that is enough with a VPN is UNVERIFIED.
- A person can name both (`--dns-server`, `--dns-domain`), as in Stream.
- At most 4 domains, and 3 servers for each. Read again every 30 s, since a laptop
  moves.
- Never for `local`: that is multicast DNS's (RFC 6762 section 3).
- Asked for: `_nmos-query._tcp.<domain>` to read, `_nmos-register._tcp` to
  register. Not `_nmos-node._tcp`: IS-04 has the peer-to-peer mode on
  multicast only.
- **What this tells others.** Whoever runs the DNS server, and whoever it
  passes questions on to, learns that somebody in that domain looks for NMOS
  (`_nmos-query._tcp.<domain>`), and the names of the instances and hosts
  found. The domain itself they know: this computer looks every name up in
  it. With no search domain set nothing is asked at all, nor when a person
  has named the registry.
- **Names of a private network stay on it.** A domain without a dot, one
  under `home.arpa`, `internal`, `test`, `localhost`, `invalid`, or those
  that networks use all the same (`lan`, `home`, `corp`, `private`,
  `intranet`, `localdomain`, `fritz.box`, `mshome.net`) is asked only of a server on this computer or at
  a private address: not of 8.8.8.8 by a laptop that still has its office's
  domain. Unless a person named both. The same for each host that a record
  names, or whoever holds a zone could have this computer ask the internet
  about names of its own network: one that looks private, or is under a
  private domain this computer looks in. Both the domain and the name have
  to be allowed. Under `local` nothing is asked of any
  server. What is not known: where a server at a private address, or
  systemd-resolved's on 127.0.0.53, passes a question on to. "Near" can be a
  stranger's router, and some providers have their servers in 100.64/10,
  which counts as near for Tailscale's sake. A resolver of
  the site at a public address (IPv6 without ULA) counts as the internet.

## How it asks

One question a message (PTR, then SRV and TXT, then A and AAAA). TCP when an
answer is cut short. 2 s for an answer, two tries, then the next server.
Asked again after the records' time to live, not sooner than 30 s and not
later than 5 min, counted from the end of the round, or from the list where that took longer than 2 s. A time to live of 0 is not "gone", as in multicast DNS,
but "for this answer only": dnsmasq gives it to all its own names, and the
first version found nothing there. After a round in which no server answered:
5 s later, then twice as long each time up to 60 s (a computer may start
before its network). CNAME records are not followed: the host of an SRV
record may not be one (RFC 2782).

A zone may list many names that nobody answers about. What is told, and when:

- When all is known it is told together, so a program that takes the best
  registry has them all to choose from. That is the ordinary case.
- Once a round has lasted as long as one answer may (2 s), somebody is
  silent: from then on each that is whole is told as it comes, and who is
  not in the list any more is told as gone.
- The list is asked for again when it is due, whether all in it were asked
  about or not. Who is being asked about then is not given up: that goes on
  into the next round, or with a slow server nobody would ever be whole. Of
  the others those who have waited longest come first, so each has its turn:
  with 16 questions at once and one server, 400 dead names delay a new one by
  some 100 s, and 1,000 by some 4 min; half as much again where the names are
  answered and their hosts are not.
- Between a list and the next at least one question is put, however short the
  limits are, and where a domain takes long the domains have turns.
- About an instance that said nothing nothing more is asked in that round. Of
  a host both families are asked for: a server may be silent about the one
  that the host does not have.
- A question that got no answer goes on to the next server, and so do those
  after it. If that one is no better, those before it are asked after all:
  they may only have nothing to say about one name. (An IPv6 address is not
  asked for so widely where there is an IPv4 one. Nor is a server that
  answered 16 such questions in a row with an error: where three servers fail
  for all of 64 services they get 8,766 questions an hour, at a time to live
  of 0 34,776.)
- A list with a record that could not be read ends nobody: it may be the one
  that names whoever is missing. They are marked as not confirmed, and it is
  asked for again after 30 s. Only a PTR record of the list counts: NS, SOA
  and CNAME records are never read, and are in most answers.

How long this may take in the worst case, for any mix of such servers, is
worked out and held in `crates/anyway-dns/tests/support/dns_site.rs`
(`found_within`, `gone_within`), by a test and the fuzz target
`dns_unicast_found`. With the default limits and one server that answers
within 5 ms: 8 services with records of 120 s that all answer are found within
164 s of the change, and told as gone within 132 s; 64 with records of 0 s
and a server silent about IPv6 within 219 s (32 s measured from the start)
and 42 s.

There is no switch for this: it serves NMOS and RAVENNA alike. What differs
by service is said when a browse is made: a subtype
(`_ravenna_session._sub._rtsp._tcp`), and that TXT records are left out,
since RAVENNA's zones may have none.

What was found stays while no server confirms it, marked with the time since
when: no server answers, there are others now, or none. The laptop may have
moved, and then the address is somebody else's: it is shown as not sure, and
not called as if it were known. A server that says "there is none" ends it.
An instance that lacks a record is said to be there and not whole.

Rules that hold from the start, from the review of Stream's code
(2026-12-23), where a forged session could be listed and played:

1. **Each question has a random number and goes out from a new, connected
   socket**, so that its port is random each time. An answer counts once, only
   for a question that is open, from the server asked, with that number and
   that very question repeated.
2. **An answer is believed about the name and type that were asked, and
   about nothing else.** Whatever more it carries is asked for by itself.
   (There the answer about "Other" said where "Mix" is, and added a session
   that nobody had listed.)
3. **One question about a name is open at a time**, over all domains: each
   more would give whoever guesses another chance.

Bounds: 8 questions at once, 64 instances for each domain, 8 addresses each,
64 KiB for an answer, 256 events that nobody took; what is over is counted or
said. An IPv6 link-local address is
left out: a DNS record cannot say on which link it is.

## What a hostile answer can do

Who can lie: the server, whoever sits between, and, by guessing 32 bits
within 2 s, somebody else. DNSSEC is not checked. So an answer is a
**candidate** and no more, under the rule that already holds for multicast:
what a device answers on its own connection counts more than anything
announced.

| Attack | What happens |
|---|---|
| A false registry | It is tried like any other, must be live for 10 s before it takes over from Nodes, and is named on the screen. Naming one's own is the remedy |
| "There is none", or a record without its key TXT | Takes nothing away that answers (`Announced`: kept while it answers, and 2 min after) |
| An address of this machine, loopback, link-local, a group | Refused before connecting, by the client and by the filter |
| An address somewhere on the internet | Refused unless a person named it: see decision 1 |
| A search domain that a neighbour gives by DHCP or a router advertisement, with a server of theirs | That neighbour then answers every name this computer looks up, not only these. Here they gain a candidate and no more: the rows above |
| Hundreds of records, chains of names, endless answers | The bounds above; chains are not followed |
| A server that answers slowly or never | Costs its time-out on a thread of its own; multicast goes on |

## Beside multicast

IS-04 has unicast first, and multicast only when there was no unicast answer,
even if what was found does not respond. The last part would leave a site
with a stale DNS record without a registry, so:

1. The DNS server is asked first. Multicast starts when it has said that
   there is none, or after 2 s.
2. Both feed one list. Of those not tried yet, one from the DNS server comes
   before any from multicast, whatever their priorities: somebody runs that
   server, and anybody can announce by multicast.
3. While a registry from the DNS server answers, multicast is not browsed
   for registries. When it is out, it is.
4. The one that is read stays as long as it answers, wherever it came from.

This keeps IS-04's order and departs in one point (multicast when the
registry found by unicast does not respond), which gets a row of its own;
`nmos.unicast-dns-sd` is retired.

**Networks without such a server** are the usual case. No search domain: no
question. "No such name": asked again after 5 min. No answer at all: after
5 s, then ever later, up to 60 s. The start is later by 2 s at most, and only where a search domain is
set and its server is silent.

## Pieces

| | What | Where | Proof |
|---|---|---|---|
| U1 | The browse, no I/O: questions, answers, bounds, time to live | `anyway-dns`, `unicast` | Scripted servers, hostile ones too; a fuzz target |
| U2 | The system's servers and domains | `anyway-dns`, feature `std` | Parsers on made-up files; read once by hand on each system |
| U3 | The thread: UDP, TCP, time-outs | the same | A DNS server of the tests' own on loopback |
| U4 | Both into one list, the order above | Control: `Announced`, `Look`, `ToRegister` | `tests/announced.rs`; through `Look` |
| U5 | A whole site: a DNS server in a network namespace, a registry in another subnet | `scripts/nmos-control-check.sh` | It is found and read; its server lies; its server is killed |
| U6 | Stream's RAVENNA browse onto U1 to U3 | Stream | Its own tests |

The AMWA NMOS Testing Tool can play the DNS server (`DNS_SD_MODE` unicast)
for the Node's side, that is for Route and U4's `ToRegister`; UNVERIFIED how
much of it works without its own network setup.

## Decided (2026-12-23)

1. **A registry that the DNS server names may be read at a private address in
   another subnet.** Private: 10/8, 172.16/12, 192.168/16, 100.64/10
   (Tailscale and the like) and fc00::/7. Never loopback or an address of
   this machine. A public one has to be named by a person.
2. **The devices that such a registry lists in other subnets are shown, and
   not called until a person allows the prefix, once.** The offer names the
   prefix, how many devices are in it, and who said so ("registry X, found
   by DNS server Y"). Otherwise whoever answers DNS decides where this
   program connects.
3. Multicast all the same when the registry found by unicast does not
   respond: the one departure from IS-04, with a row of its own.
