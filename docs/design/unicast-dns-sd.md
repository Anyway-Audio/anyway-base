<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Chase Fiore
-->

# DNS-SD over unicast DNS: a plan

Written 2026-12-23, before any of it is built. For finding NMOS registries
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
  On macOS `/etc/resolv.conf` is written by the system for its first
  resolver; whether that is enough with a VPN is UNVERIFIED.
- A person can name both (`--dns-server`, `--dns-domain`), as in Stream.
- At most 3 servers and 4 domains. Read again every 30 s, since a laptop
  moves.
- Never for `local`: that is multicast DNS's (RFC 6762 section 3).
- Asked for: `_nmos-query._tcp.<domain>` to read, `_nmos-register._tcp` to
  register. Not `_nmos-node._tcp`: IS-04 has the peer-to-peer mode on
  multicast only.
- What this tells others: a site's DNS server learns that somebody looks for
  NMOS. With no search domain set nothing is asked at all.

## How it asks

One question a message (PTR, then SRV and TXT, then A and AAAA), each with a
random number and from a random port of its own; an answer counts only from
the server asked, at that port, with that number and that question. TCP when
it is cut short. 2 s for an answer, two tries, then the next server. Asked
again after the records' time to live, not sooner than 30 s and not later
than 5 min. Bounds: 64 instances for each domain, 8 addresses each, 64 KiB
for an answer; what is over is counted.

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
| An address somewhere on the internet | Refused: see question 1 |
| Hundreds of records, chains of names, endless answers | The bounds above; a chain of at most 4 CNAMEs, all in one answer |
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
question. "No such name": asked again after 5 min. No answer at all: the
same. The start is later by 2 s at most, and only where a search domain is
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

## Questions for the PM

1. **May a registry in another subnet be read because the DNS server says
   so?** Today only the local subnets and what a person allowed may be
   called, and a registry found by unicast is mostly elsewhere: that is its
   use. Proposed: yes for reading a registry at a private address
   (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7); no for a public one,
   which must be named.
2. **And the devices that such a registry lists, in other subnets?**
   Proposed: they are shown, and not called until a person allows their
   prefix, once; the screen offers it with the prefix filled in. Otherwise
   whoever answers DNS decides where this program connects.
