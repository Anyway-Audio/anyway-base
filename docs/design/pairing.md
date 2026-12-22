<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Chase Fiore
-->

# Design: keys, pairing and the store of approved peers

What `crates/anyway-trust` does, byte for byte where it matters. It was
written in Anyway Control for its secure control and reviewed there three
times; it moved here on 2026-12-22, before its first release. What Anyway
Control builds on it (the secure transport, modes, roles, the device lock)
is in that repository's `docs/design/secure-control.md`, with the table of
what the whole stops and does not.

## Keys

Every device has one ECDSA P-256 key and is known by its fingerprint: the
SHA-256 of the key's SubjectPublicKeyInfo with the point uncompressed. The
crate gives the private key out as PKCS #8, for the host's file and its TLS
library, and wipes its own copy.

## Pairing: the six digits

The two ends already have an encrypted session (TLS or DTLS) in which each
proved a key, so nobody can read or change what
they say. What they do not know is *whose* key is at the other end. Someone
in the middle would hold two sessions, one to each. The digits find that
out.

The protocol is a short authentication string with a commitment, as in
ZRTP (RFC 6189, 4.4.1.1) and Bluetooth's numeric comparison (S. Vaudenay,
"Secure Communications over Insecure Channels Based on Short Authenticated
Strings", CRYPTO 2005). SHA-256 and HMAC come from the RustCrypto crates.

1. The controller picks 32 random bytes `Nr` and sends their hash `C`, its
   name and what the pairing is for.
2. The device answers with 32 random bytes `Na`.
3. The controller sends `Nr`. The device checks it against `C`.
4. Both compute the digits: the first 8 bytes of
   `H("anyway-trust pair code v1", purpose, device fingerprint, controller
   fingerprint, exporter, name, C, Na, Nr)`, modulo 1,000,000.

`H(label, fields...)` is SHA-256 over the label and then each field, each
behind its length as 8 bytes, big-endian. `C` is
`H("anyway-trust pair commit v1", Nr)`. The exporter is 32 bytes of the TLS
session (RFC 8446 7.5; RFC 5705) under a label the
host gives (Anyway Control's is `EXPORTER-anyway-pairing-v1`). "The device"
is the end where the digits are typed (`Approver`), "the controller" the end
that shows them (`Requester`).

**Why someone in the middle cannot guess.** To get in, its two sessions
must show the same digits. In the session with the controller it must send
`Na` before it sees `Nr`; in the session with the device it must commit to
`Nr` before it sees `Na`. So in each it is bound before it can compute the
digits, and cannot search: each request is one draw at one in a million.
**Without the commitment it could search**: the digits would depend on
values it may still choose after it knows the target, and a million hashes
find a match. The first design had the digits come from the two keys and
the exporter only, which has exactly that fault: whoever plays the TLS
server chooses its random bytes after it has seen the client's. The
commitment is the correction.

**Limits.** Digits live 120 s on both ends. A device takes 6 requests from
strangers in a burst, then one a minute, so an attacker gets at most 8 draws
in the life of one code: 8 in a million for each time a person pairs. At
most 4 requests wait. Three wrong codes in a row drop every request and
pause pairing for 60 s; a wrong code 10 minutes after the last one counts as
the first. Typed digits are compared in constant time and
against every waiting request; two requests with the same digits are both
left out. All of this is in memory and by a clock that only goes forward.

**The digits are not a secret.** They can be read out on any telephone. That
is why this is not a password-authenticated exchange (SPAKE2, CPace), where
whoever hears the digits in time gets in, and whose Rust crates say
themselves that nobody has audited them.

**Both ends must be sure.** Typing the digits on the device tells the
*device* that the key is the controller's. The controller has only the
device's word that they were accepted, and someone in the middle can say
that too. So the controller must ask its person "does the other screen say
approved?" before it keeps the device's key; the API gives the key only
through `Pairing::confirm`. It is one more press, once.

### The pairing line

A device can make a line of text, to paste or show as a QR code:
`anyway-pair:` and base64url of: kind `0x20`, version `1`, purpose, the
device's fingerprint (32 bytes), a one-time secret (16 bytes), a count and
up to 4 addresses (`4`, `6` or `1` for a name; then the address; then the
port), and 4 check bytes of SHA-256 that find a slip in copying.

The controller refuses to go on when the key it meets is not the line's. It
proves that it holds the line by an HMAC-SHA-256 with the secret over
everything the digits cover but the nonces, checked in constant time. A
request with a line is not held up by strangers' requests. A line is good
for one pairing, five tries and at most 24 hours, and ends when the program
does. A pairing for an audio link always needs one, and gives no role on
the controls: the purpose is part of the proof and of the digits.

The digits are still asked for: they stop someone who stole or replaced the
line on its way.

## The store

One JSON file, replaced whole, at most 256 KiB:

- `anyway_trust`: the version, 1.
- `settings`: **the host's own part.** The crate keeps it and gives it no
  meaning.
- `peers`, at most 64: key, name, what for (`use`), when, by whom, earlier
  keys (`was`), last address.
- `removed`, at most 256: keys removed, and when.

`use` is `{"for": "control", ...}` with **the host's own terms** in place of
the dots, `{"for": "device"}` or `{"for": "link"}`. One key is approved for
one thing.

It is read strictly: an unknown field, a key twice, a list too long, or a
`settings` the host does not know makes the file damaged, which a host must
take as approving nobody. Two things are not damage, so that going back a
version costs one peer and not all. A `use` that is not known in every detail
gives that peer nothing. A "who did it" that is not known, or has a name that
may not be shown, is unknown. Both are written back as they were.

Who did something is a type (`By`): this machine, an approved peer with its
key, or anyone else. A peer's name is its own claim and never stands alone.
The last address can be compared and not read.

**An old copy put back is believed**: a peer removed since is approved again.
Nothing in the file can tell.

### What a host's types must do

A published type cannot be made stricter later, so the crate does not rely on
the host's. Every `use` and the `settings` are read as the host's type,
written again, and compared as JSON with what was there. The order of fields
and white space do not count; anything else does.

| In the file | The host's type | Read as |
|---|---|---|
| A field it does not know | refuses it, or skips it | Not known |
| A field missing that it always writes | an error, or a `default` | Not known |
| A field missing that it leaves out when empty | `default` and `skip_serializing_if` | Read |
| `null` where it writes nothing | an `Option` as above | Not known |
| A field twice, at any depth | takes the first or the last | Not known |
| No `settings` | any, an `Option` too | Damaged |

"Not known" gives a peer nothing, and makes the file damaged for the
settings. So a host refuses unknown fields; gives a default only to a field
it leaves out at that value, and makes every field it adds later one of
those; and has terms that are an object with no field `for`.

What would not read back equal is refused before it is kept: terms by
`approve`, and the whole store by `to_json`, which reads its own text first
(`BookError::HostPart`).

## What is shared, and what is the host's

| Here | The host's (Anyway Control's, for one) |
|---|---|
| Keys, fingerprints, key changes | Where the key is kept, file rights |
| The digits, the line, their limits | The encrypted session and its exporter; who may call `Approver::approve` |
| Which keys are approved, for control, as a device, for a link | What control means: `T`, a role |
| The file, its strictness, removal | What else is in it: `S`, a mode and a device lock |
| Whether an approved controller was seen at an address | What that is good for |

`PeerBook<T, S>` takes both as types, so one file holds everything and a
change of peer, role and mode is saved at once. Two files would leave a crash
between them, with a mode that no longer fits its peers.

## Removing, and changing keys

**Removing** a peer makes it a stranger, by its present key or any earlier
one. It may ask again; the key is remembered as removed, for the host to say
so.

**Changing a key** without pairing again: the old key signs for the new and
the new for the old. A chain of such changes (8 at most) is followed only
when it ends at the key the session proved and starts at a key approved now.
Anyone may show one, so no signature is looked at before that is known. A
chain that comes to a key twice, or through a key that is any other peer's or
was removed, is refused: it would leave a store with a key twice. The
old key is a stranger's from then on. Whoever stole a key can also sign for a
key of their own: for a stolen key the answer is removal.

## Open points

- `p256` has had no independent audit, and says so itself.
- An old store put back is not noticed. A count kept outside the file would
  show it.
- One approval for several devices (a site with a key of its own, signed
  credentials). The store is versioned for it.
