# Security policy

## Reporting a vulnerability

Report it privately, through GitHub's private vulnerability reporting,
where the repository has it enabled: the **Report a vulnerability**
button on this repository's **Security** tab
(https://github.com/Anyway-Audio/anyway-base/security/advisories/new).
Please do not open a public issue, pull request or discussion for it. If
the button is missing, open a public issue that says only that you have
something to report privately, with no detail.

Say what you found, the version or commit, how to reproduce it (a packet
capture or a few bytes is ideal), and what it lets an attacker do. Remove
your own network's addresses, host names and clock identities first.

## In scope

- Every parser fed by the network: RTP, SDP, SAP, PTP, RTSP, DNS and
  multicast DNS, in `anyway-stream-proto` and `anyway-dns`.
- `anyway-dns`'s socket driver (the `std` feature) and its browser and
  responder: a panic, a hang, unbounded memory or CPU, reading or writing
  outside a buffer, or a packet that makes it send what it should not.
- A servo or a rule here that a packet can drive to a wrong answer: for
  example a clock steered by a value it should have refused.

Out of scope: what the protocols themselves allow anyone on the LAN to
do. AES67 assumes a trusted network: anyone on it can announce streams,
send audio and answer as a PTP master. Reports that a crate here bounds
such a case badly (a table that grows without limit) are in scope. A
fault in a product that uses these crates is reported to that product's
repository (Anyway Stream, Anyway Control, Anyway Route, Anyway Clock).

## Supported versions

These crates are beta. Only the latest published version of each crate, and
`main`, receive fixes; there are no backports.

## What to expect

Reports are read. This is a small volunteer project, with no guarantee
of a response time. A fix is made in the advisory's private fork, released as a new version of
each affected crate, and the advisory is published with it, crediting
you unless you ask not to be named. A published version with a security
fault may be yanked.
