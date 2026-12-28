<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# Contributing

Contributions are welcome: bug reports, fixes, tests and new shared
logic.

For now, though, **outside code contributions (fixes, features) are on
hold** until the CLA is final: it is a draft, pending legal review.
Issues, discussions, bug reports and test results are welcome now. The
rest of this file describes how code contributions will work.

A problem with a program (`anyway`, `anyway-route`, `anyway-control`,
`anyway-clock`) belongs in that product's repository. This one holds only
the crates they share.

## What belongs here

Read "The one rule" in [README.md](README.md) first. In short:

1. **Nothing here depends on a product.** Not as a dependency, not as a
   dev-dependency, not in the fuzz targets.
2. **One copy.** Before you add a function, look for it in the crates
   here. If a product has its own copy of something that is here, the fix
   is to make the product use this one, with an option for whatever
   differs, not to keep both.
3. **A platform is an option or a cargo feature.** Never a second file
   with the same logic for another system.
4. **No I/O by default, and no standard library by default.** A crate
   takes bytes, times and events and returns decisions. Sockets, files,
   clocks and threads stay in the products, or behind a feature (as
   `anyway-dns`'s `std` socket driver does). Every crate must build for
   `thumbv7em-none-eabihf` and `wasm32-unknown-unknown` with no default
   features.
5. **A new crate** uses edition 2024, takes `version`, `rust-version`,
   `license`, `repository` and `homepage` from the workspace, has a
   README and a LICENSE of its own, sets `#![deny(missing_docs)]`, and
   says `stability = "settling"` under `[package.metadata.anyway]`. Its
   first release needs a step by the owner
   ([RELEASING.md](RELEASING.md), "A new crate").

## Licence of contributions

This project is licensed under the GNU Affero General Public License,
version 3 or later (AGPL-3.0-or-later; [LICENSE](LICENSE)).

Two things go with every contribution:

1. **The Contributor Licence Agreement ([CLA.md](CLA.md)), once.** It lets
   the maintainer offer your contribution under the AGPL and, for the
   commercial licences ([COMMERCIAL.md](COMMERCIAL.md)), under other terms
   too, and it carries a patent licence. You keep the copyright in your
   work. To sign it, add a line to [CLA-SIGNATURES](CLA-SIGNATURES) in a
   commit of your first pull request, a commit you author yourself: your
   GitHub login, the CLA version (it is at the top of CLA.md) and the date,
   e.g. `octocat 0.1 2027-01-15`. You sign the text of that version as
   published on the main branch, identified by the SHA-256 that
   CLA-SIGNATURES records for it, not any text a pull request proposes.
   Author your commits with an email address linked to your GitHub account
   (the `users.noreply.github.com` address will do). This agreement is
   this repository's own: a signature in a product's repository does not
   cover a contribution here.

   CI's "CLA signatures" job is a reminder and a record, not proof of
   identity. A pull request opened by the maintainer or by Dependabot is
   exempt; in any other, it fails unless whoever opened it and the author
   of every commit are in CLA-SIGNATURES.
2. **A `Signed-off-by` line on every commit** (`git commit -s`). With it
   you certify the Developer Certificate of Origin, version 1.1
   (https://developercertificate.org/): that you wrote the change or
   otherwise have the right to submit it under this project's licence.

Every source file starts with the licence header, in the file's comment
style:

    SPDX-License-Identifier: AGPL-3.0-or-later
    Copyright (C) 2026 Chase Fiore

New files need it too (`scripts/check-licence-notice.sh` checks the first
ten lines). In a file you create, you may name yourself as the copyright
holder on the `Copyright` line, or add a line of your own beside it.

## Sources

Do not copy code from other AES67, RAVENNA, Dante or PTP implementations
(linuxptp, chrony and ntpd included: use their documentation, never their
source), and do not paste text from the standards. Cite a standard by its
clause number. Describe behaviour in your own words and say where you
learned it.

## Security

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says, not
in a public issue or pull request.

## No private network detail

Nothing tracked may hold your network's addresses, host names, MAC
addresses or PTP clock identities, your home folder's path or a mail
address. In examples and tests use the documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), the
protocol's own multicast groups, `example.com` names, and obviously
synthetic MACs and clock identities (`00-11-22-33-44-55`,
`02-00-00-FF-FE-00-00-01`). `scripts/privacy-scan.sh` (Python 3.11 or
later) checks the tracked files and every packaged crate, in CI too, and
fails on a file it cannot read. What it finds that is not private goes in
`scripts/privacy-allowlist.txt` with its exact count and a reason; a new
occurrence then fails until the count is raised.

## API changes

The products take these crates by a caret requirement, so a release here
reaches them without a change on their side. That only works while no
release breaks them (README.md, "Versions and stability"):

- In a crate marked `frozen`, the public API only grows. The required CI
  job "Semver" fails on anything else. To remove or change an item, mark
  it `#[deprecated(since = "...", note = "use `new_name`")]`, keep it,
  and remove it at the next minor line (`0.2`), which is one planned
  change for all four products.
- In a crate marked `settling`, a break is allowed between pre-releases.
  The same job reports it as a warning. The change must start its
  CHANGELOG entry with **Breaking**, and must pass
  `scripts/check-downstream.sh` for each of the four products (with the
  product's own fix, if it needs one, ready as a pull request there).
- Adding a variant to a public enum or a field to a public struct with
  public fields is a break. Mark such types `#[non_exhaustive]` when you
  write them.
- `scripts/check-deprecations.sh` fails on a `#[deprecated]` with no
  `since`, no `note`, or a note that names no replacement in backticks.
- `scripts/check-words.sh` fails on the old words for clocks. Clocks are
  leader and follower (the standard's own roles: time transmitter and time
  receiver); "grandmaster" stays. A name that a foreign program or schema
  fixes goes in `scripts/check-words-allowlist.txt`, with a reason.

## Minimum supported Rust version

Every crate builds on the one `rust-version` of the workspace's
`Cargo.toml`: 1.95. No crate names its own.

1. The MSRV is no newer than the stable Rust that was current six months
   before the release that sets it.
2. A raise is a minor release, never a patch release.
3. A raise is named in the CHANGELOG.
4. A raise moves `rust-version` and the toolchain of the CI job "MSRV" in
   the same pull request.

`scripts/check-msrv.sh` (in that job) fails if a crate names its own
version, if the job builds on another, or if the version's compiler was
built less than 183 days ago. Rules 2 and 3 are for review.

## Before you open a pull request

    scripts/check.sh          # every gate that needs no network
    scripts/check.sh --all    # and the audit, the semver check and the fuzz build

`scripts/check.sh` runs what the CI jobs "Linux", "Privacy scan and
licence notices" and "MSRV" run, in the same words: format, lints (with
default features, with none and with all), the tests, the mDNS driver's
loopback tests, the builds for `thumbv7em-none-eabihf` and
`wasm32-unknown-unknown`, the docs with warnings as errors, the scans,
and the workspace on Rust 1.95. It needs `rustup toolchain install 1.95`
and `rustup target add thumbv7em-none-eabihf wasm32-unknown-unknown` (for
both toolchains), and Python 3.11 or later as `python3`. `--all` also
needs the pinned tools:

    cargo install --locked cargo-deny@0.22.3 cargo-semver-checks@0.52.0
    rustup toolchain install nightly-2026-12-01 --profile minimal
    cargo install cargo-fuzz --version 0.13.2 --locked

`scripts/check.sh --quick` leaves out the one test that takes minutes
(the responder's worst-case memory), as a pull request's CI does.

A new dependency must be under a licence in `deny.toml`'s list, each one
that may be combined with AGPL-3.0-or-later code; a new licence is added
there only after it is read, and never GPL-2.0-only, nor one that bars
combination with the GPL family. A dependency is a cost to every product
and every small device: prefer none.

The tests never use a real network interface: loopback only, groups and
ports of their own, multicast time to live 0, and never PTP domain 0.

A parser of network input gets a fuzz target ([fuzz/README.md](fuzz/README.md))
in the same pull request.

How releases are made: [RELEASING.md](RELEASING.md).
