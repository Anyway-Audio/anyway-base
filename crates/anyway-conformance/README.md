<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# anyway-conformance

Anyway's conformance switch, written once for every Anyway product: one
setting, "a global with individual overrides". Part of
[Anyway Audio](https://anyway.audio). The design is
[docs/design/conformance.md](https://github.com/Anyway-Audio/anyway-base/blob/main/docs/design/conformance.md).

- `DEPARTURES`: every place where Anyway's default or a flag departs from
  a standard, with its clauses (numbers only), our default, the
  standard's, and the reason.
- `Spec`: the setting's text, `strict,ptp.serve-hold=on`, parsed and
  printed.
- `Setting` and `resolve`: the setting from each source, merged; the
  departures in force for a product; the flags strict refuses, in one
  message shape.
- `ptp`: the PTP defaults and ranges each strict standard sets, and the
  conflicts between two of them on one PTP instance.
- `identity`: clockIdentity from an IEEE 802-2024 8.4 Administrator CID,
  an ELI-48 plus two octets (IEEE 1588-2019 7.5.2.2.2.2).

```rust
use anyway_conformance::{DepartureSet, Product, Setting, Source, Spec, resolve};

let spec = Spec::parse("strict,ptp.serve-hold=on").unwrap();
let setting = Setting::from_spec(Source::CommandLine, &spec);
let resolved = resolve(&setting, Product::Stream, DepartureSet::EMPTY).unwrap();
println!("{}", resolved.status_line());
```

## Conformance statements

With the feature `statement` (which needs `std` and a TOML parser) the
crate also writes a product's conformance statements, one for each
standard, from the registry and the facts the product keeps:

```sh
cargo run --features statement -- statement \
  --facts conformance --out docs/conformance --source . [--check]
```

- The facts are `conformance/product.toml` and a `<standard>.toml` each:
  the standard's numbered statements, in our own words, each with an
  answer as delivered and under strict, its evidence and the departures
  it touches. `tests/statement/facts` is an example. `strict_with` holds
  the flags that strict needs besides the setting; the check looks each
  up in the document that `flags` in `product.toml` names.
- The wording is the generator's. "Implements ..., with these departures"
  unless no departure, residual or shortfall is in force, every
  statement of the standard's own form is answered, and every
  requirement is answered yes on evidence; only then "conforms to". The
  forms are in `statement::forms`, numbers only: AES67-2023's today. A
  standard with no form there never gets the word, and one with no facts
  gets no claim. A part that may be left out (`[[optional]]`) is said to
  be when it is.
- Where the standard is a family of documents (NMOS), each section names
  its own with `document`, `IS-08 v1.0` say. The title then names every
  document with rows, and the claim, in each column, those with at least
  one requirement answered yes on evidence there; or one recommendation,
  where the facts have a `part` with no requirement of it. The others
  stand in a line, "Not implemented" where every answer is no and else
  "Not claimed". Once one section names its document, each does
  that has more than information, under one name for each document.
- Facts about one part of a standard only say so with `part`: the claim
  then names that part, and is never "conforms to". `part_asks` lists the
  numbers of all that the part asks: the claim and the index say how many of
  them are not answered, and `scope` has to say what is left out.
- It refuses facts that contradict the registry: a yes where a departure
  is in force, a departure no statement names, a retired one, an n/a with
  no reason or where the form takes none, a level that is not the form's.
- Evidence has to be there to look at: `test:` is a `#[test]` that is not
  ignored; `ci-test:NAME in STEP` an ignored one that a plain `cargo
  test` in the step runs, with no condition on it that could leave it out
  (one is known on a job: not for a draft pull request, and the statement
  then says so), in a job with no key that could keep it from running
  (`needs`, a matrix that can be empty and every key not known are
  refused), under a name that is in one workflow only;
  `base:CRATE NAME` a test of a crate of this repository; `hardware:` the
  heading of a record in the product's documents, and `run:` the same for
  a run of software alone. `doc:` shows only a
  statement that asks for a document, and `code:` shows nothing. That a
  test shows what the statement says is for review.
- One piece of evidence carries at most 8 requirements by itself; past
  that they are open. The statement says how many distinct pieces it
  rests on, beside the word "conforms" too, and how many answers are n/a.
- `--check` fails when a committed statement is not what the facts and
  the registry give now. A product's own test can do the same with
  `statement::Job::check`.
- `statement --product clock` prints what the registry knows of a product
  with no facts: departures, and no claim.

Otherwise: no I/O, no allocation, no dependencies; `no_std`, and it builds for WASM.
Phase 1 of the design: no product uses it yet.

Licence: AGPL-3.0-or-later (see LICENSE).
