#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Chase Fiore

# Every gate of .github/workflows/ci.yml that one Linux machine can run,
# in the CI jobs' own words, so that a green run here means a green run
# there (the macOS and Windows jobs apart).
#
# Usage: scripts/check.sh [--quick] [--all]
#   --quick  leave out the one test that takes minutes (the responder's
#            worst-case memory), as a pull request's CI does
#   --all    also the gates that need the network and the pinned tools:
#            cargo-deny, cargo-semver-checks against crates.io, and the
#            fuzz targets' build and a 10 s run of each
#
# Needs: Rust stable and 1.95, each with the targets
# thumbv7em-none-eabihf and wasm32-unknown-unknown; python3 3.11 or
# later. See CONTRIBUTING.md, "Before you open a pull request".

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

skips=()
all=0
for arg in "$@"; do
  case $arg in
    --quick) skips=(--skip worst_case_memory_at_large_configurations) ;;
    --all) all=1 ;;
    *) sed -n '5,18p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
  esac
done

msrv=$(sed -n 's/^rust-version *= *"\([0-9][0-9.]*\)".*/\1/p' Cargo.toml | head -n 1)
step() { printf '\n== %s\n' "$*"; }

step "Format"
cargo fmt --all --check
(cd fuzz && cargo fmt --check)

step "Lints: default features, none, all"
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --lib --no-default-features -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings

step "Tests"
cargo test --workspace -- "${skips[@]}"
cargo test -p anyway-conformance --features statement
cargo test -p anyway-http --all-features
# As a dependant builds it: each feature alone, and none of what the
# tests turn on in tokio.
for feature in tokio tls self-signed auth client client,tls; do
  cargo build -p anyway-http --features "$feature"
done
cargo test -p anyway-stream-proto --release --lib -- --ignored --exact pcm::tests::f32_every_pattern

step "mDNS drivers on loopback"
ANYWAY_STREAM_MDNS_TESTS=1 cargo test -p anyway-dns --features test-hooks --test driver_loopback -- --include-ignored

step "mDNS on two interfaces, in namespaces"
scripts/two-interfaces.sh

step "The analyzer without its features"
cargo test -p anyway-analyzer --no-default-features

step "No standard library, and WebAssembly"
cargo build --workspace --lib --no-default-features --target thumbv7em-none-eabihf
cargo build --workspace --lib --no-default-features --target wasm32-unknown-unknown

step "Docs"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

step "Scans"
scripts/test-privacy-scan.sh
scripts/test-fuzz-quiet.sh
scripts/privacy-scan.sh
scripts/check-licence-notice.sh
python3 -I scripts/check-doc-links.py --self-test
python3 -I scripts/check-doc-links.py
scripts/check-cla.sh --self-test
scripts/check-packages.sh
scripts/check-deprecations.sh
scripts/check-words.sh --self-test
scripts/check-words.sh
python3 -I scripts/workspace-crates.py self-test
python3 -I scripts/workspace-crates.py direction
python3 -I scripts/workspace-crates.py order

step "MSRV ($msrv)"
scripts/check-msrv.sh
cargo "+$msrv" check --workspace --all-targets --all-features
cargo "+$msrv" check --workspace --lib --no-default-features
cargo "+$msrv" check --workspace --lib --no-default-features --target thumbv7em-none-eabihf
cargo "+$msrv" check --workspace --lib --no-default-features --target wasm32-unknown-unknown

if [ "$all" = 1 ]; then
  step "Dependency audit"
  cargo deny --locked check

  step "Semver, against crates.io"
  scripts/semver-report.sh

  step "Fuzz targets: build, and 10 s each on a scratch copy of the seeds"
  scratch=$(mktemp -d)
  trap 'rm -rf "$scratch"' EXIT
  (
    cd fuzz
    cargo +nightly-2026-12-01 fuzz build
    for target in $(cargo +nightly-2026-12-01 fuzz list); do
      mkdir -p "$scratch/$target"
      cargo +nightly-2026-12-01 fuzz run "$target" "$scratch/$target" "corpus/$target" -- -max_total_time=10
    done
  )
fi

printf '\ncheck: every gate passed\n'
