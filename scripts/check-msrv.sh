#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Chase Fiore

# Checks the Rust-version policy of CONTRIBUTING.md ("Minimum supported
# Rust version"), in three parts. Works with GNU or BSD date. Needs the
# MSRV toolchain installed (the MSRV job installs it).
#
# 1. One version: `rust-version` in the workspace's Cargo.toml, and no
#    crate manifest that names another (each says `rust-version.workspace
#    = true`).
# 2. The CI job builds on that version: the job msrv of
#    .github/workflows/ci.yml has a `cargo +<version> check --workspace`
#    line, so a raise in the manifest that leaves the job behind fails
#    here.
# 3. Its age: the commit date `rustc +<version> -V -v` reports is no
#    later than 183 days (six months) before today. The commit date is
#    a few days before the release date, so a version released
#    just inside the six months can pass; a raise to a version released
#    well inside them fails.
#
# It cannot check that the CHANGELOG records a raise, or that a raise
# is a minor release: those are for review.

set -euo pipefail
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"

version=$(sed -n 's/^rust-version *= *"\([0-9][0-9.]*\)".*/\1/p' Cargo.toml | head -n 1)
if [ -z "$version" ]; then
  echo "check-msrv: no rust-version found in Cargo.toml"
  exit 1
fi
fail=0
while IFS= read -r manifest; do
  if ! grep -qx 'rust-version.workspace = true' "$manifest"; then
    echo "check-msrv: $manifest does not say 'rust-version.workspace = true'"
    fail=1
  fi
done < <(git ls-files -- 'crates/*/Cargo.toml')

# The text of one job of a workflow file: from its key (two spaces, then
# the name) to the next job's key.
job() { # $1 = workflow file, $2 = job key
  awk -v key="  $2:" '$0 == key { on = 1; next } on && /^  [A-Za-z0-9_-]+:/ { exit } on' ".github/workflows/$1"
}
if ! job ci.yml msrv | grep -qF -- "cargo +$version check --workspace"; then
  echo "check-msrv: job msrv of ci.yml has no 'cargo +$version check --workspace'"
  fail=1
fi

# GNU date, else BSD date (macOS).
cutoff=$(date -u -d '183 days ago' +%F 2>/dev/null || date -u -v-183d +%F)
if ! info=$(rustc "+$version" -V -v 2>/dev/null); then
  echo "check-msrv: toolchain $version is not installed (rustup toolchain install $version)"
  fail=1
else
  built=$(printf '%s\n' "$info" | sed -n 's/^commit-date: *//p')
  if [ -z "$built" ]; then
    echo "check-msrv: rustc +$version gave no commit-date"
    fail=1
  elif [[ "$built" > "$cutoff" ]]; then
    echo "check-msrv: Rust $version was built on $built, after $cutoff (six months ago): too new for an MSRV"
    fail=1
  else
    echo "check-msrv: Rust $version built $built, no later than $cutoff: ok"
  fi
fi
[ "$fail" = 0 ] || exit 1
echo "check-msrv: the manifests, the CI job and the age rule agree"
