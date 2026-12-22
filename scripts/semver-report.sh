#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Chase Fiore

# Runs `cargo semver-checks` on every published crate of this workspace
# (scripts/workspace-crates.py lists them; nothing is typed here), against
# its latest version on crates.io, and says what it finds.
#
# A breaking change BLOCKS (exit 1) for a crate whose manifest says
# `stability = "frozen"`, when both the crate's version in this tree and
# the baseline's (the latest on crates.io) are beta or later. For a crate
# that says "settling" it is a warning: reported, never hidden, and the
# change that makes it must say "Breaking" in CHANGELOG.md and pass
# scripts/check-downstream.sh (README.md, "Versions and stability").
# A crate that has never been published has no baseline: said, not failed.
# It exits 1 whenever a check could not run for another reason (no tool,
# a failed build, no crates.io), so that "could not run" never reads as
# "nothing found".
#
# Each crate is checked with its default features, plus the features its
# manifest names in `semver-features` (anyway-dns: `std`, the socket
# driver). Features named `test-hooks` are under no promise.
#
# SEMVER_BLOCKING, if set, replaces the manifests' answer: the crates
# whose break blocks, separated by spaces.
#
# Needs cargo-semver-checks on the PATH (CI installs a pinned version:
# see .github/workflows/ci.yml) and network access to crates.io.

set -uo pipefail
root=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
cd "$root"
# "name version manifest stability features" for each published crate.
crates=$(python3 -I scripts/workspace-crates.py order) || exit 1
# The crates whose breaking change blocks; the others only report.
if [ -n "${SEMVER_BLOCKING:-}" ]; then
  frozen=" $SEMVER_BLOCKING "
else
  frozen=" $(awk '$4 == "frozen" { printf "%s ", $1 }' <<<"$crates")"
fi

summary=${GITHUB_STEP_SUMMARY:-/dev/null}
broken=()
failed=()
blocked=()
rows=()

# --release-type minor: the versions are pre-releases, between which
# Cargo's rules allow any change, so left to itself the tool would skip
# every lint. Declaring the release a minor one runs exactly the lints
# whose change needs a new major version: the breaking ones.
is_alpha() { case $1 in *-alpha*) return 0 ;; *) return 1 ;; esac; }

# The version of $1 in this tree (the end of `cargo pkgid`'s answer:
# ...#X.Y.Z, or ...#name@X.Y.Z).
tree_version() {
  local id
  id=$(cargo pkgid -p "$1" "${@:2}" 2>/dev/null) || return 1
  id=${id##*#}
  printf '%s\n' "${id##*@}"
}

# Whether a breaking change in crate $1, found against baseline version
# $2 (empty if unknown), blocks. Prints nothing; returns 0 for yes.
blocks() {
  case $frozen in *" $1 "*) ;; *) return 1 ;; esac
  local mine
  mine=$(tree_version "$1") || mine=""
  is_alpha "$mine" && return 1
  # Cannot tell: block (fail closed) rather than wave a break through.
  [ -z "$mine" ] || [ -z "$2" ] && return 0
  is_alpha "$2" && return 1
  return 0
}

check() { # $1 = crate, rest = arguments for cargo semver-checks
  local crate=$1 out status baseline
  shift
  local manifest=() a prev=""
  for a in "$@"; do
    [ "$prev" = "--manifest-path" ] && manifest=(--manifest-path "$a")
    prev=$a
  done
  out=$(mktemp)
  echo "::group::$crate"
  cargo semver-checks --package "$crate" --release-type minor "$@" 2>&1 | tee "$out"
  status=${PIPESTATUS[0]}
  echo "::endgroup::"
  # The baseline's version, from the tool's line "Parsing NAME vX.Y.Z
  # (baseline)". In CI the tool colours its lines, so the colour codes are
  # taken out first (seen on the first beta's pull request, where the line
  # was not found and the break blocked). If the line is not found, a
  # frozen crate's break blocks (see blocks).
  baseline=$(sed 's/\x1b\[[0-9;]*m//g' "$out" |
    sed -n 's/^ *Parsing [^ ]* v\([^ ]*\) (baseline.*/\1/p' | head -n 1)
  local result="no break found"
  if [ "$status" = 0 ]; then
    echo "semver-report: $crate: no breaking change found"
  elif grep -q 'semver requires new major version' "$out"; then
    broken+=("$crate")
    result="BREAKING (report)"
    if blocks "$crate" "$baseline"; then
      blocked+=("$crate")
      result="BREAKING (blocks)"
      echo "::error title=semver-checks::$crate: breaking changes against its last published version, $baseline, which a beta crate may not make (see the log)"
    fi
    grep -E '^--- failure ' "$out" | sed "s/^--- failure \(.*\) ---$/semver-report: $crate: \1/"
    [ ${#blocked[@]} -gt 0 ] && [ "${blocked[${#blocked[@]}-1]}" = "$crate" ] ||
      echo "::warning title=semver-checks::$crate: breaking changes against its last published version (see the log)"
  elif grep -qE 'not found in registry|no crates? .*found in registry|could not find .* in registry' "$out"; then
    result="never published: no baseline"
    echo "::notice title=semver-checks::$crate has no version on crates.io yet: nothing to compare with"
  else
    failed+=("$crate")
    result="could not run"
    echo "::warning title=semver-checks::$crate: the check could not run (see the log)"
  fi
  rows+=("| $crate | $(tree_version "$crate" "${manifest[@]}" || true) | ${baseline:-unknown} | $result |")
  rm -f "$out"
}

while read -r name _version _manifest _stability features; do
  if [ "$features" = "-" ]; then
    check "$name" --default-features
  else
    check "$name" --default-features --features "$features"
  fi
done <<<"$crates"

{
  echo "## Semver report"
  echo
  echo "| Crate | In this tree | Baseline (crates.io) | Result |"
  echo "|---|---|---|---|"
  printf '%s\n' "${rows[@]}"
  echo
  if [ ${#broken[@]} -eq 0 ] && [ ${#failed[@]} -eq 0 ]; then
    echo "No breaking change found against the last published versions."
  fi
  if [ ${#broken[@]} -gt 0 ]; then
    echo "Breaking changes in: ${broken[*]}. Each must be marked \"Breaking\""
    echo "in the README's change list. Known false finding: anyway-stream-proto's"
    echo "\`dns\` module, re-exported whole from anyway-dns (\`pub use"
    echo "anyway_dns::wire as dns\`), is reported as removed with its items."
  fi
  if [ ${#failed[@]} -gt 0 ]; then
    echo "Could not run for: ${failed[*]} (see the log)."
  fi
  if [ ${#blocked[@]} -gt 0 ]; then
    echo
    echo "BLOCKING: ${blocked[*]} (frozen, and beta or later on both sides)."
  else
    echo
    echo "Not blocking: only${frozen}block, and only when neither their"
    echo "version nor their baseline's is an alpha."
  fi
} | tee -a "$summary"

# A check that could not run fails, whatever the crate: "could not run" must
# never look like "nothing found".
if [ ${#failed[@]} -gt 0 ]; then
  echo "::error title=semver-checks::could not run for: ${failed[*]}"
  exit 1
fi
if [ ${#blocked[@]} -gt 0 ]; then
  echo "::error title=semver-checks::breaking changes in frozen crates: ${blocked[*]}"
  exit 1
fi
exit 0
