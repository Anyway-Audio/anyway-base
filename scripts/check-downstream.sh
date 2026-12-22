#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Chase Fiore

# Builds a product's checkout against THIS tree's crates, not the ones on
# crates.io: `cargo check` of every target of the product's workspace,
# with each crate published from here patched to its folder here. It is
# how a change here is tried against Anyway Stream, Control, Route and
# Clock before it is released, and what must pass before a breaking
# change to a "settling" crate is merged (README.md, "Versions and
# stability").
#
# Usage: scripts/check-downstream.sh [--features LIST] DIR [cargo check arguments...]
#   DIR   a checkout of a product repository (its Cargo.toml's folder)
#   e.g.  scripts/check-downstream.sh ../anyway-control
#         scripts/check-downstream.sh ../anyway-stream -p anyway-stream -p anyway-cli
#
# Nothing in DIR is changed: its tracked files (as they are in the
# working tree) are copied to a scratch folder and built there, the patch
# is given on cargo's command line, and the build output goes to the
# scratch folder too unless CARGO_TARGET_DIR is set. A crate here that
# the product does not use is not patched (cargo would warn). Needs the
# network for the product's other dependencies.

set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
if [ "$#" -lt 1 ] || [ ! -f "$1/Cargo.toml" ]; then
  sed -n '5,24p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
fi
dir=$(cd "$1" && pwd)
shift

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$scratch/target}

# Every crate the product's manifests name, to patch only those.
used=$(cd "$dir" && git ls-files -- 'Cargo.toml' '*/Cargo.toml' | xargs cat)
config=()
while read -r name _version manifest _rest; do
  if grep -qE "^$name *=|^\[.*dependencies\.$name\]" <<<"$used"; then
    config+=(--config "patch.crates-io.$name.path=\"$here/$(dirname "$manifest")\"")
    echo "check-downstream: $name from $here/$(dirname "$manifest")"
  fi
done < <(cd "$here" && python3 -I scripts/workspace-crates.py order)
if [ ${#config[@]} -eq 0 ]; then
  echo "check-downstream: $dir names no crate of this workspace" >&2
  exit 1
fi

mkdir "$scratch/src"
(cd "$dir" && git ls-files -z | tar --null -T - -cf -) | tar -xf - -C "$scratch/src"
cd "$scratch/src"
if [ "$#" -eq 0 ]; then set -- --workspace --all-targets; fi
cargo check "${config[@]}" "$@"
echo "check-downstream: $dir builds against this tree"
