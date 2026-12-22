#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Chase Fiore

# Checks a release tag before anything is published from it: the checkout
# is that tag's commit, the tag is `v<version>` for the one version every
# published crate of the workspace has, and the commit is on main
# (origin/main, or main where there is no remote).
#
# Usage: scripts/check-release-tag.sh v0.1.0-beta.8

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tag=${1:?usage: scripts/check-release-tag.sh TAG}

versions=$(python3 -I scripts/workspace-crates.py order | awk '{ print $2 }' | sort -u)
if [ "$(wc -l <<<"$versions")" != 1 ] || [ -z "$versions" ]; then
  echo "check-release-tag: the published crates do not share one version:" $versions >&2
  exit 1
fi
if [ "$tag" != "v$versions" ]; then
  echo "check-release-tag: the tag is $tag, but the workspace's version is $versions (want v$versions)" >&2
  exit 1
fi
commit=$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}") || {
  echo "check-release-tag: there is no tag $tag here" >&2
  exit 1
}
if [ "$(git rev-parse HEAD)" != "$commit" ]; then
  echo "check-release-tag: HEAD is not the commit of $tag" >&2
  exit 1
fi
main=origin/main
git rev-parse --verify --quiet "$main" >/dev/null || main=main
if ! git merge-base --is-ancestor "$commit" "$main"; then
  echo "check-release-tag: $tag ($commit) is not on $main" >&2
  exit 1
fi
if ! grep -q "^## $versions\b" CHANGELOG.md; then
  echo "check-release-tag: CHANGELOG.md has no section '## $versions'" >&2
  exit 1
fi
echo "check-release-tag: $tag is version $versions, on $main, with its CHANGELOG section"
