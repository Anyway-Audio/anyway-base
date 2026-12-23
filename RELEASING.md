<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# Releasing

One version, one tag and one publish run for every crate here. Nothing
in a release is a typed list: the crates, their versions and their order
are read from the manifests (`scripts/workspace-crates.py`).

A release here does not force a release of any product. The products
take these crates by a caret requirement, so a new version here reaches
each of them at its own next `cargo update`.

## What a release is

1. A pull request that raises `version` in the workspace's `Cargo.toml`
   and the same number in `[workspace.dependencies]`, moves CHANGELOG.md's
   "Unreleased" entries under a heading `## <version>`, and updates
   `Cargo.lock` (`cargo update --workspace`). Nothing else.
2. A signed, annotated tag `v<version>` on that pull request's merge
   commit on main.
3. One run of the "Publish" workflow with that tag, approved once by the
   owner.

## Before the release pull request

- CI on main is green, the "Fuzz nightly" run of the night before
  included.
- The "Products build against this tree" jobs of the last run on main
  are green for all four products, or each red one is explained by that
  product's own main. This is the check that a release here breaks no
  product.
- The "Semver" job's summary says "no break found" for every frozen
  crate. For a settling crate that reports a break: CHANGELOG.md says
  **Breaking** for it, and each product that uses the crate has its fix
  ready as a pull request.
- No `[patch]` section and no git dependency anywhere (cargo-deny's
  sources check fails on one).

## The release

    # 1. The release pull request (see "What a release is"), merged by the
    #    project manager when its checks are green.
    #    (The tag below is made with the maintainer's commit identity.)

    # 2. Before the tag: the gates, and a dry run of the publish run on
    #    the merge commit, by its full id. The tag's name is given for
    #    the version only and does not exist yet. Look at that run
    #    ("Publish", job "Check the tag and the packages"): it must be
    #    green. A pushed tag cannot be moved, so a fault found after
    #    tagging costs the version.
    git fetch origin && git checkout origin/main
    scripts/check.sh --all
    gh workflow run publish.yml -f tag=v<version> -f dry_run=true \
        -f ref=$(git rev-parse origin/main)

    # 3. The tag, on that commit, signed with the release key:
    git -c gpg.format=ssh -c user.signingkey=<the release key's .pub> \
        tag -s v<version> -m "Anyway Base <version>"
    git push origin v<version>

    # 4. A dry run of the tag, then the real one. A dry run needs no
    #    approval; the real one does not take `ref`.
    gh workflow run publish.yml -f tag=v<version> -f dry_run=true
    gh workflow run publish.yml -f tag=v<version> -f dry_run=false

The publish run's summary lists what it will publish. The owner approves
the `release` environment once. The run publishes each crate whose
version is not on crates.io yet, in dependency order, and keeps
`SHA256SUMS` of the published files as an artifact.

If a run fails part of the way, fix the cause and start it again with
the same tag: it goes on with the crates that are left. A published
version is never replaced. If the fix needs a change to a crate, that is
the next version.

    # 5. The release page, with the CHANGELOG section as its text and
    #    SHA256SUMS attached:
    gh release create v<version> --verify-tag --prerelease \
        --title "Anyway Base <version>" --notes-file <the section> SHA256SUMS

## After the release

Nothing has to happen in the products. Each takes the new version when
it next runs `cargo update` (Dependabot proposes it weekly). A product
that needs something new from this release raises its own requirement
to this version in the pull request that uses it.

## Working ahead of a release

A product's pull request sometimes needs a change here that is not
released yet. It may point at a commit of this repository's main for as
long as that takes:

    [patch.crates-io]
    anyway-stream-proto = { git = "https://github.com/Anyway-Audio/anyway-base", rev = "<commit>" }

with the requirement in `[dependencies]` already naming the version the
change will be released as. Such a patch is for main between releases
only. The product cannot be released with it: `cargo publish` ignores a
patch, so the build would not be the one that was tested, and the
product's release check refuses a manifest that has one. Release from
here first, remove the patch, then release the product.

## A new crate

crates.io gives a trusted publisher only to a crate that exists (its
publish endpoint refuses a trusted-publishing token for a new name:
"Publish the crate manually, first"; read in crates.io's source on
2026-12-22). So the first version of a new name needs the owner once,
after the run:

1. The run publishes every crate whose name exists, leaves the new
   names out, and ends with one command in its summary.
2. The owner runs that command at the release tag, with a crates.io
   token whose only scope is `publish-new`:

       git fetch --tags && git checkout v<version>
       cargo publish --locked -p <new-name> [-p <new-name> ...]

   Cargo publishes them in dependency order. The crates they depend on
   are on crates.io already, from step 1.
3. The owner adds the trusted publisher to each new crate (next
   section) and revokes the token.

The order matters in both directions. A new name that depends on a
crate here (as `anyway-clock-discipline` does on `anyway-ptp-servo`)
needs that crate's new version on crates.io, so the run comes first and
the owner's publish second, as above. A crate that exists already and
starts to depend on a new name cannot be published by the same run,
because the run leaves the new name out: the run fails at that crate
with cargo's "no matching package", having published the crates before
it. Then the owner's publish of the new name comes first, and the run
is started again with the same tag; it publishes what is left.

A crate must say `stability` in its manifest before it can be released
(`scripts/workspace-crates.py` fails otherwise).

## Owner set-up (once)

On GitHub, in this repository:

- An environment named `release`: required reviewer the owner;
  deployment branches limited to `main` (the workflow is started on main
  and checks out the tag it is given).
- Rulesets (copied from Anyway Stream's): main takes changes only by pull
  request with the required checks green and no bypass; tags matching
  `v*` and `cla-v*` cannot be moved or deleted.
- Required checks on main: `Linux`, `macOS`, `Commits are signed off`,
  `Privacy scan and licence notices`, `MSRV`, `Dependency audit
  (cargo-deny)`, `Semver`. Not required: `Windows`, the fuzz job (its
  name changes with the event), `CLA signatures` (until the agreement is
  final), and the `Products build against this tree` jobs.
- Private vulnerability reporting on; Discussions on.

On crates.io, for each crate (`anyway-dns`, `anyway-stream-proto`,
`anyway-ptp-servo`, and each newer crate once its first version is
published by hand, "A new crate"; `anyway-trust` is the next): Settings, Trusted Publishing, add a GitHub
publisher with owner `Anyway-Audio`, repository `anyway-base`, workflow
`publish.yml`, environment `release`. Then remove the publisher that
names `anyway-stream`, so that only this repository can publish the
crate.

## Who can publish

Only the "Publish" workflow, started on main with a `v*` tag, after the owner's approval
of the `release` environment. No crates.io token is kept on any machine
or in any secret.
