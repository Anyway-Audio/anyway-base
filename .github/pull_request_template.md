<!-- What does this change, and why? Which products use it? -->

- [ ] Every commit is signed off (`git commit -s`, the DCO).
- [ ] New source files start with the AGPL-3.0-or-later licence header (`scripts/check-licence-notice.sh`).
- [ ] My GitHub login is in `CLA-SIGNATURES` (the CLA, CLA.md; once, in my first pull request), or I am the maintainer.
- [ ] No private network detail: addresses, host names, MAC addresses, PTP clock identities, home-folder paths or mail addresses (`scripts/privacy-scan.sh`).
- [ ] `scripts/check.sh` passes (format, lints, tests, docs, the builds with no standard library and for WebAssembly, and the scans).
- [ ] Nothing here depends on a product's crate, and nothing here is a second copy of logic a crate here already has.
- [ ] The public API only grows. A breaking change (allowed only in a crate marked `settling`) says "Breaking" in CHANGELOG.md's "Unreleased" and has passed `scripts/check-downstream.sh` for each product.
- [ ] I did not copy code from other AES67, RAVENNA, Dante or PTP implementations, or text from the standards.
- [ ] Security problems go through the private report form (SECURITY.md), not here.
