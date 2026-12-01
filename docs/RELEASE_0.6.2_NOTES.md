# PenX v0.6.2 — cumulative reliability and evidence update

This release packages reviewed source changes since v0.6.1, including 141 main commits before the release-preparation change. It is not a declaration that the v0.7–v1.0 roadmap is complete.

## Highlights

- DNS/email posture reporting is now exposed through the scanner menu, with per-query project authorization and rate-limit checks, cancellation, and explicit incomplete-result handling. No mail is sent or DKIM selectors guessed.
- Expanded offline golden-corpus coverage for Nuclei and Katana partial, malformed, truncated and timeout outcomes. Unreviewed external adapters remain blocked in project mode.
- Improved local AI review, evidence comparison and offline evaluation tooling, including read-only API contract and role-matrix review.
- Expanded offline SBOM import, local configuration linting, assessment-bundle safety, and historical MariaDB comparison/backup contracts.
- Dependency, packaging, scanner-result and cross-platform regression improvements.

## Downloads and verification

The existing Windows/Linux release pipeline must build and verify the Windows installer and portable ZIP, Linux amd64 Debian package and portable archive, SHA-256 files, SBOM, build manifest and CVE quality report before publication. The Windows installer is not Authenticode-signed. Use the checksums belonging to this release; do not reuse hashes from v0.6.1.

## Independent field acceptance — NOT SIGNED OFF

Automated tests do not establish physical Windows/Npcap scanner acceptance, production upgrades/rollback, real database recovery, visual report quality, model/provider performance or independent operator acceptance. No live/in-place MariaDB restore is authorized. Use PenX only on systems for which you have explicit authorization. Existing releases and tags remain immutable.
