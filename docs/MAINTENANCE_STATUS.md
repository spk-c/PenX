# PenX — maintenance and release status

**Source version:** v0.6.2 is a release candidate; publication is pending. The published v0.6.1 assets and their verified hashes below remain current until the tagged build succeeds.

## Current release: v0.6.1 (10 November 2026)

**Published:** [PenX v0.6.1](https://github.com/spk-c/PenX/releases/tag/v0.6.1) from immutable commit [`897c1881`](https://github.com/spk-c/PenX/commit/897c18811110dcef5d35eca08886c7d958afaa94). The [authorized Windows/Linux release workflow](https://github.com/spk-c/PenX/actions/runs/42865524891) passed all Linux/Kali, Windows installer, bundled dependency, offline regression, SHA-256, SBOM and build-manifest checks before publication.

**Published assets:** Windows installer `PenX-Setup-x64.exe`, portable ZIP `PenX-Windows-x64.zip`, Debian `penx_0.6.1_amd64.deb`, Linux `PenX-Linux-x86_64.tar.gz`, two checksum files, SBOM, build manifest and CVE quality fixture. SHA-256 digests below are from the published GitHub release assets.

- **Windows ZIP SHA-256:** `5d37fbc3d50e524d8335cb9b3b8ca5c8191d4e6216fb574ba009f2454d626e44`
- **Windows installer SHA-256:** `a99922e88a3a3c83b12bf017b7bae3eba68c8313bd547d58087aa53c383e602a`
- **Linux Debian SHA-256:** `e5549c9fcbe46d5bcfbf8e40c18312c973512bcfcb78278af2842ba8b7c4a801`
- **Linux TAR.GZ SHA-256:** `1faab42155e1dc706d2723e5e9303e3664ac850680c07388ca6d21605c6453d0`

**Security:** v0.6.1 packages dnspython 2.9.2, certifi 2026.10.23 and Pillow 13.0.0 (source installs require Python 3.11–3.13). The historical [v0.6.0](https://github.com/spk-c/PenX/releases/tag/v0.6.0) downloads are **unpatched** and must not be presented as the security update.

**Package-manager status:** versioned Scoop and WinGet manifests are **drafts**, not submissions to community registries. The current drafts pin the verified v0.6.1 Windows ZIP; the retained v0.6.0 WinGet draft is historical and must not be used as the security update. No signed installer is claimed: the release manifest records `signing.scheme: none`.

**Field acceptance: NOT SIGNED OFF.** Real Windows/Npcap/UAC, production upgrades/rollback, database recovery and visual report audits are still independent gates. The 36-item roadmap [#123](https://github.com/spk-c/PenX/issues/123) was closed as an **administrative tracker**, not completed; see [ROADMAP.md](ROADMAP.md) for remaining milestones.

**Historical:** [v0.6.0](https://github.com/spk-c/PenX/releases/tag/v0.6.0), [v0.5.0](https://github.com/spk-c/PenX/releases/tag/v0.5.0), and [v0.4.11](https://github.com/spk-c/PenX/releases/tag/v0.4.11) remain immutable. Never move existing tags.

## Outstanding independent acceptance

| Priority | Work item | Definition of done |
| --- | --- | --- |
| P0 | [#187 Windows/Kali/Npcap/installer field matrix](https://github.com/spk-c/PenX/issues/187) | On approved disposable machines, verify all scanner modes, cancellation/timeouts, Npcap/UAC, installation/upgrade/uninstall and human report layouts with reviewer evidence |
| P0 | [#188 Safe database recovery and provenance](https://github.com/spk-c/PenX/issues/188) | Verify historical dump content provenance, independent read-only scratch proof and isolated SQLite/MariaDB restore/rollback; no live/in-place MariaDB restore |
| P1 | [#189 Project-mode adapter scope audit](https://github.com/spk-c/PenX/issues/189) | Review blocked scanners individually for no-target-expansion, redirects, revocation and bounded subprocess behavior |
| P1 | [#190 Signing and package-manager field acceptance](https://github.com/spk-c/PenX/issues/190) | Validate signed provenance, dependency review prerequisites and WinGet/Scoop upgrade/data preservation; draft manifests remain unsubmitted |
| P1 | [FIELD_ACCEPTANCE.md](FIELD_ACCEPTANCE.md) | Operator evidence matrix, exact test build, results, rollback and reviewer sign-off; currently **NOT SIGNED OFF** |
| P2 | Source/architecture cleanup | Compatibility facades inventoried via `scripts/import_inventory.py` and retired: the `llm`/`app_paths` shims were removed on 2026-10-31 and the `penx` module entrypoint is pinned public API until v1; Ruff W/B + mypy gates and the Python 3.13 compatibility matrix are in place |

**Tracking:** Issues #187–#190 are open, focused follow-ups for outstanding acceptance. The historical #81/#82/#123 tracking tickets are closed; their lack of operator sign-off has **not** been resolved by closing them.

**Scope:** Automated CI green means only tested code contracts passed. Real scanning, model availability, security coverage, historical database backups, human PDF inspection and physical installer behavior are not proven by synthetic mocks.

## Repository hygiene

- **Main protection:** GitHub reported the `PenX protect main (PR + CI)` ruleset active on 22 October 2026; its tracked template is at [`.github/rulesets/protect-main.json`](../.github/rulesets/protect-main.json). Verify continued server-side enforcement through repository Settings → Rules. Required PR checks include Linux offline tests, Windows checks and Gitleaks; manual Windows field checks are independent.
- **CI:** Every pull request and `main` push runs Linux **and** Windows offline regression checks. `release/*` PRs additionally run the Windows packaged installer smoke tests; tagged releases run the dedicated Windows/Linux release pipeline. These automated checks are not independent hardware/field sign-off. Physical Windows/Npcap scanner and backup/recovery field acceptance remains manual and unsigned.
- **Documentation:** `docs/REFACTOR_ACCEPTANCE.md` was intentionally deleted in [#79](https://github.com/spk-c/PenX/pull/79); [FIELD_ACCEPTANCE.md](FIELD_ACCEPTANCE.md) is now the single operator field acceptance checklist. Historical refactor, audit and release notes are available through Git history, merged pull requests and tagged [GitHub Releases](https://github.com/spk-c/PenX/releases), rather than duplicated in current public documentation.
- **Branches:** The original 17 stale topic branches were removed on 22 October 2026. New temporary feature/release branches may appear while PRs are being reviewed. The [branch-prune helper](../scripts/prune_merged_github_branches.ps1) requires explicit `-Apply`, validates merged or ancestor status and live SHA, and leaves `main` untouched. GitHub's delete-ref API has no atomic SHA lease; avoid concurrent pushes during cleanup.
- **Mirrors and packaging:** Optional `.gitlab-ci.yml` and GitLab release/triage scripts are retained for the mirror. The WinGet drafts for v0.6.0 and v0.6.1 are both retained in the working tree; v0.6.1 is the current supported security rebuild. Do not mistake manifests for public registry availability.

## Dependency-review prerequisite

The hash-locked Python vulnerability audit runs independently of PR dependency review. The latter remains conditional on GitHub Dependency Graph support and the repository variable `PENX_DEP_GRAPH_READY=true`. Verified on 25 November 2026: the [Dependency Graph update](https://github.com/spk-c/PenX/actions/runs/45349203253) succeeded and the [Dependency changes policy job](https://github.com/spk-c/PenX/actions/runs/45349009594/job/138418435049) executed the pinned dependency-review action with a high-severity threshold and passed. This confirms the gate operated for PR #205, not that every future run will execute it. Keep the independent audit active and monitor future runs. Signing and package lifecycle acceptance remain open in [#190](https://github.com/spk-c/PenX/issues/190).

## Next release checklist

1. For the **next version after v0.6.1**, update application, packaging and installer versions plus reviewed release notes together. The v0.6.1 one-time main-push authorization is historical and must **not** be reused; do not move existing tags.
2. Use a protected `release/*` PR, confirm successful Linux/Windows packaged-app, Security and applicable path-filtered package checks, then the exact `main` post-merge CI.
3. After the reviewed source commit passes required CI, explicitly authorize the **new** release tag and verify the existing tagged-release pipeline is valid for that version. Publish and verify Windows/Linux assets, both SHA-256 files, manifest and SBOM; never recreate/move the v0.6.1 tag.
4. Only **after the next version's assets exist**, update WinGet/Scoop draft manifests and public documentation to verified URLs and checksums. Keep Windows/Npcap, installer upgrade/rollback, database recovery and visual report field acceptance explicitly **NOT SIGNED OFF** until supported by independent operator evidence.

No production scanner targets, private credentials or customer databases are required for documentation/CI maintenance.
