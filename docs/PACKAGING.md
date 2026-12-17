# Distributing PenX: GitHub, WinGet, Scoop and PyPI

**Latest published release:** [PenX v0.6.2](https://github.com/spk-c/PenX/releases/tag/v0.6.2) (1 December 2026), from immutable commit `aa9bba8e3e37c19efc3516f72d82ee868b5d5829`. The [release workflow](https://github.com/spk-c/PenX/actions/runs/46657006206) successfully built and verified Windows/Linux binaries, imported frozen dependency versions and checksum/SBOM/build-manifest integrity.

| Platform | File | Verified SHA-256 |
| --- | --- | --- |
| Windows installer | `PenX-Setup-x64.exe` | `986410f98c6a0afc136504c855c4e12639321bf5250f48430aafcd16256ad84b` |
| Windows portable | `PenX-Windows-x64.zip` | `dbe9378594131f6aaf70d44d4b212f701c819472d4ed0574b8c11dbee940f716` |
| Linux Debian amd64 | `penx_0.6.2_amd64.deb` | `df9e874ad663c4e00e9e12c00d6d2524130e26e585918cbacb6d1995dcc034f4` |
| Linux portable x86-64 | `PenX-Linux-x86_64.tar.gz` | `56a78329797bfc5253fe2657e2466b3532e5959847e1983b34bab967f034960d` |

**Package-manager status:** Scoop and WinGet are **drafts** pinned to the released v0.6.2 ZIP and per-user installer respectively. Independent Windows/Npcap/installer upgrades, real database recovery, visual reports and signed installer acceptance remain **NOT SIGNED OFF**.

The historical [v0.6.0 release](https://github.com/spk-c/PenX/releases/tag/v0.6.0) contains unpatched dependencies and is not the current security release. No package has been published to PyPI or npm.

## Candidate v0.6.3

v0.6.3 is a source-only release candidate. Build and verify the release assets through the protected release process before publication. Download links, digests and package-manager drafts below still refer to published artifacts, not the candidate.

## Supply-chain verification (SBOM and build manifest)

Tagged releases and manual dispatch builds publish two extra assets alongside
the archives:

- `PenX-SBOM.json` — a deterministic CycloneDX 1.5 SBOM generated from
  `requirements.lock.txt` (exact package versions and SHA-256 hashes) and
  `requirements-build.txt` (declared build-tool specifiers, which are not
  hash-locked). Byte-identical inputs produce byte-identical output; the
  document carries no serial number or timestamp.
- `PenX-BUILD-MANIFEST.json` (`penx-build-manifest-v1`) — records the exact
  commit, tag/ref, workflow event, build workflow path, Python version, and
  the size and SHA-256 of every published asset plus the SBOM's own hash.

The manifest explicitly records `"signing": {"scheme": "none"}`: no
Authenticode, sigstore, or other cryptographic signature is claimed.
Verification is SHA-256 based against the manifest.

`requirements-build.txt` pins the direct PyInstaller dependency. The SBOM
records that pin as a declared build dependency. Build-time transitive
dependencies and platform-specific wheels still require a separate hash lock
for fully locked build inputs. Optional artifact attestations need separate
verification against the actual release workflow and asset digests before
being advertised alongside SHA-256 and the SBOM.

To verify a downloaded release bundle offline, stage all published assets,
both `SHA256SUMS*.txt` files, the manifest, and the SBOM in one directory
(keeping the `linux-assets/` subfolder layout), then run:

```powershell
python release_supply_chain.py verify-release <bundle-directory>
# For the published v0.6.2 bundle from a newer checkout, use its own lockfile:
$releaseCommit = 'aa9bba8e3e37c19efc3516f72d82ee868b5d5829'
git show "${releaseCommit}:requirements.lock.txt" | Set-Content -Encoding utf8 -LiteralPath v0.6.2.requirements.lock.txt
python release_supply_chain.py verify-release <bundle-directory> --expect-version 0.6.2 --expect-commit $releaseCommit --lockfile v0.6.2.requirements.lock.txt
```

Exit code 0 means every check passed; 1 means at least one check failed;
2 is a usage error. The verifier re-hashes every asset, enforces that each
asset, the manifest, the SBOM, and each SHA256SUMS file appear exactly once,
that each SHA256SUMS file covers exactly its platform's assets, that the
SBOM is valid CycloneDX 1.5, and that the SBOM's runtime inventory matches
`requirements.lock.txt` from the release commit. By default the verifier
reads the checkout's lockfile. Use `--lockfile` when it differs from the
release version. The same commands
`sbom` and `manifest` regenerate both documents locally.

The release workflow generates and verifies the bundle before publishing;
the in-app updater is unaffected and still uses only the stable
`PenX-Setup-x64.exe` + `SHA256SUMS.txt` pair.

## WinGet (community repository)

The v0.6.2 WinGet and Scoop drafts use the published asset digests. Native v0.6.2 schema, upgrade, uninstall and data-preservation acceptance is pending; the November 26 evidence below applies to older versions only.

The WinGet draft uses the per-user Inno installer. Its binaries live under
`%LOCALAPPDATA%\Programs\PenX` and its writable state lives under
`%LOCALAPPDATA%\PenX`. WinGet upgrades and uninstalls operate on the
installed application. Scoop continues to manage the portable ZIP.

If you tested an earlier portable WinGet draft, close PenX and take a
verified copy of its `.env`, `data`, `reports`, and `vendor` from beside
`PenX.exe` into a directory outside WinGet's control before uninstalling.
Confirm the backup includes any SQLite sidecars, and keep the backup until
you have opened the installed application and verified your data. Restore
only into a fresh data root with PenX closed. If that root already contains
data, keep both copies and review them separately before restoring.
For rollback, keep the backup and reinstall the previous Inno version
after removing the current version. The previous portable draft should
only be reproduced from an isolated snapshot for troubleshooting.

On 26 November 2026, WinGet 1.29.380 on Windows 10 x64 build 19045.6466
validated both local Inno drafts without warnings. It installed 0.6.0,
upgraded to 0.6.1, removed 0.6.1, and reinstalled 0.6.0. The CLI
reported each expected version and disappeared on uninstall. A synthetic
file in `%LOCALAPPDATA%\PenX` retained the same SHA-256 at every step.
The guest used an elevated SSH session with per-user install scope.
The manual transition from the earlier portable draft and independent
sign-off remain pending.

1. Verify the Windows release installer digest before testing the manifest.
2. Copy the three versioned manifest files under `packaging/winget/manifests/s/SLP-DEV1/PenX/<version>/`
   into a fork of [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs), preserving the
   `manifests/s/SLP-DEV1/PenX/<version>/` directory structure.
3. On **Windows**, run `winget validate --manifest <version-manifest-directory>`, and
   `winget install --manifest <version-manifest-directory>` after enabling local manifests.
   Test `--version` and `--setup-status` on the installed `PenX.exe`, then
   test upgrades and uninstall with synthetic user data.
4. Submit **only** those three files for one version in a community-repository PR. The package will
   become searchable with `winget install SLP-DEV1.PenX` **only after Microsoft accepts it**.
   Security scanners may flag security tools; acceptance is not guaranteed.

**Historical portable-draft result (2026-11-26):** the earlier ZIP-based WinGet draft lost a synthetic file beside the executable on upgrade and another on uninstall with `--preserve`. This is why the current draft uses the per-user Inno installer.

## Scoop

The checked-in `packaging/scoop/penx.json` is an installable **draft** manifest.
On the same Windows 10 guest, Scoop v0.6.0 installed the 0.6.1 draft and
verified its ZIP hash. A synthetic file under the portable `data`
directory retained its SHA-256 after uninstall and reinstall. Scoop
upgrade, downgrade and independent sign-off are pending.

On Windows with Scoop installed, test it directly:
```powershell
scoop install https://github.com/spk-c/PenX/raw/refs/heads/main/packaging/scoop/penx.json
penx --version
penx --setup-status
```

Publish it through a Scoop bucket after validating first install, update, and uninstall.
The manifest persists `PenX/.env`, `PenX/data`, `PenX/reports` and `PenX/vendor`
to protect user settings, scan results and downloaded scanner tools across Scoop updates.
The checked-in Scoop draft manifest has **no automatic update discovery**. For new releases, publish refreshed manifests only with verified GitHub asset URLs and checksums.

## PyPI (source distribution and wheel)

A basic Python package definition already exists at `pyproject.toml`.
The CI package-checks workflow builds both a source distribution and wheel, runs
`twine check`, installs the wheel, and exercises its CLI entry points.

Locally:
```powershell
python -m pip install --upgrade build twine
python -m build
python -m twine check dist/*
python -m pip install dist/<produced-wheel-name>.whl
penx --version
penx --setup-status
```
Do not publicly publish until the **PyPI name/ownership is confirmed**, versioning is
aligned, tests succeed on supported Windows and supported Python versions, and
the publisher configures PyPI Trusted Publishing. Uploading needs credentials and
a PyPI publisher identity; this PR deliberately does not publish a package or store tokens.
Python-only installations still require external scanners to be installed separately
with user consent. Neither local AI models nor scanner binaries are bundled.

## Optional Windows Authenticode signing and verification (P1 #190)

**Current v0.6.2 is UNSIGNED.** Its published build manifest explicitly
contains `"signing": {"scheme": "none"}`. No new signature, package release
or community registry submission is created by this verification helper.
A SHA-256 match alone is not signer authentication.

The repository includes a **read-only, Windows-only verification gate**
for a future *separately authorized, actually signed* Windows installer:

```powershell
# Both values MUST be taken from separately trusted sources, not copied
# out of the downloaded installer or an unverified GitHub issue.
$expectedSha256 = "64-lowercase-hex-from-independent-release-ledger"
$approvedSignerThumbprint = "40-hex-from-approved-signing-certificate"
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify_signed_windows_release.ps1 `
  -ArtifactPath ".\PenX-Setup-x64.exe" `
  -ExpectedSha256 $expectedSha256 `
  -ExpectedSignerThumbprint $approvedSignerThumbprint `
  -RequireTimestamp
```

The placeholders are intentionally invalid until replaced with independently
verified values. The gate hashes the EXE before and after verification,
rejects Windows reparse-point files, requires a currently trusted
Authenticode signature with the independently approved signer certificate,
optionally requires timestamp certificate presence, and rejects unexpected
byte changes. It does **not** create or trust a certificate, sign, run,
install, download, upload, or publish the artifact. The cert thumbprint is
an identifier for the operator-approved certificate, **not** a substitute
for Windows trust-chain validation. This is not an atomic file lock; use
immutable artifact storage for adversarial scenarios.

**Future controlled signing procedure (not enabled in release CI):**

1. Build the Windows installer in an isolated reviewed workflow and verify
   the build output against its originating commit and clean dependency set.
2. Obtain a code-signing certificate and timestamp service through an
   approved provider; keep private signing material in a hardware-backed
   token/HSM or equivalently protected ephemeral signing environment.
   Do not commit certificates with private keys, PFX passwords or tokens
   and never echo credentials into Actions logs or artifacts.
3. Sign **before** computing/publishing the release SHA-256 files and build
   manifest. A maintainer-approved SignTool invocation uses SHA-256 for the
   file digest and a trusted RFC3161 timestamp (`/fd SHA256 /tr <approved-url>
   /td SHA256`). Independently run `signtool verify /pa /all /v` and the
   read-only verifier above on the exact final signed EXE.
4. Only after reviewing and updating the release-manifest schema and its
   verifier should a *future* release declare the Windows EXE signed.
   ZIP/Linux assets require their own separate provenance checks; a signed
   installer does **not** sign or authenticate the whole bundle.
5. Validate signer rotation, timestamp/expiry/revocation behavior, artifact
   hashes, reproducibility, installer upgrade/rollback, and independent
   operator acceptance on disposable Windows VMs **before publishing**.

The automated Windows regression suite uses *unsigned synthetic fixtures*
to prove invalid signatures, invalid hashes and non-EXE files fail closed.
It does **not** claim a production certificate-chain positive test.
The PR dependency-review step requires GitHub Dependency Graph and
`PENX_DEP_GRAPH_READY=true`. On 25 November 2026, the [Dependency Graph
update](https://github.com/spk-c/PenX/actions/runs/45349203253) and the
[Dependency changes policy job](https://github.com/spk-c/PenX/actions/runs/45349009594/job/138418435049)
were verified successful; the pinned dependency-review action actually ran.
Continue to monitor skipped checks and keep pip-audit/Gitleaks active. WinGet/Scoop
remain local drafts and require real lifecycle/data-preservation acceptance.

## Maintenance checks

Run `python scripts/validate_distributions.py` after updating a manifest; it verifies
the independently pinned WinGet Inno installers and Scoop ZIP, x64 architecture,
required Scoop persist paths and duplicate-free Scoop JSON.
It performs no network downloads and uses explicit runtime validation (not Python `assert`),
so the same consistency checks remain active under `python -O`. Synthetic
negative regression tests cover tampered archive URLs, missing persisted data
and changed WinGet digests. These checks cannot prove Windows installation or
data retention. GitHub Actions checks offline regressions and dependency consistency,
but **cannot replace native `winget validate` and install/upgrade testing on Windows**.
