# PenX v0.6.3 — reporting and reliability

This release focuses on reliable assessment reporting and conservative evidence handling. It is not a declaration of complete scanner or field acceptance.

## Changes

- Allow an opt-in server-managed LLM output budget (`PENX_MAX_TOKENS=0`) for compatible local backends; the default remains 8192.
- Record model IDs observed during the analysis transport and keep review control fields separate from recommendation prose.
- Keep incomplete assessments inconclusive, distinguish scanner completion from verified findings, and improve consistent report limitations.
- Add opt-in non-final JSON checkpoints to headless scans (`--checkpoint`) so finalized scanner observations survive later interruptions.
- Resolve native binaries consistently during preflight, improve bounded console previews and distinguish subprocess diagnostics from JSONL records without accepting malformed data.
- Preserve original assessment and review audit data while improving report presentation, conservative advice, and PHP advisory relevance.
- Add regression coverage for interruption, scanner output handling, risk, reporting and review parsing.

## Upgrade notes and known limitations

- Existing Nuclei template pins using the old `.penx-nuclei-manifest.json` name require review and re-pinning with the current manifest format. Back up the old manifest outside the template directory first. Do not waive integrity or intrusive-method consent checks. The new name prevents the manifest being loaded as a scanner template.
- A complete Nuclei adapter run is not comprehensive CVE coverage. Operators must supply a vetted template set. No locally installed template directory is included.
- Nikto TLS connection failures and incomplete discovery can still occur. Separate stderr diagnostics are conservatively classified as incomplete, and malformed discovery data remain rejected.
- Server-managed token limits depend on backend support. The default remains bounded.
- Local reports, configuration, databases, recovery backups, and private validation scripts are not release assets.

## Independent field acceptance — NOT SIGNED OFF

Independent field acceptance and visual review remain outstanding. Windows/Linux package verification is required by the protected release workflow before publication. No signed Windows installer is claimed.

Use PenX only on systems for which you have explicit authorization. Existing published releases and tags remain immutable.
