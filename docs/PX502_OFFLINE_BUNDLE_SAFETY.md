# PX-502 — Offline bundle safety design

**Status:** Design note for the bounded offline assessment bundle. The first
slice (versioned, integrity-protected, redactable, read-only bundle
export/import) and the second increment (standard machine report — JSON/SARIF —
derived from a validated bundle) are implemented in
`src/penx_app/reporting/assessment_bundle.py` (PR #233, in review); automatic
import/merge of stored user records remains **deferred** (see
`docs/ROADMAP.md`, PX-502, "Not accepted"). No uncontrolled import path is
added and the import never writes to the store.

## Goal

Interoperable offline import/export of approved assessment findings, evidence
anchors, machine reports and corrections, with an integrity manifest and
redaction. The import must be bounded, versioned, fail closed on invalid
input, and must never import targets or credentials or overwrite stored user
records automatically.

## Current state

The only existing bounded import path is
`penx_app.application.profile_documents` (scan-profile import/export,
`penx profiles --validate/--export/--copy`). It is already:

- **versioned and field-strict** — `schema_version == 1` is required and the
  field set is closed; unknown fields (including `targets`, `consent` and
  `secrets`) are rejected,
- **size-bounded** — `load_profile` reads at most `MAX_PROFILE_BYTES` (64 KiB)
  and rejects anything larger before JSON parsing,
- **duplicate-rejecting** — `json.loads(..., object_pairs_hook=_unique_object)`
  raises on duplicate JSON fields,
- **not a user-record import** — it reads/writes a standalone profile file and
  never writes to the SQLite/MariaDB store or overwrites existing records.

The first assessment-bundle slice (PR #233) adds
`src/penx_app/reporting/assessment_bundle.py`: a flat JSON bundle (no archive)
carrying `schema_version`, `schema`, `session`, `target`, `scan_date`, `risk`,
`findings`, `corrections`, `php2shell`, `limitations`, `integrity`. The findings
projection reuses the reviewed machine-report payload
(`machine_reports.report_payload`), so a bundle carries the projected report without raw evidence, plus corrections.
`integrity` is SHA-256 over the canonical JSON body (`sort_keys`, compact
separators); this detects accidental corruption, not sender authenticity.
Redacted exports also mask target and address literals in correction text
and PHP metadata; review before sharing. Export enforces the import limits
and is non-overwriting
(`publish_unique`); import (`load_bundle`) is bounded, fail-closed and read-only.
Bounds: `MAX_BUNDLE_BYTES = 1 MiB` (checked before parsing),
`MAX_FINDINGS = 1000`, `MAX_CORRECTIONS = 1000`; closed field sets; duplicate JSON
fields rejected. `load_bundle` rejects symlinks, missing files, non-regular
files, oversized input, corrupt JSON, unknown/missing fields, schema-version
mismatch, and integrity mismatch. The import never writes to the SQLite/MariaDB
store, never overwrites stored records, and never merges findings automatically.

A validated bundle can also be turned into the standard machine report
(`report_from_bundle` + `write_bundle_report`, CLI `bundle --import-file FILE
--report [--format json|sarif] [--output DIR]`). The bundle carries the projected
findings and report metadata but not the raw scan output or raw evidence, so the
report is reconstructed from the bundle's findings: the original rule ID is
preserved, and `raw_evidence` is left empty.
The bundle's `raw_evidence` is never re-embedded, and because the bundle does not
carry raw evidence, the SARIF derived from a bundle is byte-identical to the
session's SARIF. Report writing reuses `publish_unique` (never overwrites) and
is read-only with respect to the bundle file and the store.

## Safety properties (locked in `tests/test_px502_bundle_safety.py`)

| Property | Enforced by | Test |
| --- | --- | --- |
| Integrity (schema version, closed field set, types, numeric bounds, scanner/dependency limits, passive-vs-active invariant) | `ProfileDocument.from_dict` + `__post_init__` | `test_rejects_*`, `test_passive_profile_forbids_active_configuration` |
| Duplicate entries | `_unique_object` (`object_pairs_hook`) | `test_rejects_duplicate_json_fields` |
| Oversized inputs | `MAX_PROFILE_BYTES` (64 KiB) read cap, checked before parsing | `test_rejects_oversized_profile` |
| Privacy (no targets/credentials) | unknown-field rejection | `test_rejects_unknown_fields`, `test_loaded_profile_excludes_targets_and_credentials` |
| Unsafe paths (fail closed) | `Path(...).open('rb')` rejects missing files and directories | `test_rejects_missing_and_directory_paths` |

## Safety properties — assessment bundle (locked in `tests/test_px502_bundle.py`)

| Property | Enforced by | Test |
| --- | --- | --- |
| Versioned, closed field set (top-level, per-finding, per-correction), numeric bounds, findings/corrections ≤ 1000 | `_validate_bundle` vs `_BUNDLE_FIELDS` / `_FINDING_FIELDS` / `_CORRECTION_FIELDS` | `test_import_rejects_unknown_field`, `test_import_rejects_missing_field` |
| Schema-version pin (exact) | `_validate_bundle` requires `BUNDLE_SCHEMA_VERSION` + `BUNDLE_SCHEMA` | `test_import_rejects_schema_downgrade`, `test_import_rejects_schema_upgrade` |
| Integrity manifest (SHA-256 over canonical body) | `_canonical_hash` + `_validate_bundle` | `test_integrity_hash_verifies`, `test_import_rejects_integrity_mismatch` |
| Duplicate JSON fields | `_unique_object` (`object_pairs_hook`) | `test_import_rejects_duplicate_json_fields` |
| Oversized inputs | `MAX_BUNDLE_BYTES` (1 MiB) read cap, checked before parsing | `test_import_rejects_oversized_bundle` |
| Corrupt JSON | `json.loads` | `test_import_rejects_corrupt_json` |
| Unsafe paths (fail closed) | rejects symlinks, missing files, non-regular files/directories | `test_import_rejects_symlink`, `test_import_rejects_missing_file`, `test_import_rejects_directory` |
| Read-only (no store write, no source modification) | `load_bundle` never writes | `test_import_is_read_only` |
| Export never overwrites an existing bundle | `publish_unique` | `test_write_never_overwrites_existing_bundle` |
| Redaction (no targets/IPs) | `report_payload(redact=True)` | `test_redaction_masks_target_and_ips` |
| Round-trip compatibility (byte-identical) | `bundle_to_text` + `load_bundle` | `test_export_import_roundtrip_is_byte_identical`, `test_payload_has_expected_schema` |
| Report generation is read-only (no store write, bundle unchanged) | `report_from_bundle` never writes; `raw_evidence` left empty, rule derived from finding name | `test_report_from_bundle_is_read_only`, `test_report_from_bundle_has_expected_schema`, `test_report_rule_derived_from_name` |
| Bundle report parity with session report (all fields except `raw_evidence`) | `report_from_bundle` vs `report_payload` | `test_report_roundtrip_matches_session_report` |
| SARIF from a bundle is byte-identical to the session SARIF (bundle carries no raw evidence) | `sarif_from_report(report_from_bundle(...))` vs `sarif_payload(...)` | `test_sarif_roundtrip_matches_session_sarif` |
| Report export never overwrites an existing report | `publish_unique` | `test_write_bundle_report_never_overwrites` |
| CLI `--report` writes the machine report to the chosen output dir | `main` `--report` / `--format` | `test_main_import_report_writes_report` |

## Deferred scope

- **Automatic import/merge of stored user records** — must remain opt-in and
  would require maintainer review for any schema/migration change; the import
  never merges ambiguous findings automatically.
- **Path hardening for import** — beyond rejecting symlinks, missing files and
  non-regular files, resolving/validating the requested path against a safe base
  is deferred.
- The roadmap row stays "Not accepted" until the maintainer records the merged
  implementation (as with PX-303 / #224).

## Rollback

- PR #233 (first + second slices): revert the commit(s) that add
  `src/penx_app/reporting/assessment_bundle.py` (export/import plus
  `report_from_bundle` / `write_bundle_report`), `tests/test_px502_bundle.py`,
  the `bundle` dispatch in `src/penx_app/bootstrap.py` (including the
  `--report` / `--format` options and usage text), and the docs changes
  (`docs/PX502_OFFLINE_BUNDLE_SAFETY.md`, `docs/ROADMAP.md`).
- Profile-safety slice (PR #216, already merged): removing
  `tests/test_px502_bundle_safety.py` and the profile section of this design note
  reverts that task. No source code is modified by it.
