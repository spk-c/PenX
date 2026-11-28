"""Command dispatch before importing components with configuration dependencies."""
from __future__ import annotations
import os
import sys
from penx_app.version import VERSION

USAGE = ('[--help | --version | --check | --setup-status | --setup | '
         '--setup-native | --llm-setup | llm-info [--probe] | --check-update | --update | '
         '--export-session SL --format json|sarif [--redact] | '
         '--php2shell-audit [--scan-file FILE] [--php-ini FILE] '
         '[--access-log FILE] [--error-log FILE] | '
         'preflight --target HOST [--profile ID] [--scanners KEYS] '
         '[--consent] | scan --target HOST --authorized [--profile ID] '
         '[--project NAME] [--output DIR] [--format json|sarif|both] | '
         'profiles --validate FILE | profiles --export ID | '
         'bundle --export SESSION [--redact] [--output DIR] | '
         'bundle --import-file FILE [--report] [--format json|sarif] [--output DIR] | '
         'guided [--target HOST] [--output DIR] | review-scan FILE --model ID | '
         'browser-preview --url http://127.0.0.1:PORT/ --authorized --consent | '
         'api-map --file LOCAL_OPENAPI.json [--output DIR] | '
         'api-role-compare --plan LOCAL.json --authorized --consent [--inspect-json] | '
         'evidence verify (--metadata FILE | --session ID --sqlite-db FILE | --session ID --mariadb-host LOOPBACK --mariadb-db DB --mariadb-user USER) --artifacts DIR | '
           'history list --sqlite-db FILE [--limit N] [--before-id ID] [--target EXACT] [--show-target] | '
           'sbom <inspect|compare-osv> --file PATH [--osv-file LOCAL.json] | '
           'config lint --file PATH | '
           'nuclei <pin|verify> <DIRECTORY> [--version VERSION] | '
           'project <create|add|list|check|preview> | '
           'backup <create|verify|preview|restore|mariadb-create|mariadb-verify|mariadb-verify-pinned|mariadb-preview|mariadb-dump-inspect|mariadb-restore-plan|mariadb-restore-preflight|mariadb-restore-audit> ...]')


def _force_utf8_text_streams(streams) -> None:
    """Redirected output on a non-UTF-8 locale (German Windows: cp1252) crashes
    on non-Latin characters in scanner or model output, so every dispatch path
    needs the same protection the interactive app applies to its console."""
    for stream in streams:
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


def main() -> int:
    _force_utf8_text_streams((sys.stdout, sys.stderr))
    args = sys.argv[1:]
    if args:
        command = args[0]
        if command == '--release-dependencies':
            from penx_app.release_dependencies import main as release_dependencies_main
            return release_dependencies_main()
        if command in ('--version', '-V'):
            print(f"PenX {'Windows' if os.name == 'nt' else 'Linux'} {VERSION}")
            return 0
        if command == '--check-update':
            from penx_app.updates import check_update
            check_update()
            return 0
        if command == '--update':
            from penx_app.updates import update_interactive
            return 0 if update_interactive() else 1
        if command == '--setup-status':
            from penx_app.setup.first_run_setup import print_status
            print_status()
            return 0
        if command == '--llm-setup':
            from penx_app.setup.llm_setup import maybe_configure_llm
            return 0 if maybe_configure_llm(force=True) else 1
        if command == 'llm-info':
            from penx_app.analysis.model_diagnostics import main as diagnostics_main
            return diagnostics_main(args[1:])
        if command == '--check':
            if os.name == 'nt':
                from penx_app.setup.windows_check import main as check
            else:
                from penx_app.setup.linux_check import main as check
            return check()
        if command == '--setup-native':
            if os.name != 'nt':
                print("[INFO] Linux scanners are managed by the distribution. See LINUX.md.")
                return 2
            from penx_app.setup.native_scanner_setup import main as setup
            return setup()
        if command == '--setup':
            from penx_app.setup.first_run_setup import run_setup
            return run_setup(force=True)
        if command == '--export-session':
            from penx_app.reporting.machine_reports import export_cli
            return export_cli(args[1:])
        if command == 'bundle':
            from penx_app.reporting.assessment_bundle import main as bundle_main
            return bundle_main(args[1:])
        if command == '--php2shell-audit':
            from penx_app.cli.php2shell_audit_cli import audit_cli
            return audit_cli(args[1:])
        if command == 'preflight':
            from penx_app.application.preflight import main as preflight_main
            return preflight_main(args[1:])
        if command == 'scan':
            from penx_app.application.headless_scan import main as scan_main
            return scan_main(args[1:])
        if command == 'profiles':
            from penx_app.application.profile_documents import main as profiles_main
            return profiles_main(args[1:])
        if command == 'guided':
            from penx_app.cli.guided_scan import main as guided_main
            return guided_main(args[1:])
        if command == 'review-scan':
            from penx_app.application.local_review import main as review_main
            return review_main(args[1:])
        if command == 'browser-preview':
            from penx_app.application.browser_preview_cli import main as browser_main
            return browser_main(args[1:])
        if command == 'api-map':
            from penx_app.application.openapi_contract_cli import main as api_map_main
            return api_map_main(args[1:])
        if command == 'api-role-compare':
            from penx_app.application.api_role_matrix_cli import main as api_role_main
            return api_role_main(args[1:])
        if command == 'evidence' and len(args) >= 2 and args[1] == 'verify':
            from penx_app.application.evidence_verification import main as evidence_main
            return evidence_main(args[2:])
        if command == 'history':
            from penx_app.application.history_listing import main as history_main
            return history_main(args[1:])
        if command == 'sbom':
            from penx_app.application.sbom_inspection import main as sbom_main
            return sbom_main(args[1:])
        if command == 'config':
            from penx_app.application.local_config_cli import main as config_main
            return config_main(args[1:])
        if command == 'nuclei':
            from penx_app.application.nuclei_template_policy import main as nuclei_main
            return nuclei_main(args[1:])
        if command == 'project':
            from penx_app.application.project_service import main as project_main
            return project_main(args[1:])
        if command == 'backup':
            from penx_app.application.backup_service import main as backup_main
            return backup_main(args[1:])
        executable = 'PenX.exe' if os.name == 'nt' else 'penx'
        print(f'Usage: {executable} {USAGE}')
        return 0 if len(args) == 1 and command in ('-h', '--help') else 2

    from penx_app.setup.llm_setup import maybe_configure_llm
    maybe_configure_llm()
    from penx_app.app_paths import APP_ROOT
    from penx_app.config import configure
    from penx_app.settings import load_settings
    from dotenv import load_dotenv
    load_dotenv(APP_ROOT / '.env')  # Legacy optional providers still read env.
    try:
        configure(load_settings(root=APP_ROOT))
    except ValueError as exc:
        print(f'[!] Configuration: {exc}')
        return 2
    from penx_app.cli.app import main as run
    run()
    return 0
