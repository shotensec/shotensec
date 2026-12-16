"""The shotensec / shoten CLI.

Default (flag form, unchanged): write or preview one evidence bundle; never uploads.
Subcommands: `login`, `whoami`, `logout` (device login, RFC 8628) and `scan`
(collect + explicit upload with --confirm-upload). `collect` is an alias for the
flag form.
"""
import argparse
import json
import os
import shlex
import stat
import sys
from pathlib import Path
from . import __version__
from .collect import collect, tier1_kind
from .bundle import BundleError, BundleLimitError, MAX_BUNDLE_BYTES, dumps, loads


COMMANDS = ('login', 'whoami', 'status', 'logout', 'scan', 'collect', 'preview', 'lint', 'diff', 'skill', 'mcp-server')
FULL_TREE_HELP = ('collect every readable file under the scope (legacy full-repository walk); '
                  'default is the AI layer: agent configs, MCP, skills, hooks, rules, model files '
                  'and local files they reference')

TOP_LEVEL_HELP = """usage: shoten <command> [options]
       shoten --scope <dir> [--dry-run | --out <file>]

Commands:
  login     Sign in with the device flow (OAuth 2.0 device grant)
  status    Show live account quota (alias: whoami)
  logout    Revoke the session and remove local credentials
  scan      Collect evidence or reuse --bundle and upload (requires --confirm-upload)
  collect   Collect evidence only (same as the flag form below)
  lint      Offline AI-layer footgun lint (no upload): shoten lint --scope .
  diff      Offline AI-layer drift between two bundles: shoten diff <old> <new>

Customer kit (for coding agents):
  preview     Plain-English privacy preview of what a scan would send
  skill       Print the drop-in SKILL.md (--path shows where it is installed)
  mcp-server  Local stdio MCP server for Claude Code, Codex, Cursor, Pi, OpenCode

Collector options (flag form / `collect`):
  --version, -V      print the installed version and exit
  --scope <dir>       folder to inspect (repeatable)
  --full-tree         collect the whole scope, not just the AI layer (default: AI layer)
  --home              include harness configuration under your home directory
  --system            include installed packages, services and commands
  --dry-run           print exact bundle bytes (also save with --out)
  --out <file>        write the bundle here (required unless --dry-run)
  --exclude <glob>    skip matching paths (repeatable); also reads .shotenignore
  --profile <file>    explicit .shoten/profile.yaml (default: <scope>/.shoten/profile.yaml)

Upload safety:
  `scan` uploads nothing without --confirm-upload. Preview with
  `shoten --scope . --dry-run` first.

Run `shoten <command> --help` for command-specific options.
"""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ('--version', '-V'):
        print(f'shotensec {__version__}')
        return 0
    if argv and argv[0] in ('-h', '--help', 'help'):
        sys.stdout.write(TOP_LEVEL_HELP)
        return 0
    if argv and argv[0] in COMMANDS:
        command, rest = argv[0], argv[1:]
        if command == 'collect':
            return collect_main(rest)
        if command == 'preview':
            return preview_main(rest)
        if command == 'lint':
            return lint_main(rest)
        if command == 'diff':
            return diff_main(rest)
        if command == 'skill':
            return skill_main(rest)
        if command == 'mcp-server':
            return mcp_main(rest)
        return cloud_main(command, rest)
    return collect_main(argv)


def cloud_main(command, argv, env=None, transport=None, sleep=None):
    from . import cloud
    if command == 'status':
        command = 'whoami'
    ap = argparse.ArgumentParser(prog=f'shotensec {command}')
    if command == 'login':
        ap.add_argument('--client-name', help='label shown on the approval page (ASCII, <=64)')
    if command == 'scan':
        source = ap.add_mutually_exclusive_group(required=True)
        source.add_argument('--scope', action='append')
        source.add_argument('--bundle', help='upload a saved, validated bundle without collecting again')
        ap.add_argument('--exclude', action='append', default=[], help='exclude glob (repeatable)')
        ap.add_argument('--mode', choices=('free', 'full'), default='free')
        ap.add_argument('--confirm-upload', action='store_true',
                        help='required: you are authorized to scan this scope and to upload the masked bundle')
        ap.add_argument('--history-root', help='explicit history root (default: per-user cache, outside the scanned tree)')
        ap.add_argument('--no-wait', action='store_true')
        ap.add_argument('--json', action='store_true', help='print structured JSON result (including report_url)')
        ap.add_argument('--idempotency-key')
        ap.add_argument('--profile', help='explicit .shoten/profile.yaml (default: <scope>/.shoten/profile.yaml)')
        ap.add_argument('--full-tree', action='store_true', help=FULL_TREE_HELP)
    if command == 'whoami':
        ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    try:
        kwargs = {}
        if sleep is not None:
            kwargs['sleep'] = sleep
        client = cloud.Client(env=env, transport=transport, **kwargs)
        if command == 'login':
            client.login(a.client_name)
        elif command == 'whoami':
            info = client.whoami()
            if a.json:
                print(json.dumps(info, sort_keys=True))
            else:
                print(cloud.quota_summary(info))
        elif command == 'logout':
            result = client.logout()
            print(f"logged out (server: {result['server']}, local credentials removed: "
                  f"{result['local_credentials_removed']})", file=sys.stderr)
            if result['api_key_env_still_set']:
                print('note: SHOTEN_API_KEY is still set in this environment', file=sys.stderr)
        elif command == 'scan':
            if not a.confirm_upload:
                ap.error('--confirm-upload is required: nothing is uploaded without it '
                         '(use `shotensec --scope ... --dry-run` to inspect the bundle first)')
            if a.bundle:
                if a.profile or a.exclude or a.full_tree:
                    ap.error('--profile/--exclude/--full-tree apply to collection; cannot combine with --bundle')
                path = Path(a.bundle).expanduser()
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as fh:
                    if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                        raise ValueError('bundle must be a regular file')
                    raw = fh.read(MAX_BUNDLE_BYTES + 1)
                bundle = loads(raw)
                text = raw.decode('utf-8')
            else:
                for root in a.scope:
                    if not Path(root).expanduser().exists():
                        ap.error('scope not found')
                bundle = collect(a.scope, profile=a.profile, exclude=a.exclude,
                                 scope_mode='full-tree' if a.full_tree else 'ai-layer')
                text = dumps(bundle)
            view = client.upload_scan(bundle, a.mode, wait=not a.no_wait,
                                      idempotency_key=a.idempotency_key)
            report_url = view.get('report_url') or cloud.scan_report_url(view.get('id'), env=env)
            if a.no_wait:
                out_view = dict(view)
                if report_url:
                    out_view['report_url'] = report_url
                print(json.dumps(out_view, sort_keys=True))
                if not a.json and report_url:
                    print(f"Report URL: {report_url}", file=sys.stderr)
                return 0
            folder = cloud.write_history(Path(a.history_root).expanduser() if a.history_root else None, text, view, env=env)
            if a.json:
                out_view = dict(view)
                if report_url:
                    out_view['report_url'] = report_url
                out_view['report_folder'] = str(folder)
                print(json.dumps(out_view, sort_keys=True))
            else:
                print(f"scan {view['id']}: {view['status']} -> {folder}", file=sys.stderr)
                if report_url:
                    print(f"Report URL: {report_url}")
            return 0 if view['status'] == 'completed' else 3
        return 0
    except cloud.CloudError as e:
        print(f'{command} failed: {e}', file=sys.stderr)
        return 2
    except BundleLimitError as e:
        print(str(e), file=sys.stderr)
        return 2
    except (OSError, ValueError, BundleError) as e:
        print(f'{command} failed ({type(e).__name__})', file=sys.stderr)
        return 2


def skill_main(argv=None):
    ap = argparse.ArgumentParser(
        prog='shotensec skill',
        description='Print the customer SKILL.md your coding agent should read or install.')
    ap.add_argument('--path', action='store_true', help='print the installed skill file path only')
    ap.add_argument('--print', action='store_true', help='print the skill text (default)')
    a = ap.parse_args(argv)
    try:
        from importlib.resources import files
        resource = files('shotensec').joinpath('skills/shoten-scan/SKILL.md')
        if a.path:
            print(str(resource))
        else:
            print(resource.read_text(encoding='utf-8'))
        return 0
    except (FileNotFoundError, ModuleNotFoundError, OSError, TypeError):
        print('customer skill not found in this installation', file=sys.stderr)
        return 2


def preview_main(argv=None):
    ap = argparse.ArgumentParser(
        prog='shotensec preview',
        description='Plain-English privacy preview of the exact scan payload. Uploads nothing.',
        epilog='Run this before `shotensec scan`. Nothing is read from secret files and no '
               'bundle text is printed unless you ask for --json (summary only).')
    ap.add_argument('--scope', action='append', default=[])
    ap.add_argument('--exclude', action='append', default=[], help='exclude glob (repeatable); also reads .shotenignore')
    ap.add_argument('--home', action='store_true')
    ap.add_argument('--system', action='store_true')
    ap.add_argument('--profile', help='explicit .shoten/profile.yaml (default: <scope>/.shoten/profile.yaml)')
    ap.add_argument('--json', action='store_true', help='print the structured summary instead of prose')
    ap.add_argument('--full-tree', action='store_true', help=FULL_TREE_HELP)
    a = ap.parse_args(argv)
    if not (a.scope or a.home or a.system):
        ap.error('choose --scope, --home or --system')
    try:
        from .preview import plain_english, summarize
        for root in a.scope:
            if not Path(root).expanduser().exists():
                ap.error('scope not found')
        bundle = collect(a.scope, a.home, a.system, profile=a.profile, exclude=a.exclude,
                         scope_mode='full-tree' if a.full_tree else 'ai-layer')
        facts = summarize(bundle, dumps(bundle))
        if a.json:
            print(json.dumps(facts, sort_keys=True))
        else:
            print(plain_english(facts))
        return 0
    except BundleLimitError as e:
        print(str(e), file=sys.stderr)
        return 2
    except (OSError, ValueError, BundleError) as e:
        print(f'preview failed ({type(e).__name__})', file=sys.stderr)
        return 2


def lint_main(argv=None):
    ap = argparse.ArgumentParser(
        prog='shoten lint',
        description='Offline AI-layer footgun lint: unpinned or known-vulnerable MCP packages, permission '
                    'bypasses, network/credential commands in hooks, scripts, skills or rules, hidden Unicode. '
                    'Zero network; nothing is uploaded. Not a security pass.',
        epilog='Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 error.')
    ap.add_argument('--scope', action='append', default=[], required=True)
    ap.add_argument('--exclude', action='append', default=[], help='exclude glob (repeatable); also reads .shotenignore')
    ap.add_argument('--profile', help='explicit .shoten/profile.yaml (default: <scope>/.shoten/profile.yaml)')
    ap.add_argument('--full-tree', action='store_true', help=FULL_TREE_HELP)
    ap.add_argument('--json', action='store_true', help='print findings as JSON')
    ap.add_argument('--fail-on', choices=('low', 'medium', 'high'), default='low',
                    help='lowest severity that makes the exit code 1 (default: low)')
    a = ap.parse_args(argv)
    try:
        from .lint import SEVERITY_ORDER, lint_bundle, render
        for root in a.scope:
            if not Path(root).expanduser().exists():
                ap.error('scope not found')
        scope = {}
        bundle = collect(a.scope, profile=a.profile, exclude=a.exclude, progress=False,
                         scope_mode='full-tree' if a.full_tree else 'ai-layer', scope_report=scope)
        report = lint_bundle(bundle, referenced=scope.get('referenced_files') or ())
        print(json.dumps(report, sort_keys=True, ensure_ascii=False) if a.json else render(report))
        floor = SEVERITY_ORDER[a.fail_on]
        return 1 if any(SEVERITY_ORDER[f['severity']] >= floor for f in report['findings']) else 0
    except BundleLimitError as e:
        print(str(e), file=sys.stderr)
        return 2
    except (OSError, ValueError, BundleError) as e:
        print(f'lint failed ({type(e).__name__})', file=sys.stderr)
        return 2


def diff_main(argv=None):
    ap = argparse.ArgumentParser(
        prog='shoten diff',
        description='Offline AI-layer drift between two saved bundles (bundle JSON or a scan '
                    'history folder containing bundle.json). Nothing is uploaded.',
        epilog='Exit codes: 0 no AI-layer drift, 1 drift detected, 2 error. '
               'Use as a CI re-review trigger.')
    ap.add_argument('old')
    ap.add_argument('new')
    ap.add_argument('--json', action='store_true', help='print the structured diff as JSON')
    a = ap.parse_args(argv)
    try:
        from .diff import diff_bundles, read_bundle, render
        report = diff_bundles(read_bundle(a.old), read_bundle(a.new))
        print(json.dumps(report, sort_keys=True, ensure_ascii=False) if a.json else render(report))
        return 1 if report['drift'] else 0
    except (OSError, ValueError, BundleError) as e:
        print(f'diff failed ({type(e).__name__})', file=sys.stderr)
        return 2


def mcp_main(argv=None):
    ap = argparse.ArgumentParser(
        prog='shotensec mcp-server',
        description='Local stdio MCP server (newline-delimited JSON-RPC 2.0). '
                    'Configure your coding agent to run this command.',
        epilog='Tools: shoten_privacy_preview, shoten_run_scan, shoten_write_profile, shoten_whoami.')
    ap.parse_args(argv)
    from .mcp_server import serve
    return serve()


def collect_main(argv=None):
    ap = argparse.ArgumentParser(
        description='Collect masked Shoten evidence (offline; no security rules).',
        epilog='Subcommands: login, whoami, logout, scan. Use --dry-run to preview the exact '
               'bundle bytes; add --out to save them for reuse. Uploads nothing.')
    ap.add_argument('--scope', action='append', default=[])
    ap.add_argument('--exclude', action='append', default=[], help='exclude glob (repeatable); also reads .shotenignore')
    ap.add_argument('--home', action='store_true')
    ap.add_argument('--system', action='store_true')
    ap.add_argument('--baseline')
    ap.add_argument('--tools-export')
    ap.add_argument('--catalog', help='local replacement discovery catalog')
    ap.add_argument('--profile', help='explicit .shoten/profile.yaml (default: <scope>/.shoten/profile.yaml)')
    ap.add_argument('--out', help='bundle JSON destination')
    ap.add_argument('--dry-run', action='store_true', help='print exact bundle bytes; optionally save with --out for scan --bundle')
    ap.add_argument('--full-tree', action='store_true', help=FULL_TREE_HELP)
    a = ap.parse_args(argv)
    if not (a.scope or a.home or a.system or a.tools_export):
        ap.error('choose --scope, --home, --system or --tools-export')
    if not a.dry_run and not a.out:
        ap.error('--out required unless --dry-run')
    try:
        for root in a.scope:
            if not Path(root).expanduser().exists():
                ap.error('scope not found')
        # Baselines are untrusted local inputs, and follow the same secret-file restriction.
        from .privacy import secret_file
        for name in (a.baseline, a.catalog):
            if name and (secret_file(Path(name)) or Path(name).is_symlink() or any(p.is_symlink() for p in Path(name).absolute().parents)):
                ap.error('refusing secret or symlink input')
        import os
        from .bundle import MAX_TEXT_BYTES
        def local_json(name):
            if not name:
                return None
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as f:
                text = f.read(MAX_TEXT_BYTES + 1)
            if len(text) > MAX_TEXT_BYTES:
                raise ValueError('input size limit')
            return json.loads(text)
        baseline, catalog = local_json(a.baseline), local_json(a.catalog)
        exclusions = list(a.exclude)
        if a.out:
            out = Path(a.out).expanduser()
            for root in a.scope:
                try:
                    rel = out.resolve().relative_to(Path(root).expanduser().resolve()).as_posix()
                except ValueError:
                    continue
                if tier1_kind(rel):
                    ap.error('bundle output cannot replace a protected agent surface')
                exclusions.append(rel)
        text = dumps(collect(a.scope, a.home, a.system, baseline, a.tools_export, catalog=catalog,
                             profile=a.profile, exclude=exclusions,
                             scope_mode='full-tree' if a.full_tree else 'ai-layer'))
        quota = None
        if a.dry_run:
            from . import cloud
            quota = cloud.Client().print_quota_best_effort()
            sys.stdout.write(text)
        if a.out:
            # Private, exclusive creation; a rerun never overwrites an unseen bundle.
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(text)
            # Exact byte equality verifies persistence without parsing and
            # validating two additional 64 MB object graphs. dumps() above
            # already validated the outgoing evidence contract.
            if out.read_bytes() != text.encode('utf-8'):
                raise ValueError('bundle write verification failed')
            print('Reuse without collection: ' + shlex.join([
                'shoten', 'scan', '--bundle', str(out), '--mode',
                ('free' if quota and type(quota.get('free_scans_remaining')) is int
                 and quota['free_scans_remaining'] > 0 else
                 'full' if quota and quota.get('plan') == 'full'
                 and type(quota.get('credits')) is int and quota['credits'] > 0
                 else '<check-live-quota>'), '--confirm-upload']),
                file=sys.stderr)
        return 0
    except BundleLimitError as e:
        # Local-only actionable diagnostics; nothing is uploaded.
        print(str(e), file=sys.stderr)
        return 2
    except (OSError, ValueError, BundleError) as e:
        # Exception messages may contain customer data.
        print(f'collection failed ({type(e).__name__})', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
