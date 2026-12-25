"""GitHub composite Action adapter. No repository imports, execution, or writes.

Run with --install in Actions; without it, use the shoten executable on PATH.
Only fixed labels and numeric counts enter GitHub's summary/output files.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import venv


ROOT = Path(__file__).resolve().parents[1]
SEVERITY = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}


def command(executable, hosted, floor):
    if hosted:
        return [executable, 'scan', '--scope', '.', '--mode', 'free',
                '--confirm-upload', '--json']
    return [executable, 'lint', '--scope', '.', '--fail-on', floor, '--json']


def lint_result(report, code, floor):
    if code not in (0, 1) or not isinstance(report, dict):
        raise ValueError('lint did not complete')
    rows = report['findings']
    if not isinstance(rows, list) or not isinstance(report.get('unreadable'), list):
        raise ValueError('invalid lint report')
    if report.get('uploaded') is not False:
        raise ValueError('unexpected lint upload state')
    if any(not isinstance(r, dict) or r.get('severity') not in SEVERITY for r in rows):
        raise ValueError('invalid lint finding')
    blocking = any(SEVERITY[r['severity']] >= SEVERITY[floor] for r in rows)
    if code != int(blocking):
        raise ValueError('lint exit status disagrees with findings')
    status = 'FAIL' if blocking else 'WARN' if rows or report['unreadable'] else 'PASS'
    return status, len(rows), int(blocking)


def scan_result(report, code, floor):
    if code != 0 or not isinstance(report, dict) or report.get('status') != 'completed':
        raise ValueError('hosted scan did not complete')
    data = report['findings']
    if not isinstance(data, dict):
        raise ValueError('missing hosted findings')
    # Prefer the server's published/curated rows over raw deterministic rows.
    rows = data.get('published_findings', data.get('findings'))
    if not isinstance(rows, list):
        raise ValueError('missing hosted finding rows')
    allowed = {'pass', 'fail', 'warn', 'review', 'skip', 'info', 'not_applicable'}
    if any(not isinstance(r, dict) or r.get('status') not in allowed for r in rows):
        raise ValueError('unknown hosted finding status')
    issues = [r for r in rows if r['status'] in {'fail', 'warn', 'review'}]
    if any(r.get('severity') not in SEVERITY for r in issues):
        raise ValueError('unknown hosted finding severity')
    blocking = any(SEVERITY[r['severity']] >= SEVERITY[floor] for r in issues)
    # Completion alone cannot establish 6/6 PASS. Require explicit evidence for
    # every layer, and withhold PASS on skips, reviews, or collection limitations.
    passed = {r.get('layer') for r in rows if r['status'] == 'pass'}
    complete = passed >= {f'L{i}' for i in range(1, 7)}
    limited = any(r['status'] in {'skip', 'not_applicable'} for r in rows)
    limited = limited or bool(data.get('collection_gaps')) or bool(data.get('limitations'))
    status = 'FAIL' if blocking else 'PASS' if complete and not issues and not limited else 'WARN'
    return status, len(issues), int(blocking)


def badge_markdown(hosted, status):
    if status == 'ERROR':
        return ''
    mode = 'checked' if hosted else 'lint'
    label = 'AI-layer checked' if hosted else 'AI-layer lint'
    suffix = '6/6 PASS' if hosted and status == 'PASS' else status
    # GitHub supplies the resolved action ref (including local refs); do not
    # accept arbitrary Markdown from either scan output or the repository.
    repo = os.environ.get('GITHUB_ACTION_REPOSITORY', 'shotensec/shotensec')
    ref = os.environ.get('GITHUB_ACTION_REF', 'main')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
        repo = 'shotensec/shotensec'
    if not re.fullmatch(r'[A-Za-z0-9_./-]+', ref) or '..' in ref:
        ref = 'main'
    return (f'![SHOTEN · {label} · {suffix}]'
            f'(https://raw.githubusercontent.com/{repo}/{ref}/badges/shoten-{mode}-{status.lower()}.svg)')


def emit(hosted, status, count):
    badge = badge_markdown(hosted, status)
    values = {'status': status, 'findings_count': str(count), 'badge_markdown': badge}
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.writelines(f'{key}={value}\n' for key, value in values.items())
    label = 'Hosted six-layer assessment (free)' if hosted else 'Offline AI-layer lint'
    note = ('Masked repository evidence uploaded by explicit api-key opt-in. '
            '6/6 PASS requires explicit passing evidence for all six layers; incomplete evidence is WARN.'
            if hosted else 'Nothing uploaded. A clean lint is not a six-layer assessment or security certification.')
    summary = (f'## SHOTEN · {label}\n\n'
               f'| Status | Findings | Fail on |\n| :--- | ---: | :--- |\n'
               f'| **{status}** | {count} | {os.environ.get("SHOTEN_ACTION_FAIL_ON", "low")} |\n\n'
               f'{note}\n\n')
    if status == 'ERROR':
        summary += 'Check could not complete. Findings count is unknown; no passing badge was emitted.\n'
    else:
        summary += f'{badge}\n\nBadge is a static snapshot; see this workflow run for current results.\n'
    target = os.environ.get('GITHUB_STEP_SUMMARY')
    if target:
        with open(target, 'a', encoding='utf-8') as stream:
            stream.write(summary)
    print(f'SHOTEN: {status}; findings={count}')


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    floor = os.environ.get('SHOTEN_ACTION_FAIL_ON', 'low')
    key = os.environ.get('SHOTEN_ACTION_API_KEY', '')
    hosted = bool(key)
    status, count, exit_code = 'ERROR', 'unknown', 2
    try:
        if floor not in ('low', 'medium', 'high'):
            raise ValueError('invalid fail-on input')
        executable = 'shoten'
        env = os.environ.copy()
        # Ambient credentials do not silently opt the default path into uploads.
        env.pop('SHOTEN_API_KEY', None)
        if hosted:
            env['SHOTEN_API_KEY'] = key
        # Isolate installation from adopter dependencies and leave their tree alone.
        with tempfile.TemporaryDirectory(prefix='shoten-action-') as scratch:
            if '--install' in argv:
                version = os.environ.get('SHOTEN_ACTION_VERSION', '0.2.11')
                if not re.fullmatch(r'\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?', version):
                    raise ValueError('version must be a release number')
                venv.EnvBuilder(with_pip=True).create(scratch)
                python = str(Path(scratch) / 'bin' / 'python')
                # Disable ambient indexes/options and never interpret input as shell code.
                install_env = {k: v for k, v in env.items()
                               if not k.startswith(('PIP_', 'PYTHON'))}
                subprocess.run([python, '-I', '-m', 'pip', '--isolated', 'install',
                                '--disable-pip-version-check', '--index-url', 'https://pypi.org/simple',
                                f'shotensec=={version}'], env=install_env, check=True,
                               capture_output=True, timeout=300)
                executable = str(Path(scratch) / 'bin' / 'shoten')
            result = subprocess.run(command(executable, hosted, floor), env=env,
                                    capture_output=True, text=True, timeout=900)
            report = json.loads(result.stdout)
            interpret = scan_result if hosted else lint_result
            status, count, exit_code = interpret(report, result.returncode, floor)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        # Neither raw stdout/stderr nor exception text is safe for CI summaries:
        # these may contain repository text, tokens, paths, or workflow commands.
        print('Shoten check could not complete; verify inputs, package access, and CLI compatibility.',
              file=sys.stderr)
    # Ensure untrusted invalid input cannot enter the summary table.
    if floor not in ('low', 'medium', 'high'):
        os.environ['SHOTEN_ACTION_FAIL_ON'] = 'invalid'
    emit(hosted, status, count)
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
