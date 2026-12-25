"""Deterministic local Action contracts and real offline CLI integration.

No hosted requests, paid inference, package downloads, or GitHub writes.
"""
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('shoten_github_action', ROOT / 'scripts/github_action.py')
action = importlib.util.module_from_spec(spec)
spec.loader.exec_module(action)


def metadata():
    return yaml.safe_load((ROOT / 'action.yml').read_text())


def test_composite_action_contract():
    data = metadata()
    assert data['name'] and data['description']
    assert set(data['inputs']) == {'version', 'fail-on', 'api-key'}
    assert {k: v['default'] for k, v in data['inputs'].items()} == {
        'version': '0.2.11', 'fail-on': 'low', 'api-key': ''}
    assert all(v['required'] is False and v['description'] for v in data['inputs'].values())
    assert set(data['outputs']) == {'status', 'findings_count', 'badge_markdown'}
    for key, value in data['outputs'].items():
        assert value['value'] == '${{ steps.check.outputs.' + key + ' }}'
    assert data['runs']['using'] == 'composite'
    setup, check = data['runs']['steps']
    assert setup['uses'] == 'actions/setup-python@v6'
    assert setup['with']['python-version'] == '3.12'
    assert check['id'] == 'check' and check['shell'] == 'bash'
    assert check['run'] == 'python "$GITHUB_ACTION_PATH/scripts/github_action.py" --install'
    assert check['env'] == {
        'SHOTEN_ACTION_VERSION': '${{ inputs.version }}',
        'SHOTEN_ACTION_FAIL_ON': '${{ inputs.fail-on }}',
        'SHOTEN_ACTION_API_KEY': '${{ inputs.api-key }}'}
    assert '${{' not in check['run']  # inputs never interpolated into shell source


def test_five_line_readme_workflow():
    document = (ROOT / 'BADGE-AND-ACTION.md').read_text()
    snippet = re.search(r'```yaml\n(.*?)\n```', document, re.S)[1]
    assert len(snippet.splitlines()) == 5
    # BaseLoader preserves YAML 1.2's "on" key rather than YAML 1.1's bool conversion.
    workflow = yaml.load(snippet, Loader=yaml.BaseLoader)
    assert workflow['on'] == ['push', 'pull_request']
    job = workflow['jobs']['shoten']
    assert job['runs-on'] == 'ubuntu-latest'
    assert job['steps'] == [{'uses': 'actions/checkout@v6'}, {'uses': 'shotensec/shotensec@main'}]


@pytest.fixture
def runner_env(tmp_path):
    repo = tmp_path / 'fixture-repo'
    repo.mkdir()
    (repo / 'README.md').write_text('# Clean fixture\n')
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    # Exercise the actual CLI entry point using this checkout, without installing
    # a package or reading any real operator repository/configuration.
    launcher = bin_dir / 'shoten'
    launcher.write_text(f'#!{sys.executable}\nfrom shotensec.__main__ import main\nraise SystemExit(main())\n')
    launcher.chmod(0o755)
    home = tmp_path / 'home'
    home.mkdir()
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('SHOTEN', 'GITHUB_', 'PYTHON', 'XDG_'))}
    env.update(PATH=f'{bin_dir}{os.pathsep}{os.environ["PATH"]}',
               PYTHONPATH=str(ROOT), HOME=str(home),
               GITHUB_OUTPUT=str(tmp_path / 'output'),
               GITHUB_STEP_SUMMARY=str(tmp_path / 'summary'),
               GITHUB_ACTION_REPOSITORY='shotensec/shotensec', GITHUB_ACTION_REF='main')
    return repo, env


@pytest.mark.parametrize('footgun,expected,code,count', [
    (False, 'PASS', 0, '0'), (True, 'FAIL', 1, '1')])
def test_real_cli_and_action_core(runner_env, footgun, expected, code, count):
    repo, env = runner_env
    if footgun:
        (repo / '.claude').mkdir()
        (repo / '.claude/settings.json').write_text(json.dumps({
            'permissions': {'defaultMode': 'bypassPermissions'}}))
    # The exact core command used by the Action, against both fixtures.
    lint = subprocess.run(action.command('shoten', False, 'low'), cwd=repo, env=env,
                          capture_output=True, text=True, timeout=30)
    assert lint.returncode == code, lint.stderr
    assert len(json.loads(lint.stdout)['findings']) == int(count)
    wrapped = subprocess.run([sys.executable, str(ROOT / 'scripts/github_action.py')],
                             cwd=repo, env=env, capture_output=True, text=True, timeout=30)
    assert wrapped.returncode == code, wrapped.stderr
    outputs = dict(line.split('=', 1) for line in Path(env['GITHUB_OUTPUT']).read_text().splitlines())
    assert outputs['status'] == expected
    assert outputs['findings_count'] == count
    assert f'shoten-lint-{expected.lower()}.svg' in outputs['badge_markdown']
    summary = Path(env['GITHUB_STEP_SUMMARY']).read_text()
    assert f'**{expected}**' in summary and 'Nothing uploaded' in summary
    assert '6/6 PASS' not in summary
    assert sorted(p.name for p in repo.iterdir()) == (['.claude', 'README.md'] if footgun else ['README.md'])


def lint_report(rows=(), unreadable=()):
    return {'uploaded': False, 'findings': list(rows), 'unreadable': list(unreadable)}


def test_lint_threshold_and_unreadable_are_warn():
    assert action.lint_result(lint_report([{'severity': 'low'}]), 0, 'high') == ('WARN', 1, 0)
    assert action.lint_result(lint_report(unreadable=['blocked']), 0, 'low') == ('WARN', 0, 0)


@pytest.mark.parametrize('report,code', [
    ({}, 0), (lint_report(), 1), (lint_report(), 2),
    (lint_report([{'severity': 'unknown'}]), 0),
    ({'uploaded': True, 'findings': [], 'unreadable': []}, 0),
    ({'uploaded': False, 'findings': []}, 0),
    (lint_report([{'severity': 'high'}]), 0)])
def test_malformed_lint_never_passes(report, code):
    with pytest.raises((ValueError, KeyError)):
        action.lint_result(report, code, 'low')


def full_report(rows):
    return {'status': 'completed', 'findings': {'findings': rows}}


def layer_passes():
    return [{'layer': f'L{i}', 'status': 'pass'} for i in range(1, 7)]


def test_hosted_command_is_explicit_free_upload():
    assert action.command('shoten', True, 'high') == [
        'shoten', 'scan', '--scope', '.', '--mode', 'free', '--confirm-upload', '--json']


def test_completed_scan_requires_six_explicit_layer_passes():
    assert action.scan_result(full_report([]), 0, 'low') == ('WARN', 0, 0)
    assert action.scan_result(full_report(layer_passes()[:-1]), 0, 'low') == ('WARN', 0, 0)
    assert action.scan_result(full_report(layer_passes()), 0, 'low') == ('PASS', 0, 0)
    report = full_report(layer_passes())
    report['findings']['limitations'] = ['not checked']
    assert action.scan_result(report, 0, 'low') == ('WARN', 0, 0)


@pytest.mark.parametrize('state', ['fail', 'warn', 'review'])
def test_hosted_threshold_not_cli_completion_gates_findings(state):
    report = full_report([{'status': state, 'severity': 'medium'}])
    assert action.scan_result(report, 0, 'low') == ('FAIL', 1, 1)
    assert action.scan_result(report, 0, 'high') == ('WARN', 1, 0)


def test_hosted_uses_published_findings():
    report = full_report([{'status': 'fail', 'severity': 'high'}])
    report['findings']['published_findings'] = layer_passes()
    assert action.scan_result(report, 0, 'low') == ('PASS', 0, 0)


@pytest.mark.parametrize('report,code', [
    ({'status': 'failed'}, 3), ({'status': 'completed'}, 0),
    (full_report([{'status': 'unexpected'}]), 0),
    (full_report([{'status': 'fail', 'severity': 'unknown'}]), 0),
    (full_report([]), 2)])
def test_invalid_hosted_report_never_passes(report, code):
    with pytest.raises((KeyError, ValueError)):
        action.scan_result(report, code, 'low')


@pytest.mark.parametrize('failure', ['invalid-json', 'error-exit', 'missing-cli', 'invalid-input', 'timeout'])
def test_errors_emit_summary_and_no_badge(tmp_path, monkeypatch, failure):
    monkeypatch.setenv('GITHUB_OUTPUT', str(tmp_path / 'output'))
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(tmp_path / 'summary'))
    monkeypatch.setenv('SHOTEN_ACTION_API_KEY', '')
    monkeypatch.setenv('SHOTEN_ACTION_FAIL_ON', 'low' if failure != 'invalid-input' else 'low\n::oops::')

    def run(*args, **kwargs):
        if failure == 'missing-cli':
            raise FileNotFoundError('secret-not-for-logs')
        if failure == 'timeout':
            raise subprocess.TimeoutExpired('shoten', 900)
        return subprocess.CompletedProcess(args, 2 if failure == 'error-exit' else 0,
                                           stdout='bad-json' if failure == 'invalid-json' else
                                           json.dumps(lint_report()), stderr='secret-not-for-logs')
    monkeypatch.setattr(action.subprocess, 'run', run)
    assert action.main([]) == 2
    assert (tmp_path / 'output').read_text() == 'status=ERROR\nfindings_count=unknown\nbadge_markdown=\n'
    summary = (tmp_path / 'summary').read_text()
    assert '**ERROR**' in summary and 'secret-not-for-logs' not in summary
    assert '::oops::' not in summary


def test_opt_in_and_ambient_key_isolation(tmp_path, monkeypatch):
    monkeypatch.setenv('GITHUB_OUTPUT', str(tmp_path / 'output'))
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(tmp_path / 'summary'))
    monkeypatch.setenv('SHOTEN_ACTION_FAIL_ON', 'low')
    monkeypatch.setenv('SHOTEN_API_KEY', 'ambient-must-not-be-used')
    monkeypatch.setenv('SHOTEN_ACTION_API_KEY', '')

    def offline(cmd, **kwargs):
        assert cmd == action.command('shoten', False, 'low')
        assert 'SHOTEN_API_KEY' not in kwargs['env']
        return subprocess.CompletedProcess(cmd, 0, json.dumps(lint_report()), '')
    monkeypatch.setattr(action.subprocess, 'run', offline)
    assert action.main([]) == 0
    monkeypatch.setenv('SHOTEN_ACTION_API_KEY', 'synthetic-key-for-mock-only')

    def hosted(cmd, **kwargs):
        assert cmd == action.command('shoten', True, 'low')
        assert kwargs['env']['SHOTEN_API_KEY'] == 'synthetic-key-for-mock-only'
        return subprocess.CompletedProcess(cmd, 0, json.dumps(full_report(layer_passes())), '')
    monkeypatch.setattr(action.subprocess, 'run', hosted)
    assert action.main([]) == 0
    assert 'shoten-checked-pass.svg' in (tmp_path / 'output').read_text()


def test_install_command_isolated_and_version_validated(tmp_path, monkeypatch):
    monkeypatch.setenv('SHOTEN_ACTION_API_KEY', '')
    monkeypatch.setenv('SHOTEN_ACTION_FAIL_ON', 'low')
    monkeypatch.setenv('SHOTEN_ACTION_VERSION', '0.2.11')
    monkeypatch.setenv('PIP_EXTRA_INDEX_URL', 'https://unused.invalid')
    monkeypatch.setenv('GITHUB_OUTPUT', str(tmp_path / 'output'))
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(tmp_path / 'summary'))
    monkeypatch.setattr(action.venv.EnvBuilder, 'create', lambda *args: None)
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if 'pip' in cmd:
            assert '--isolated' in cmd and '--index-url' in cmd
            assert cmd[-1] == 'shotensec==0.2.11'
            assert 'PIP_EXTRA_INDEX_URL' not in kwargs['env']
            return subprocess.CompletedProcess(cmd, 0, '', '')
        return subprocess.CompletedProcess(cmd, 0, json.dumps(lint_report()), '')
    monkeypatch.setattr(action.subprocess, 'run', run)
    assert action.main(['--install']) == 0 and len(calls) == 2
    monkeypatch.setenv('SHOTEN_ACTION_VERSION', '0.2.11; echo bad')
    assert action.main(['--install']) == 2 and len(calls) == 2


@pytest.mark.parametrize('path', sorted((ROOT / 'badges').glob('*.svg')), ids=lambda p: p.name)
def test_self_contained_accessible_svg(path):
    raw = path.read_text()
    svg = ET.fromstring(raw)
    assert svg.tag == '{http://www.w3.org/2000/svg}svg'
    box = [float(x) for x in svg.attrib['viewBox'].split()]
    assert box[:2] == [0, 0] and box[2] > 300 and box[3] == 40
    assert svg.attrib['role'] == 'img' and svg.attrib['aria-labelledby'] == 'title desc'
    assert 'JetBrains Mono' in raw and 'monospace' in raw
    assert '<!DOCTYPE' not in raw and '<!ENTITY' not in raw
    title = svg.find('{http://www.w3.org/2000/svg}title').text
    assert ('6/6 PASS' in title) == (path.name == 'shoten-checked-pass.svg')
    ns = {'svg': 'http://www.w3.org/2000/svg'}
    assert svg.find('svg:rect', ns).attrib['fill'] == '#09090B'
    crest = svg.find("svg:g[@id='shoten-crest']", ns)
    assert crest is not None and len(crest) == 2  # no seams, inner ring, or chevron
    outer, core = crest
    assert all(p.tag == '{http://www.w3.org/2000/svg}polygon' for p in crest)
    assert outer.attrib['fill'] == 'none' and outer.attrib['stroke'] == '#EDEAE3'
    assert float(outer.attrib['stroke-width']) == pytest.approx(1.8)
    assert outer.attrib['stroke-linejoin'] == 'round'
    assert core.attrib['fill'] == '#D23C2A' and core.attrib['stroke'] == 'none'
    for polygon, radius in ((outer, 13), (core, 13 * .35)):
        vertices = [tuple(map(float, pair.split(','))) for pair in polygon.attrib['points'].split()]
        assert len(vertices) == 6
        assert vertices[0] == pytest.approx((26, 20 - radius))  # pointy top
        assert vertices[3] == pytest.approx((26, 20 + radius))
        assert tuple(sum(p[n] for p in vertices) / 6 for n in (0, 1)) == pytest.approx((26, 20))
        for n, (x, y) in enumerate(vertices):
            assert math.hypot(x - 26, y - 20) == pytest.approx(radius)
            following = vertices[(n + 1) % 6]
            assert math.hypot(x - following[0], y - following[1]) == pytest.approx(radius)
    lettering = svg.find("svg:g[@font-family]", ns)
    assert lettering[0].attrib['fill'] == '#EDEAE3'
    for element in svg.iter():
        assert element.tag.rsplit('}', 1)[-1] not in {'script', 'image', 'foreignObject', 'use', 'style'}
        for key, value in element.attrib.items():
            assert key.rsplit('}', 1)[-1] not in {'href', 'src'}
            assert not key.lower().startswith('on')
            assert 'url(' not in value.lower() and '@import' not in value.lower()


def test_all_badge_variants_exist_and_outputs_resolve(monkeypatch):
    monkeypatch.setenv('GITHUB_ACTION_REPOSITORY', 'shotensec/shotensec')
    monkeypatch.setenv('GITHUB_ACTION_REF', 'main')
    for hosted in (False, True):
        for status in ('PASS', 'WARN', 'FAIL'):
            markdown = action.badge_markdown(hosted, status)
            name = markdown.rsplit('/', 1)[-1].rstrip(')')
            assert (ROOT / 'badges' / name).is_file()
    assert len(list((ROOT / 'badges').glob('*.svg'))) == 6


def test_badge_text_contrast():
    def luminance(color):
        values = [int(color[n:n + 2], 16) / 255 for n in (1, 3, 5)]
        linear = [v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4 for v in values]
        return sum(a * b for a, b in zip(linear, (.2126, .7152, .0722)))
    for text in ('#EDEAE3', '#b7bec6', '#9ce8bd', '#ffda87', '#ff9a91'):
        assert (luminance(text) + .05) / (luminance('#09090B') + .05) >= 4.5
