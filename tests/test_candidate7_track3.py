"""Candidate 7 Track 3: synthetic estates, local Git, fake HTTP only."""
import io
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shotensec import cloud
from shotensec.__main__ import cloud_main, collect_main, main
from shotensec.bundle import BundleError, BundleLimitError, dumps, loads, validate
from shotensec.collect import collect, collection_tier


def synthetic_jwt(payload):
    def encode(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=')
    return encode({'alg': 'HS256', 'typ': 'JWT'}) + '.' + encode(payload) + '.' + 'S' * 43


def test_secret_fingerprint_is_stable_across_files_without_leakage(tmp_path):
    secret = 'sk-ant-' + 'Ab9z' * 10
    for name in ('first.py', 'second.py'):
        write(tmp_path / name, 'token = "' + secret + '"\n')
    out = loads(dumps(collect([tmp_path], progress=False)))
    credentials = [c for f in out['files'] for c in f['credentials']]
    expected = hashlib.sha256(b'shoten-cred-v1:' + secret.encode('utf-8')).hexdigest()
    assert len(credentials) == 2
    assert len({c['fingerprint'] for c in credentials}) == 1
    assert all(c['fingerprint'] != expected and len(c['fingerprint']) == 32 for c in credentials)
    serialized = dumps(out)
    assert secret not in serialized
    assert secret[7:] not in serialized
    assert 'sk-ant-' not in serialized
    assert all('role' not in c for c in credentials)
    assert out['schema_version'] == 1


@pytest.mark.parametrize('role', ['service_role', 'anon'])
def test_jwt_exports_only_safe_role_and_fingerprint(tmp_path, role):
    payload = {'role': role, 'iss': 'supabase', 'email': 'private-person@example.invalid',
               'sub': 'private-customer-identifier'}
    token = synthetic_jwt(payload)
    write(tmp_path / 'config.py', 'token = "' + token + '"\n')
    out = loads(dumps(collect([tmp_path], progress=False)))
    credentials = [c for f in out['files'] for c in f['credentials']]
    assert len(credentials) == 1
    assert credentials[0] == dict(line=1, label='jwt', role=role,
                                 fingerprint=credentials[0]['fingerprint'])
    assert len(credentials[0]['fingerprint']) == 32
    assert credentials[0]['fingerprint'] != hashlib.sha256(b'shoten-cred-v1:' + token.encode()).hexdigest()
    serialized = dumps(out)
    assert all(piece not in serialized for piece in token.split('.'))
    assert all(payload[k] not in serialized for k in ('email', 'sub'))


@pytest.mark.parametrize('payload', [
    {'role': 'private-person@example.invalid'}, {'role': 'admin'}, {'role': 'x' * 33},
    {'role': ['anon']}, {'role': None}, {'role': 1}, {'iss': 'supabase'},
])
def test_other_jwt_claims_are_withheld(payload):
    from shotensec.privacy import Redactor
    token = synthetic_jwt(payload)
    text, credentials = Redactor().text(token)
    assert text == '[MASKED:literal]'
    assert len(credentials) == 1
    assert set(credentials[0]) == {'line', 'label', 'fingerprint'}


def test_malformed_and_oversized_jwt_payloads_are_withheld():
    from shotensec.privacy import Redactor
    for payload in ('eyJ' + 'x' * 20, 'eyJ' + 'x' * 16384):
        token = 'eyJ' + 'x' * 20 + '.' + payload + '.' + 'S' * 43
        text, credentials = Redactor().text(token)
        assert text == '[MASKED:literal]'
        assert len(credentials) == 1
        assert 'role' not in credentials[0]


@pytest.mark.parametrize('metadata', [
    {}, {'fingerprint': 'a' * 16}, {'fingerprint': 'A' * 64}, {'role': 'anon'},
    {'fingerprint': 'b' * 32, 'role': 'service_role'},
])
def test_schema_v1_accepts_optional_credential_metadata(tmp_path, metadata):
    write(tmp_path / 'config.py')
    out = collect([tmp_path], progress=False)
    out['files'][0]['credentials'] = [dict(line=1, label='jwt', **metadata)]
    assert loads(dumps(out)) == out


@pytest.mark.parametrize('metadata', [
    {'fingerprint': 'a' * 12}, {'fingerprint': 'a' * 65}, {'fingerprint': 'z' * 64},
    {'fingerprint': 123}, {'fingerprint': None}, {'role': 'admin'},
    {'role': ['anon']}, {'role': None}, {'jwt_role': 'anon'}, {'raw': 'withheld'},
])
def test_schema_v1_rejects_unsafe_credential_metadata(tmp_path, metadata):
    write(tmp_path / 'config.py')
    out = collect([tmp_path], progress=False)
    out['files'][0]['credentials'] = [dict(line=1, label='jwt', **metadata)]
    with pytest.raises(BundleError):
        validate(out)


def test_role_is_only_valid_for_jwt_credentials(tmp_path):
    write(tmp_path / 'config.py')
    out = collect([tmp_path], progress=False)
    out['files'][0]['credentials'] = [dict(line=1, label='openai', role='anon')]
    with pytest.raises(BundleError):
        validate(out)


def write(path, text='print(1)\n'):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def git(root, *args):
    return subprocess.run(['git', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null',
                           '-C', str(root), *args], check=True, capture_output=True)


def init(root):
    root.mkdir(exist_ok=True)
    git(root, 'init')
    git(root, 'config', 'user.email', 'synthetic@example.test')
    git(root, 'config', 'user.name', 'Synthetic')


def records(root):
    return {f['path']: f for f in collect([root], progress=False)['files']}


def test_local_git_tracking_origin_snapshot_nested_repo_and_credentials(tmp_path):
    init(tmp_path)
    pushed = write(tmp_path / 'pushed.py')
    local = write(tmp_path / 'local.py')
    secret = write(tmp_path / '.aoa-secrets' / 'token.json', 'never-read-secret')
    git(tmp_path, 'add', str(pushed), str(secret))
    git(tmp_path, 'commit', '-m', 'fixture')
    git(tmp_path, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    git(tmp_path, 'symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main')
    git(tmp_path, 'add', str(local))
    untracked = write(tmp_path / 'untracked.py')
    git(tmp_path, 'remote', 'add', 'origin', 'https://user:do-not-store-this@example.invalid/repo')
    nested = tmp_path / 'nested'
    init(nested)
    inner = write(nested / 'inner.py')
    git(nested, 'add', str(inner))
    out = collect([tmp_path], progress=False)
    fs = {f['path']: f for f in out['files']}
    assert fs[str(pushed)]['git_tracked'] is True
    assert fs[str(pushed)]['git_in_origin'] is True
    assert fs[str(local)]['git_tracked'] is True
    assert fs[str(local)]['git_in_origin'] is False
    assert fs[str(untracked)]['git_tracked'] is False
    assert fs[str(untracked)]['git_in_origin'] is False
    assert fs[str(inner)]['git_tracked'] is True
    assert 'git_in_origin' not in fs[str(inner)]  # missing ref is unknown, not false
    assert fs[str(secret.parent)]['git_in_origin'] is True
    assert fs[str(secret)]['status'] == 'secret'
    assert fs[str(secret)]['text'] == ''
    assert fs[str(secret)]['git_in_origin'] is True
    wire = dumps(out)
    assert 'do-not-store-this' not in wire and 'example.invalid' not in wire
    assert 'never-read-secret' not in wire
    assert loads(wire) == out


def test_git_queries_are_local_and_override_hostile_environment(tmp_path, monkeypatch):
    init(tmp_path)
    write(tmp_path / 'app.py')
    monkeypatch.setenv('GIT_CONFIG_COUNT', '1')
    monkeypatch.setenv('GIT_CONFIG_KEY_0', 'core.fsmonitor')
    monkeypatch.setenv('GIT_CONFIG_VALUE_0', 'touch /tmp/should-never-run')
    from shotensec import collect as module
    run = module.subprocess.run
    with mock.patch.object(module.subprocess, 'run', wraps=run) as query:
        collect([tmp_path], progress=False)
    calls = [c for c in query.call_args_list if c.args[0][0] == 'git']
    assert len(calls) == 2
    for call in calls:
        argv = call.args[0]
        assert argv[1:5] == ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null']
        assert not any(x in argv for x in ('fetch', 'push', 'remote', 'pull'))
        assert 'GIT_CONFIG_COUNT' not in call.kwargs['env']
        assert call.kwargs['env']['GIT_NO_LAZY_FETCH'] == '1'


def test_non_git_and_missing_git_are_unknown(tmp_path):
    app = write(tmp_path / 'app.py')
    assert 'git_tracked' not in records(tmp_path)[str(app)]
    init(tmp_path)
    with mock.patch('shotensec.collect.subprocess.run', side_effect=FileNotFoundError):
        assert 'git_tracked' not in records(tmp_path)[str(app)]


def test_schema_v1_optional_metadata_strict_booleans(tmp_path):
    write(tmp_path / 'app.py')
    out = collect([tmp_path], progress=False)
    assert validate(out)['schema_version'] == 1
    f = out['files'][0]
    f.update(git_tracked=True, git_in_origin=False)
    assert loads(dumps(out)) == out
    for invalid in (1, 'true', None, []):
        f['git_tracked'] = invalid
        with pytest.raises(BundleError):
            validate(out)


@pytest.mark.parametrize('name', ['AGENTS.md', 'a/hooks/check', '.github/workflows/test.yml',
                                  'launch.sh', 'my_director.py', 'agent_runner.py', 'ceo.py',
                                  '.env.production', '.aoa-secrets', 'key.pem', 'git-credentials',
                                  'ssh-mcp-hosts.json', 'prompt.jinja', 'task.prompt'])
def test_protected_tier(name):
    assert collection_tier(name) == 1


def test_priority_packing_trims_bulk_before_reading_and_retains_source(tmp_path):
    bulk = write(tmp_path / 'a-docs' / 'huge.md', 'bulk\n' * 10_000)
    source = write(tmp_path / 'z-src' / 'app.py', 'x = 1\n' * 500)
    agent = write(tmp_path / 'reports' / 'AGENTS.md', '# agent\n')
    secret = write(tmp_path / '.env', 'SECRET=never-read')
    from shotensec.privacy import Redactor
    original = Redactor.text
    seen = []
    def text(self, value):
        seen.append(value)
        return original(self, value)
    with mock.patch.object(Redactor, 'text', text):
        out = collect([tmp_path], max_bundle_bytes=8_000, progress=False)
    fs = {f['path']: f for f in out['files']}
    assert str(bulk) not in fs
    assert fs[str(source)]['status'] == 'read'
    assert fs[str(agent)]['status'] == 'read'
    assert fs[str(secret)]['status'] == 'secret'
    assert not any('bulk\nbulk' in value for value in seen)
    assert any('Tier 3 trimmed' in n and 'a-docs/' in n for n in out['collection'])
    assert len(dumps(out).encode()) <= 8_000


def test_json_escaping_and_envelope_are_in_budget(tmp_path):
    write(tmp_path / 'AGENTS.md', '# protected')
    for i in range(20):
        write(tmp_path / 'reports' / f'{i}.txt', '\u2603' * 100)
    out = collect([tmp_path], max_bundle_bytes=4_000, progress=False)
    assert len(dumps(out).encode()) <= 4_000
    assert any('Tier 3 trimmed' in note for note in out['collection'])
    assert any(f['path'].endswith('AGENTS.md') for f in out['files'])


def test_protected_overflow_still_fails(tmp_path):
    write(tmp_path / 'AGENTS.md', 'x' * 3_000)
    write(tmp_path / 'src' / 'app.py', 'x' * 3_000)
    with pytest.raises(BundleLimitError):
        collect([tmp_path], max_bundle_bytes=5_000, progress=False)


@pytest.mark.parametrize('remaining', [0, 1])
def test_status_quota_summary_and_json(tmp_path, capsys, remaining):
    info = dict(email='user@example.test', plan='full', free_scans_remaining=remaining, credits=2)
    def transport(*args, **kwargs):
        return 200, dict(info)
    env = {'SHOTEN_API_KEY': 'shoten_sk_fixture'}
    assert cloud_main('status', [], env=env, transport=transport) == 0
    text = capsys.readouterr().out
    assert f'Free scans remaining: {remaining}' in text
    assert 'Paid credits: 2 (1 credit per full scan)' in text
    assert ('Free scan already used' in text) == (remaining == 0)
    assert cloud_main('whoami', ['--json'], env=env, transport=transport) == 0
    assert json.loads(capsys.readouterr().out)['free_scans_remaining'] == remaining


def test_login_prints_live_quota(tmp_path):
    out = io.StringIO()
    payload = dict(access_token='shoten_at_fixture', refresh_token='refresh', expires_in=3600,
                   account_id='id', email='user@example.test')
    def transport(method, url, *args, **kwargs):
        if url.endswith('/start'):
            return 200, dict(device_code='device', verification_uri='https://example.test', user_code='CODE',
                             verification_uri_complete='https://example.test?code=CODE')
        if url.endswith('/poll'):
            return 200, payload
        return 200, dict(email='user@example.test', plan='full', free_scans_remaining=0, credits=3)
    client = cloud.Client(env={'SHOTENSEC_CONFIG_DIR': str(tmp_path / 'cfg')}, transport=transport,
                          sleep=lambda _: None, out=out)
    client.login()
    assert 'Free scans remaining: 0' in out.getvalue()
    assert 'Free scan already used (use --mode full, 1 credit)' in out.getvalue()
    assert 'Paid credits: 3' in out.getvalue()


@pytest.mark.parametrize('failure', [False, True])
def test_dry_run_quota_is_short_best_effort_stderr_only(tmp_path, monkeypatch, capsys, failure):
    write(tmp_path / 'app.py')
    env = {'SHOTEN_API_KEY': 'shoten_sk_fixture', 'SHOTENSEC_CONFIG_DIR': str(tmp_path / 'cfg')}
    seen = []
    def transport(*args, **kwargs):
        seen.append(kwargs)
        if failure:
            return 429, {'error': 'busy'}
        return 200, dict(email='user@example.test', plan='full', free_scans_remaining=0, credits=2)
    monkeypatch.setattr(cloud, 'urllib_transport', transport)
    with mock.patch.dict(os.environ, env, clear=True):
        assert collect_main(['--scope', str(tmp_path), '--dry-run']) == 0
    stdout, stderr = capsys.readouterr()
    assert loads(stdout)['schema_version'] == 1
    assert 'quota unavailable' not in stderr and 'Free scan already used' not in stderr
    assert seen == []


def test_offline_dry_run_never_calls_http_without_valid_token(tmp_path, monkeypatch):
    write(tmp_path / 'app.py')
    client = cloud.Client(env={'SHOTENSEC_CONFIG_DIR': str(tmp_path / 'cfg')})
    with mock.patch.object(client, 'call', side_effect=AssertionError('network')):
        assert client.print_quota_best_effort() is None
    cloud.save_credentials(dict(access_token='expired', access_expires_at=0), client.env)
    with mock.patch.object(client, 'call', side_effect=AssertionError('refresh forbidden')):
        assert client.print_quota_best_effort() is None


def test_scan_default_history_outside_tree_and_repeated_runs(tmp_path, capsys):
    repo = tmp_path / 'repo'
    write(repo / 'AGENTS.md')
    before = sorted(p.relative_to(repo) for p in repo.rglob('*'))
    env = {'XDG_CACHE_HOME': str(tmp_path / 'cache')}
    client = mock.Mock()
    client.upload_scan.return_value = dict(id='scan', status='completed', report='# safe')
    with mock.patch('shotensec.cloud.Client', return_value=client):
        for _ in range(2):
            assert cloud_main('scan', ['--scope', str(repo), '--confirm-upload'], env=env) == 0
    assert sorted(p.relative_to(repo) for p in repo.rglob('*')) == before
    history = list((tmp_path / 'cache' / 'shoten' / 'history').iterdir())
    assert len(history) == 2
    for run in history:
        assert loads((run / 'bundle.json').read_text())['schema_version'] == 1
        assert json.loads((run / 'scan.json').read_text())['status'] == 'completed'
        assert run.stat().st_mode & 0o777 == 0o700
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in run.iterdir())


def test_tools_export_remains_protected_when_bulk_uses_budget(tmp_path):
    root = tmp_path / 'repo'
    write(root / 'bulk.md', 'x' * 6_000)
    export = write(tmp_path / 'reports' / 'tools.json', '{"server": {"tools": {}}}')
    out = collect([root], tools_export=str(export), max_bundle_bytes=3_000, progress=False)
    assert out['inputs']['tools_path'] == str(export)
    assert any(f['path'] == str(export) for f in out['files'])
    assert len(dumps(out).encode()) <= 3_000


def test_saved_bundle_and_mcp_scans_leave_tree_clean(tmp_path, monkeypatch):
    from shotensec.mcp_server import tool_run_scan, tool_whoami
    repo = tmp_path / 'repo'
    write(repo / 'AGENTS.md')
    saved = write(tmp_path / 'input.json', dumps(collect([repo], progress=False)))
    cache = tmp_path / 'cache'
    monkeypatch.setenv('XDG_CACHE_HOME', str(cache))
    client = mock.Mock()
    client.upload_scan.return_value = dict(id='scan', status='completed')
    client.whoami.return_value = dict(email='user@example.test', plan='full', credits=2,
                                      free_scans_remaining=0, access_token='never-return')
    with mock.patch('shotensec.cloud.Client', return_value=client):
        assert cloud_main('scan', ['--bundle', str(saved), '--confirm-upload'],
                          env={'XDG_CACHE_HOME': str(cache)}) == 0
        result = tool_run_scan(dict(scope=str(repo), confirm_upload=True))
        assert Path(result['report_folder']).is_relative_to(cache)
        account = tool_whoami({})
        assert account['free_scans_remaining'] == 0
        assert 'access_token' not in account
    assert not (repo / '.shoten').exists()
    assert not (saved.parent / '.shoten').exists()


def test_logged_in_dry_run_never_suggests_exhausted_free_mode(tmp_path, monkeypatch, capsys):
    repo = tmp_path / 'repo'
    write(repo / 'app.py')
    env = {'SHOTENSEC_CONFIG_DIR': str(tmp_path / 'cfg')}
    cloud.save_credentials(dict(access_token='shoten_at_valid',
                                access_expires_at=int(time.time()) + 3600), env)
    def transport(*args, **kwargs):
        return 200, dict(email='user@example.test', plan='full', credits=2, free_scans_remaining=0)
    monkeypatch.setattr(cloud, 'urllib_transport', transport)
    with mock.patch.dict(os.environ, env, clear=True):
        assert collect_main(['--scope', str(repo), '--dry-run', '--out', str(tmp_path / 'saved.json')]) == 0
    stdout, stderr = capsys.readouterr()
    assert loads(stdout)['schema_version'] == 1
    assert 'Free scan already used' not in stderr
    assert '--mode free' not in stderr


def test_git_remote_sections_removed_even_without_newline(tmp_path):
    write(tmp_path / '.git' / 'config', '[core]\n\thooksPath = hooks\n'
          '[remote "origin"] url = https://user:must-not-leak@example.invalid/repo')
    out = collect([tmp_path], progress=False)
    config = next(f for f in out['files'] if f['path'].endswith('/.git/config'))
    assert 'hooksPath' in config['text']
    assert 'example.invalid' not in dumps(out)
    assert 'must-not-leak' not in dumps(out)


def test_shipped_tier_matcher_preserves_segment_glob_semantics():
    from shotensec.collect import TIER1_GLOBS, _TIER1_PATTERN, matches_glob
    # Include every shipped pattern at root and nested depths, with directory
    # surfaces, wildcard filenames, near misses and multi-component configs.
    paths = {'plain.py', 'docs/readme.md', '.claudex/settings.json',
             'x/AGENTS.md/extra', 'x/mcp/config.json', 'x/.github/workflowsX/a.yml'}
    for pattern in TIER1_GLOBS:
        example = pattern.removeprefix('**/').replace('**', 'deep/file').replace('*', 'sample')
        paths.update((example, 'outer/' + example, 'outer/deep/' + example,
                      example + '/extra', example + 'X'))
    for path in paths:
        assert bool(_TIER1_PATTERN.fullmatch(path)) == any(
            matches_glob(path, pattern) for pattern in TIER1_GLOBS), path


def test_bulk_rejections_do_not_rank_all_prior_records(tmp_path):
    from shotensec.bundle import ByteBudget
    write(tmp_path / 'AGENTS.md', '# agent')
    for i in range(60):
        write(tmp_path / 'reports' / f'{i:03}.md', 'bulk' * 1000)
    with mock.patch.object(ByteBudget, 'error', side_effect=AssertionError('ranked bulk rejection')):
        out = collect([tmp_path], max_bundle_bytes=3000, progress=False)
    assert any('Tier 3 trimmed' in note for note in out['collection'])
    assert len(dumps(out).encode()) <= 3000


def test_ancestor_git_marker_checks_scale_with_directories(tmp_path):
    from shotensec import collect as module
    init(tmp_path)
    for i in range(50):
        write(tmp_path / 'src' / f'{i}.py')
    original = Path.exists
    probes = []
    def exists(path):
        if path.name == '.git':
            probes.append(str(path))
        return original(path)
    with mock.patch.object(Path, 'exists', exists):
        out = module.collect([tmp_path], progress=False)
    assert len(probes) < 15
    assert all(f['git_tracked'] is False for f in out['files'] if f['path'].endswith('.py'))


@pytest.mark.parametrize('text', [
    'password =\n """Summer2024!\nsecond line"""',
    "password =\n '''Summer2024!\nsecond line'''",
    'password:\n  |\n  Summer2024!\n  second line\n',
    'password: >-\n  Summer2024!\n  second line\n',
])
def test_redaction_delimiter_prefilters_preserve_multiline_secrets(text):
    from shotensec.privacy import Redactor
    masked, _ = Redactor().text(text)
    assert 'Summer2024!' not in masked
    assert 'second line' not in masked
    assert masked.count('\n') == text.count('\n')


@pytest.mark.parametrize('callback', [False, True])
def test_literal_prefix_merge_matches_independent_leftmost_longest_oracle(callback):
    import random
    import re
    from shotensec.privacy import _LiteralMatcher
    rng = random.Random(42)
    for _ in range(12):
        words = {'abcd', 'bcdXabc', 'bc', 'abc', 'MASK'}
        words.update(''.join(rng.choices('abcdef', k=rng.randint(2, 20))) for _ in range(160))
        text = 'abcdXabc ' + ''.join(rng.choices('abcdef X', k=9000))
        oracle = re.compile('|'.join(re.escape(w) for w in sorted(words, key=lambda w: (-len(w), w))))
        replacement = (lambda m: '[' + m.group() + ']') if callback else '[MASK]'
        assert _LiteralMatcher(list(words)).sub(replacement, text) == oracle.sub(replacement, text)
