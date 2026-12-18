"""Iteration 3 Patch A regressions: synthetic credentials only."""
import hashlib
import json
from pathlib import Path
from unittest import mock

import pytest
from shotensec.collect import collect, SECRET_DIR_MAX_ENTRIES
from shotensec.bundle import dumps, loads
from shotensec.privacy import Redactor
from test_candidate7_track3 import write, init, git


@pytest.mark.parametrize('name', [
    'secrets_hunter.sh', 'secrets-hunt.md',
    'infoleak_hunting_secrets_public_repos.md', 'secretScanner.ts', 'credentials_file.py',
    'secrets-hunting/research.md',
])
def test_ordinary_secret_named_sources_are_read(tmp_path, name):
    path = write(tmp_path / name, '# ordinary source\n')
    out = collect([tmp_path], progress=False)
    assert next(f for f in out['files'] if f['path'] == str(path))['status'] == 'read'


def test_secret_directory_children_and_redacted_host_map(tmp_path):
    init(tmp_path)
    names = ['.aoa-secrets/env', '.aoa-secrets/git-credentials',
             '.aoa-secrets/ssh/architect_vps', '.aoa-secrets/client_secret.json',
             '.aoa-secrets/token.json', 'secrets/client_secret.json']
    for name in names:
        write(tmp_path / name, 'never-read-child-contents')
    host = write(tmp_path / '.aoa-secrets/ssh/mcp-hosts.json', json.dumps({
        'hosts': [{'host': f'lab{i}', 'username': 'root'} for i in range(12)],
        'password': 'SyntheticPassword9!' }, indent=2))
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-m', 'fixture')
    git(tmp_path, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    git(tmp_path, 'symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main')
    original = Path.open
    def no_secret_open(path, *args, **kwargs):
        assert path not in [tmp_path / name for name in names]
        return original(path, *args, **kwargs)
    with mock.patch.object(Path, 'open', no_secret_open):
        out = loads(dumps(collect([tmp_path], progress=False)))
    files = {f['path']: f for f in out['files']}
    for name in names:
        f = files[str(tmp_path / name)]
        assert f['status'] == 'secret' and f['text'] == '' and f['bytes'] > 0
        assert f['git_tracked'] is True and f['git_in_origin'] is True
    assert files[str(host)]['status'] == 'read'
    assert files[str(host)]['text'].count('"username": "root"') == 12
    assert 'SyntheticPassword9!' not in dumps(out)
    assert 'never-read-child-contents' not in dumps(out)


def test_secret_walk_is_bounded_and_does_not_follow_symlinks(tmp_path):
    root = tmp_path / 'repo'
    secret = root / '.aoa-secrets'
    for i in range(70):
        write(secret / f'{i:03}.txt', 'never-read-child-contents')
    outside = write(tmp_path / 'outside.json', 'must-not-follow')
    (secret / 'link').symlink_to(outside)
    out = collect([root], progress=False)
    children = [f for f in out['files'] if Path(f['path']).parent == secret]
    assert len(children) == SECRET_DIR_MAX_ENTRIES
    assert any('secret directory entry limit (50)' in n for n in out['collection'])
    assert 'must-not-follow' not in dumps(out)


def test_scope_ancestors_do_not_withhold_ordinary_sources(tmp_path):
    root = tmp_path / 'secrets' / 'repo'
    app = write(root / 'app.py', 'print(1)')
    assert next(f for f in collect([root], progress=False)['files']
                if f['path'] == str(app))['status'] == 'read'


@pytest.mark.parametrize('value,template', [
    ('pplx-' + 'Ab9z' * 10, 'PERPLEXITY_API_KEY="{}"'),
    ('tvly-' + 'Cd8x' * 10, 'https://example.test/?tavilyApiKey={}&mode=test'),
    ('OpaqueQueryKey9abcdef', 'https://example.test/?key={}&mode=test'),
    ('Summer2024!', 'SMTP_PASSWORD="{}"'),
    ('Winter2025!', 'IMAP_PASSWORD="{}"'),
    ('ArrayPassword9!', '{{"args": ["--password", "{}"]}}'),
])
def test_non_jwt_credentials_have_stable_fingerprints(tmp_path, value, template):
    for name in ('one.json', 'two.json'):
        write(tmp_path / name, '\n' + template.format(value) + '\n')
    out = loads(dumps(collect([tmp_path], progress=False)))
    creds = [c for f in out['files'] for c in f['credentials']]
    expected = hashlib.sha256(b'shoten-cred-v1:' + value.encode()).hexdigest()
    assert len(creds) == 2
    assert len({c['fingerprint'] for c in creds}) == 1
    assert all(len(c['fingerprint']) == 32 and c['fingerprint'] != expected for c in creds)
    assert {c['line'] for c in creds} == {2}
    assert value not in dumps(out)


def test_nine_repeated_perplexity_tavily_locations_collapse_to_two(tmp_path):
    for i in range(9):
        text = ('PERPLEXITY_API_KEY="pplx-' + 'Ab9z' * 10 + '"' if i < 3 else
                'https://example.test/?tavilyApiKey=tvly-' + 'Cd8x' * 10)
        write(tmp_path / f'{i}.json', text)
    out = collect([tmp_path], progress=False)
    creds = [c for f in out['files'] for c in f['credentials']]
    assert len(creds) == 9
    assert len({c['fingerprint'] for c in creds}) == 2
