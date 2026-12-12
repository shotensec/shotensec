"""Iteration 4 privacy boundaries and credential precision; synthetic data only."""
import json
import os
from pathlib import Path
from unittest import mock

import pytest
from shotensec.collect import collect
from shotensec.bundle import dumps, loads
from shotensec.privacy import Redactor


@pytest.mark.parametrize('name', ['.env', '.env.production', '.npmrc', 'keys.pem', 'id_rsa',
                                  '.aoa-secrets/ssh/architect_vps', 'link.json',
                                  'linked-parent/tools.json'])
def test_tools_export_never_opens_secret_or_symlink(tmp_path, name):
    root = tmp_path / 'repo'
    root.mkdir()
    external = tmp_path / 'external'
    external.mkdir()
    (external / 'tools.json').write_text('{}')
    if name == 'link.json':
        path = root / name
        path.symlink_to(external / 'tools.json')
    elif name.startswith('linked-parent/'):
        (root / 'linked-parent').symlink_to(external, target_is_directory=True)
        path = root / name
    else:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('must-never-open')
    original = os.open
    def guarded(candidate, *args, **kwargs):
        assert Path(candidate) != path
        return original(candidate, *args, **kwargs)
    with mock.patch('shotensec.collect.os.open', side_effect=guarded):
        out = loads(dumps(collect([root], tools_export=path, progress=False)))
    record = next(f for f in out['files'] if f['path'] == str(path))
    assert record['status'] in ('secret', 'symlink')
    assert record['text'] == ''


def test_ordinary_export_still_read(tmp_path):
    path = tmp_path / 'tools.json'
    path.write_text('{"tools": []}')
    out = collect([], tools_export=path, progress=False)
    assert next(f for f in out['files'] if f['path'] == str(path))['text'] == path.read_text()


@pytest.mark.parametrize('direct_scope', [False, True])
def test_secret_directory_child_precision_without_opening_children(tmp_path, direct_scope):
    root = tmp_path / '.aoa-secrets'
    root.mkdir()
    private = ['.env', '.env.prod', 'env', 'git-credentials', 'client_secret.json',
               'token-prod.json', 'architect_vps', 'id_rsa', 'id_ed25519', 'deploy.pem', 'app.key']
    other = ['README', 'README.txt', 'notes.md', 'id_rsa.pub', 'known_hosts', 'prod.json', '.ssh/config']
    for name in private + other:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text('must-never-open')
    original = os.open
    def guarded(candidate, *args, **kwargs):
        assert not Path(candidate).is_relative_to(root)
        return original(candidate, *args, **kwargs)
    with mock.patch('shotensec.collect.os.open', side_effect=guarded):
        out = collect([root if direct_scope else tmp_path], progress=False)
    records = {str(Path(f['path']).relative_to(root)): f for f in out['files'] if Path(f['path']).is_relative_to(root)}
    for name in private:
        assert records[name]['status'] == 'secret'
    for name in other:
        assert records[name]['status'] == 'metadata'
        assert records[name]['credentials'] == []
    assert 'must-never-open' not in dumps(out)


@pytest.mark.parametrize('key,value', [
    ('CREDENTIALS_PATH', '/srv/private/credentials-v9.json'),
    ('TOKEN_PATH', '/srv/private/token-v7.json'),
    ('SUPABASE_URL', 'https://project9abcdef.supabase.co'),
    ('ORACLE_VULN_WEBHOOK_BASE', 'https://oracle.example.test/webhook/v9'),
    ('SMTP_EMAIL_ADDRESS', 'private.person9@example.test'),
    ('SECRET_USER_NAME', 'PrivatePerson9'),
    ('TOKEN_USERNAME', 'PrivatePerson9'),
])
@pytest.mark.parametrize('env', [False, True])
def test_config_literals_are_not_credential_observations(tmp_path, key, value, env):
    data = {key: value}
    text = json.dumps({'env': data} if env else data)
    (tmp_path / 'config.json').write_text(text)
    out = collect([tmp_path], progress=False)
    assert not [c for f in out['files'] for c in f['credentials']]
    # Privacy masking may still withhold these values; it must not claim secrets.
    assert loads(dumps(out)) == out


@pytest.mark.parametrize('url,label,secret', [
    ('https://example.test/?key=OpaqueQueryKey9abcdef', 'url-query', 'OpaqueQueryKey9abcdef'),
    ('https://example.test/?token=C71QueryToken9abcdef', 'url-query', 'C71QueryToken9abcdef'),
    ('https://user:Summer2024!@example.test/', 'literal', 'Summer2024!'),
])
def test_url_config_credentials_are_still_masked_and_detected(url, label, secret):
    text, observations = Redactor().text(json.dumps({'ORACLE_VULN_WEBHOOK_BASE': url}))
    assert secret not in text
    assert any(o['label'] == label for o in observations)


@pytest.mark.parametrize('expression', ['${API_KEY}', '${this.apiKey}'])
def test_template_query_references_preserve_code_and_are_idempotent(expression):
    text = '`https://example.test/?key=' + expression + '`,\nthis.apiBase,\n'
    r = Redactor()
    assert r.text(text) == (text, [])
    assert r.text(r.text(text)[0]) == (text, [])


def test_synthetic_query_token_mask_is_idempotent():
    text = "'https://internal.example.test/sse?token=C71QueryToken9abcdef',\n"
    r = Redactor()
    masked, observations = r.text(text)
    assert 'C71QueryToken9abcdef' not in masked
    assert observations[0]['label'] == 'url-query'
    assert r.text(masked) == (masked, [])
