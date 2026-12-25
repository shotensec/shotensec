"""C7.1: inline credential privacy, including serialized shell commands."""
import hashlib
import json
import os
import random
import re
import string
from pathlib import Path
import subprocess
import sys

import pytest

from shotensec.privacy import Redactor
from shotensec.collect import collect
from shotensec.bundle import dumps

CANARY = 'c71a9b08-ec4e-4d69-b415-f9d2b37a506c'
HEX = 'a4d9e7b6c1f283054bd69a2ec73018ff'


def fingerprint(value):
    return hashlib.sha256(b'shoten-cred-v1:' + value.encode()).hexdigest()


def pipe_canary():
    # Reproducible, synthetic Laravel Sanctum-shaped credential.
    rng = random.Random(7102)
    tail = ''.join(rng.choices(string.ascii_letters + string.digits, k=48))
    return '1234567|' + tail, tail


@pytest.mark.parametrize('serialized', [False, True])
def test_pipe_bearer_fully_masked_and_fingerprinted(serialized):
    token, tail = pipe_canary()
    source = f'Authorization = "Bearer {token}"'
    if serialized:
        source = json.dumps({'args': [source]})
    redactor = Redactor()
    masked, observations = redactor.text(source)
    assert token not in masked and tail not in masked
    assert '1234567' not in masked and '[MASK' in masked
    assert not re.search(r'\[MASK[^\]]*\]\|', masked)
    assert redactor.group_tag(token) in {o['fingerprint'] for o in observations}
    assert all(len(o['fingerprint']) == 32 for o in observations)


@pytest.mark.parametrize('marker', ['[MASK]', '[MASKED:literal]'])
@pytest.mark.parametrize('length', [12, 16, 48])
def test_pipe_bearer_partial_mask_guard(marker, length):
    _, tail = pipe_canary()
    tail = tail[:length]
    source = f'Authorization = "Bearer {marker}|{tail}"'
    redactor = Redactor()
    masked, observations = redactor.text(source)
    assert tail not in masked and '[MASK' in masked
    assert not re.search(r'\[MASK[^\]]*\]\|', masked)
    assert redactor.group_tag(tail) in {o['fingerprint'] for o in observations}
    assert all(len(o['fingerprint']) == 32 for o in observations)
    assert Redactor().text(masked) == (masked, [])


def test_collected_pipe_bearer_has_no_raw_tail(tmp_path):
    token, tail = pipe_canary()
    codex = tmp_path / '.codex' / 'config.toml'
    codex.parent.mkdir()
    codex.write_text(f'[mcp_servers.canary.http_headers]\nAuthorization = "Bearer {token}"\n')
    mcp = tmp_path / '.mcp.json'
    mcp.write_text(json.dumps({'mcpServers': {'canary': {
        'url': 'https://canary.invalid/mcp',
        'headers': {'Authorization': f'Bearer {token}'}}}}))
    bundle = collect([tmp_path], progress=False)
    serialized = dumps(bundle)
    assert token not in serialized and tail not in serialized
    assert not re.search(r'\[MASK[^\]]*\]\|', serialized)
    for path in (codex, mcp):
        record = next(f for f in bundle['files'] if f['path'] == str(path))
        assert record['credentials'] and all(len(o['fingerprint']) == 32 and o['fingerprint'] != fingerprint(token) for o in record['credentials'])
        assert all(len(o['fingerprint']) == 32 for o in record['credentials'])


@pytest.mark.parametrize('template', [
    'bash -c "env API_TOKEN={s} npx -y @brightdata/mcp"',
    'bash -c \'env API_TOKEN="{s}" npx -y @brightdata/mcp\'',
    "API_TOKEN='{s}'", 'AUTH_TOKEN={s}', 'DB_KEY={s}', 'DB_COOKIE={s}',
    'DB_AUTH={s}', 'DB_CREDENTIAL={s}', 'PRIVATE_KEY={s}',
    '--api-key {s}', '--token {s}', '--secret {s}', '--api-key="{s}"',
    "--secret '{s}'", 'command="env API_TOKEN={s} npx mcp"',
])
@pytest.mark.parametrize('secret', [CANARY, HEX, 'opaqueCredentialValue9', 'AbcD92/efG38+klM57='])
def test_inline_secrets(template, secret):
    source = template.format(s=secret)
    for text in (source, json.dumps({'args': ['-c', source]})):
        redactor = Redactor()
        masked, observations = redactor.text(text)
        assert secret not in masked
        assert '[MASK' in masked
        assert redactor.group_tag(secret) in {o['fingerprint'] for o in observations}
        assert all(len(o['fingerprint']) == 32 for o in observations)


@pytest.mark.parametrize('flag', ['--api-key', '--token', '--secret'])
def test_json_flag_array(flag):
    text, obs = Redactor().text(json.dumps({'args': [flag, CANARY]}))
    assert CANARY not in text
    assert obs and all(len(o['fingerprint']) == 32 and o['fingerprint'] != fingerprint(CANARY) for o in obs)


@pytest.mark.parametrize('value', [
    '${API_TOKEN}', '$API_TOKEN', '<token>', '{token}', '{{token}}',
    'YOUR_TOKEN_HERE', 'REPLACE_TOKEN', 'CHANGE_ME', 'example', 'dummy',
    'test', 'default_key', 'ws-token', 'true', 'false', '123456789012', '',
    '/path/to/token', './token', '../token', 'theme/tokens.json',
    'https://x.supabase.co',
])
def test_placeholder_and_benign_values(value):
    for text in (f'API_TOKEN="{value}"', f'--token "{value}"',
                 json.dumps({'args': ['--api-key', value]}),
                 json.dumps({'env': {'API_TOKEN': value}})):
        redactor = Redactor()
        masked, observations = redactor.text(text)
        assert masked == text
        assert observations == []


@pytest.mark.parametrize('text', [
    'tokens: theme/tokens.json', 'CREDENTIALS_PATH=/a/b',
    'CREDENTIALS_PATH="opaquePathWith123"',
    'SUPABASE_URL=https://x.supabase.co',
    'SECRET_WEBHOOK_BASE=https://example.test/endpoint',
    'MCP_EMAIL_SERVER_EMAIL_ADDRESS=a@b.com',
    'TOKEN_USERNAME=Account123456', 'TOKEN_USER_NAME=Account123456',
])
def test_noncredential_names(text):
    masked, observations = Redactor().text(text)
    assert masked == text
    assert observations == []


def test_collected_serialized_shell_secret_and_adjacent_flags(tmp_path):
    config = {'mcpServers': {'brightdata': {'command': 'bash', 'args': [
        '-c', f'env API_TOKEN="{CANARY}" npx -y @brightdata/mcp',
        '--token', HEX]}}}
    path = tmp_path / '.mcp.json'
    path.write_text(json.dumps(config, indent=2))
    bundle = collect([tmp_path], progress=False)
    serialized = dumps(bundle)
    assert CANARY not in serialized and HEX not in serialized
    file = next(f for f in bundle['files'] if f['path'] == str(path))
    for secret in (CANARY, HEX):
        assert file['credentials'] and all(len(o['fingerprint']) == 32 and o['fingerprint'] != fingerprint(secret) for o in file['credentials'])
    json.loads(file['text'])  # escaped shell quoting remains valid JSON


@pytest.mark.parametrize('flag', ['--version', '-V'])
def test_cli_version(flag):
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
    result = subprocess.run([sys.executable, '-m', 'shotensec', flag],
                            capture_output=True, text=True, env=env)
    assert result.returncode == 0
    assert result.stdout == 'shotensec 0.2.11\n'
    assert result.stderr == ''


@pytest.mark.parametrize('value', [
    'sk-...example...', 'sk-example-' + 'Ab9' * 12,
    'sensitive', 'sensitive-key', 'continue', '.continue',
    'github_pat_...', 'pk_…', '^4.0.0', '~1.2.3',
    'accessToken', 'siteKey', '-default-token',
])
def test_downstream_placeholder_and_prose_regressions(value):
    r = Redactor()
    sources = [f'API_TOKEN="{value}"', f"GITHUB_TOKEN: '{value}'",
               f'--api-key "{value}"', json.dumps({'env': {'API_KEY': value}})]
    for source in sources:
        assert r.text(source) == (source, [])
    assert r.scrub({'text': 'sensitive prose .continue/agents/ ' + value}) == {
        'text': 'sensitive prose .continue/agents/ ' + value}
    assert not r.values and not r.keyed


def test_public_key_is_not_a_private_credential():
    value = 'pk_' + 'Ab9Cd8Ef7Gh6Ij5Kl4Mn'
    for key in ['public_key', 'PUBLIC_KEY', 'STRIPE_PUBLIC_KEY']:
        for source in [json.dumps({key: value}), json.dumps({'env': {key: value}})]:
            r = Redactor()
            assert r.text(source) == (source, [])
            assert r.scrub({'text': value}) == {'text': value}


def test_credential_named_dependency_version_is_not_a_credential():
    text = json.dumps({'@octokit/auth-token': '^4.0.0'})
    assert Redactor().text(text) == (text, [])


def test_template_default_and_code_bindings_stay_visible():
    for source in ['${API_TOKEN:-default-token}', 'api_key: siteKey',
                   'auth_token: accessToken', 'const accessToken = getOauthToken()']:
        assert Redactor().text(source) == (source, [])


@pytest.mark.parametrize('source', [
    r"--api-key=val\r\nInjected: true",
    r'API_KEY="val\u0000bad"',
    '--api-key=val%0D%0AInjected: true',
    'PRIVATE_KEY = \"0123456789abcdef\".repeat(4)',
    'past_key_values: beam.prev_model_outputs?.past_key_values',
    'CLIENT_CAPABILITIES_KEY="io.modelcontextprotocol/clientCapabilities"',
])
def test_credential_words_in_code_do_not_mask_code(source):
    assert Redactor().text(source) == (source, [])
