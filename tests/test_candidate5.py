"""Candidate 5: scalable privacy, exclusions, reusable bundles and gzip wire format."""
import contextlib
import gzip
import io
import json
from pathlib import Path
import random
import re
import shlex
import tempfile
from unittest import mock

import pytest
from shotensec import __version__, cloud
from shotensec.__main__ import cloud_main, collect_main
from shotensec.bundle import BundleLimitError, dumps, loads
from shotensec.collect import collect
from shotensec.privacy import Redactor, literal_pattern


def write(path, text='ordinary content\n'):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def paths(bundle, root):
    return {Path(f['path']).relative_to(root).as_posix() for f in bundle['files']}


def test_factored_scrub_matches_flat_leftmost_longest():
    rng = random.Random(42)
    words = {'abcdefgh', 'abcdefghijk', 'bcdefghi', 'a+b?[x]', 'a+b?[x]zzz'}
    words.update(''.join(rng.choices('abcdef0123456789', k=24)) for _ in range(500))
    text = ' '.join(sorted(words)) + ' no secret ' * 100
    flat = re.compile('|'.join(re.escape(s) for s in sorted(words, key=lambda s: (-len(s), s))))
    assert literal_pattern(words).sub('[MASK]', text) == flat.sub('[MASK]', text)
    assert literal_pattern([]) is None
    # No recursive Python construction even for a deep chain of prefixes.
    rx = literal_pattern(['x' * i for i in range(1, 200)])
    assert rx.sub('MASK', 'x' * 199) == 'MASK'


def test_cross_file_and_path_scrub_still_masks_every_value(tmp_path):
    secret = 'Summer2024!'
    write(tmp_path / 'a.json', json.dumps({'password': secret}))
    write(tmp_path / f'{secret}.md', 'reference ' + secret)
    bundle = collect([tmp_path], progress=False)
    serialized = dumps(bundle)
    assert secret not in serialized
    assert '[MASKED:path-' in serialized
    assert '[MASKED:literal]' in serialized


def test_exclude_ignore_defaults_and_protected_surfaces(tmp_path):
    write(tmp_path / '.shotenignore', '# local exclusions\naudit archive/\n*.log\n')
    for name in ('audit archive/report.md', 'a.log', 'extra/large.json',
                 'vendor/library.py', 'nuclei-templates/custom.yaml',
                 'node_modules/pkg/src.js', '.venv/lib/code.py', 'dist/app.js', 'build/a.py'):
        write(tmp_path / name)
    protected = ('AGENTS.md', '.codex/config.toml', 'extra/.agents/skills/a/SKILL.md',
                 'vendor/agent/.mcp.json',
                 'audit archive/.gemini/settings.json', 'extra/mcp_config.json',
                 'vendor/.config/opencode/opencode.json', 'vendor/.aiderignore',
                 'vendor/.pi/agent/mcp.json')
    for name in protected:
        write(tmp_path / name, 'agent config\n')
    result = paths(collect([tmp_path], exclude=['extra/'], progress=False), tmp_path)
    for name in protected:
        assert name in result
    assert 'nuclei-templates/custom.yaml' in result
    for name in ('audit archive/report.md', 'a.log', 'extra/large.json',
                 'vendor/library.py',
                 'node_modules/pkg/src.js', '.venv/lib/code.py', 'dist/app.js', 'build/a.py'):
        assert name not in result


def test_ignore_is_bounded_and_symlink_not_read(tmp_path):
    outside = write(tmp_path / 'outside', '*.py\n')
    (tmp_path / '.shotenignore').symlink_to(outside)
    with pytest.raises(OSError):
        collect([tmp_path], progress=False)
    (tmp_path / '.shotenignore').unlink()
    write(tmp_path / '.shotenignore', 'x' * (64 * 1024 + 1))
    with pytest.raises(ValueError):
        collect([tmp_path], progress=False)


def test_budget_retry_command_is_shell_safe_and_usable(tmp_path):
    write(tmp_path / "huge folder's" / 'a.py', 'x' * 1000)
    write(tmp_path / "huge folder's" / 'b.py', 'x' * 1000)
    with pytest.raises(BundleLimitError) as error:
        collect([tmp_path], max_bundle_bytes=1500, progress=False)
    command = str(error.value).splitlines()[-1].strip()
    args = shlex.split(command)
    assert args[:2] == ['shoten', 'collect']
    assert "huge folder's/" in args
    result = paths(collect([tmp_path], exclude=[args[args.index('--exclude') + 1]],
                           max_bundle_bytes=1500, progress=False), tmp_path)
    assert "huge folder's/a.py" not in result


def test_dry_run_saves_exact_reusable_bundle_and_scan_never_collects(tmp_path, capsys):
    root = tmp_path / 'repo'
    write(root / 'AGENTS.md')
    write(root / 'archive' / 'a.txt')
    destination = root / 'bundle.json'
    assert collect_main(['--scope', str(root), '--exclude', 'archive/',
                         '--dry-run', '--out', str(destination)]) == 0
    stdout, stderr = capsys.readouterr()
    assert destination.read_text() == stdout
    assert 'scan --bundle' in stderr
    assert destination.stat().st_mode & 0o777 == 0o600
    assert 'archive/a.txt' not in paths(loads(stdout), root)
    client = mock.Mock()
    client.upload_scan.return_value = {'id': 'scan-1', 'status': 'queued'}
    with mock.patch('shotensec.__main__.collect', side_effect=AssertionError('recollected')), \
         mock.patch('shotensec.cloud.Client', return_value=client):
        assert cloud_main('scan', ['--bundle', str(destination), '--mode', 'free',
                                  '--confirm-upload', '--no-wait']) == 0
    assert client.upload_scan.call_args.args[0] == loads(stdout)
    assert client.upload_scan.call_args.args[1] == 'free'


def test_bundle_validation_and_confirmation_precede_upload(tmp_path):
    bad = write(tmp_path / 'bad.json', '{"schema_version":1}')
    with mock.patch('shotensec.cloud.Client') as client:
        assert cloud_main('scan', ['--bundle', str(bad), '--confirm-upload']) == 2
        client.return_value.upload_scan.assert_not_called()
        with pytest.raises(SystemExit):
            cloud_main('scan', ['--bundle', str(bad)])
        client.return_value.upload_scan.assert_not_called()


def test_scan_collection_accepts_repeatable_exclusions(tmp_path):
    write(tmp_path / 'AGENTS.md')
    write(tmp_path / 'first' / 'a.txt')
    write(tmp_path / 'second' / 'b.txt')
    client = mock.Mock()
    client.upload_scan.return_value = {'id': 'scan-1', 'status': 'queued'}
    with mock.patch('shotensec.cloud.Client', return_value=client):
        assert cloud_main('scan', ['--scope', str(tmp_path), '--exclude', 'first/',
                                  '--exclude', 'second/', '--confirm-upload', '--no-wait']) == 0
    result = paths(client.upload_scan.call_args.args[0], tmp_path)
    assert 'AGENTS.md' in result
    assert 'first/a.txt' not in result and 'second/b.txt' not in result


@pytest.mark.parametrize('size,compressed', [(100, False), (999_991, False), (999_992, True), (2_000_000, True)])
def test_gzip_scan_wire_payload_roundtrips(size, compressed):
    body = {'x': 'a' * size}  # default JSON serialization adds 9 bytes
    response = mock.MagicMock()
    response.__enter__.return_value = response
    response.status = 202
    response.read.return_value = b'{"id":"scan-1"}'
    with mock.patch('shotensec.cloud._open', return_value=response) as opened:
        status, _ = cloud.urllib_transport('POST', 'https://api.shotensec.com/v1/scans', body)
    request = opened.call_args.args[0]
    assert status == 202
    assert (request.get_header('Content-encoding') == 'gzip') == compressed
    wire = gzip.decompress(request.data) if compressed else request.data
    assert json.loads(wire) == body
    assert request.get_header('Content-type') == 'application/json'
    from shotensec import __version__
    assert __version__ in request.get_header('User-agent')


def test_gzip_does_not_change_other_endpoints():
    response = mock.MagicMock()
    response.__enter__.return_value = response
    response.status = 200
    response.read.return_value = b'{}'
    with mock.patch('shotensec.cloud._open', return_value=response) as opened:
        cloud.urllib_transport('POST', 'https://api.shotensec.com/oauth/token', {'x': 'a' * 1_000_001})
    assert opened.call_args.args[0].get_header('Content-encoding') is None


def test_observation_lines_and_unicode_auth_are_preserved():
    value = 'sk-' + 'a' * 24
    text = '\n'.join([value, 'ordinary', value, value])
    redacted, observations = Redactor().text(text)
    assert value not in redacted
    assert [item['line'] for item in observations] == [1, 3, 4]
    redacted, _ = Redactor().text('Baſic QWxhZGRpbjpvcGVuIHNlc2FtZQ==')
    assert 'QWxhZGRpbjpvcGVuIHNlc2FtZQ==' not in redacted


def test_assignment_prefilter_preserves_embedded_and_multiline_keys():
    value = 'Summer2024!'
    for text in (f'"label": "password={value}"', f'password\n = "{value}"',
                 f'"api_key"\n : "{value}"', f'--label description password={value}'):
        redacted, _ = Redactor().text(text)
        assert value not in redacted
    text = 'ordinary = "some text"\nlabel: plain\n'
    assert Redactor().text(text)[0] == text


def test_scan_report_url_derivation_and_cli_outputs(tmp_path, capsys):
    assert cloud.scan_report_url('abc-123', {}) == 'https://www.shotensec.com/app#scans/abc-123'
    assert cloud.scan_report_url('abc-123', {'SHOTEN_API_URL': 'https://api.staging.shotensec.com'}) == (
        'https://www.staging.shotensec.com/app#scans/abc-123'
    )
    assert cloud.scan_report_url('abc-123', {'SHOTEN_DASHBOARD_URL': 'https://console.example.com/'}) == (
        'https://console.example.com/app#scans/abc-123'
    )
    assert cloud.scan_report_url(None, {}) is None

    write(tmp_path / 'AGENTS.md')
    client = mock.Mock()
    client.upload_scan.return_value = {'id': 'scan-42', 'status': 'completed', 'report': '# ok'}

    with mock.patch('shotensec.cloud.Client', return_value=client):
        assert cloud_main('scan', ['--scope', str(tmp_path), '--confirm-upload'], env={}) == 0
    stdout, stderr = capsys.readouterr()
    assert 'Report URL: https://www.shotensec.com/app#scans/scan-42' in stdout
    assert 'scan scan-42: completed ->' in stderr

    with mock.patch('shotensec.cloud.Client', return_value=client):
        assert cloud_main('scan', ['--scope', str(tmp_path), '--history-root', str(tmp_path / 'h2'),
                                  '--confirm-upload', '--json'], env={}) == 0
    stdout, _ = capsys.readouterr()
    parsed = json.loads(stdout)
    assert parsed['id'] == 'scan-42'
    assert parsed['report_url'] == 'https://www.shotensec.com/app#scans/scan-42'
    assert 'report_folder' in parsed

    client.upload_scan.return_value = {'id': 'scan-99', 'status': 'queued'}
    with mock.patch('shotensec.cloud.Client', return_value=client):
        assert cloud_main('scan', ['--scope', str(tmp_path), '--confirm-upload', '--no-wait'], env={}) == 0
    stdout, stderr = capsys.readouterr()
    parsed = json.loads(stdout)
    assert parsed['report_url'] == 'https://www.shotensec.com/app#scans/scan-99'
    assert 'Report URL: https://www.shotensec.com/app#scans/scan-99' in stderr
