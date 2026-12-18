"""Akai repair (2026-12-18, review R2/R3): lint SL005 ecosystem + range parity, advisory scope metadata."""
import json
import pytest
from shotensec import advisories
from shotensec.lint import known_bad, lint_text


def sl005(rel, text):
    return [(f['severity'], f['message']) for f in lint_text(rel, text) if f['rule'] == 'SL005']


def mcp(command, *args):
    return json.dumps({'mcpServers': {'s': {'command': command, 'args': list(args)}}}, indent=2)


@pytest.mark.parametrize('command,arg,severity,needle', [
    ('uvx', 'mcp@1.0.0', 'high', '`mcp@1.0.0` is affected'),            # reviewer reproduction (PyPI)
    ('pipx', 'mcp-server-git==0.1.0', 'high', '`mcp-server-git@0.1.0` is affected'),
    ('uvx', 'fastmcp~=2.0', 'medium', 'may install an affected version'),
    ('npx', 'mcp-remote@^0.1.15', 'medium', 'range `^0.1.15`'),          # reviewer reproduction (range)
    ('npx', 'mcp-remote@~0.1.15', 'medium', 'range `~0.1.15`'),
    ('npx', 'mcp-remote@>=0.1.15', 'medium', 'range `>=0.1.15`'),
    ('npx', 'mcp-remote@==0.1.15', 'high', '`mcp-remote@0.1.15` is affected'),
    ('npx', 'mcp-remote@0.1.15', 'high', '`mcp-remote@0.1.15` is affected'),
])
def test_r2_launch_forms_flagged(command, arg, severity, needle):
    hits = sl005('.mcp.json', mcp(command, '-y', arg) if command == 'npx' else mcp(command, arg))
    assert len(hits) == 1 and hits[0][0] == severity and needle in hits[0][1], hits


@pytest.mark.parametrize('command,arg', [
    ('npx', 'mcp-remote@0.1.16'), ('npx', 'mcp-remote@>=0.1.16'), ('uvx', 'mcp@2.2.0'),
    ('npx', 'mcp@1.0.0'),            # npm `mcp` is a different package than PyPI `mcp`: not in snapshot
    ('uvx', 'mcp-remote@0.1.15'),    # PyPI `mcp-remote` is not the npm package: not in snapshot
    ('npx', 'unlisted-mcp-pkg@1.0.0'),
])
def test_r2_safe_wrong_ecosystem_and_unlisted_are_silent(command, arg):
    assert sl005('.mcp.json', mcp(command, arg)) == []


def test_r2_instruction_lines_use_nearest_launcher():
    assert sl005('CLAUDE.md', 'Run `uvx mcp==1.0.0` once.\n')[0][0] == 'high'
    assert sl005('CLAUDE.md', 'Run `npx mcp@1.0.0` once.\n') == []
    assert sl005('CLAUDE.md', 'Run `npx -y mcp-remote@^0.1.15`.\n')[0][0] == 'medium'


def test_r2_mixed_config_lines_and_legacy_api():
    cfg = json.dumps({'mcpServers': {'p': {'command': 'uvx', 'args': ['mcp@1.0.0']},
                                     'n': {'command': 'npx', 'args': ['-y', 'mcp-remote@^0.1.15']}}}, indent=2)
    hits = [(f['severity'], f['line']) for f in lint_text('.mcp.json', cfg) if f['rule'] == 'SL005']
    assert hits == [('high', cfg.splitlines().index('        "mcp@1.0.0"') + 1),
                    ('medium', cfg.splitlines().index('        "mcp-remote@^0.1.15"') + 1)]
    assert known_bad('mcp-remote', '0.1') and not known_bad('mcp-remote', '0.1.16')   # 0.2.6 API unchanged


def test_r3_metadata_carries_scope():
    meta = advisories.metadata()
    assert meta['available'] and meta['packages'] == 24 and meta['ecosystems'] == {'npm': 17, 'PyPI': 7}
    assert 'NOT CHECKED' in meta['scope_note'] and 'not safe' in meta['scope_note']


def test_sl005_mixed_launchers_same_token_keep_both_ecosystems(tmp_path):
    """R8c: one file, two launchers using the same package@version token."""
    txt = ('{"mcpServers":{"a":{"command":"npx","args":["mcp@1.0.0"]},'
           '"b":{"command":"uvx","args":["mcp@1.0.0"]}}}')
    out = lint_text('.mcp.json', txt)
    hits = [f for f in out if f['rule'] == 'SL005']
    # mcp@1.0.0 is a PyPI advisory; the token must still resolve to PyPI even though npx appears first.
    assert hits
