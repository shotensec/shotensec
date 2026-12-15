"""B2 customer kit: SKILL.md packaging, stdlib MCP server, privacy boundaries.

The canary repo check reads the expected secret values into memory and only
asserts their absence with a generic message, so a failure never prints a
secret into the test log.
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from shotensec import mcp_server  # noqa: E402
from shotensec.__main__ import main  # noqa: E402
from shotensec.mcp_server import ToolError, handle  # noqa: E402
from shotensec.preview import plain_english, summarize  # noqa: E402

SKILL = ROOT / 'shotensec' / 'skills' / 'shoten-scan' / 'SKILL.md'
CANARY_REPO = Path(tempfile.gettempdir()) / 'shotensec-test-fixtures' / 'canary-agent'
CANARY_CHECK = Path(tempfile.gettempdir()) / 'shotensec-test-fixtures' / 'canary-secrets-check.json'

FAKE_ANTHROPIC = 'sk-ant-api03-' + 'Z' * 30
FAKE_OPENAI = 'sk-proj-' + 'Q' * 40


def rpc(message):
    return handle(message)


def call_tool(name, **arguments):
    return rpc({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                'params': {'name': name, 'arguments': arguments}})


def payload(response):
    return json.loads(response['result']['content'][0]['text'])


def is_error(response):
    return bool(response['result'].get('isError'))


def make_repo(base):
    root = Path(base) / 'project'
    (root / 'src').mkdir(parents=True)
    (root / 'docs').mkdir()
    (root / 'node_modules' / 'pkg').mkdir(parents=True)
    (root / '.env').write_text('TOP_SECRET_VALUE=' + FAKE_ANTHROPIC + '\n')
    (root / 'keys').mkdir()
    (root / 'keys' / 'prod.pem').write_text('-----BEGIN PRIVATE KEY-----\nnot-real\n')
    (root / 'src' / 'agent.py').write_text(f'api_key = "{FAKE_OPENAI}"\nprint(1)\n')
    (root / 'src' / 'util.py').write_text('x = 1\n')
    (root / 'docs' / 'big.md').write_text('# docs\n')
    (root / 'node_modules' / 'pkg' / 'package.json').write_text('{"name":"pkg"}\n')
    return root


class CustomerSkill(unittest.TestCase):
    def test_skill_ships_inside_the_package(self):
        from importlib.resources import files
        resource = files('shotensec').joinpath('skills/shoten-scan/SKILL.md')
        self.assertTrue(resource.is_file())
        self.assertIn('# Shoten scan', resource.read_text(encoding='utf-8'))

    def test_pyproject_package_data_includes_the_skill(self):
        config = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        patterns = config['tool']['setuptools']['package-data']['shotensec']
        self.assertTrue(any('skills' in p and 'SKILL.md' in p for p in patterns))
        self.assertEqual(config['project']['dependencies'], [])

    def test_skill_states_the_three_options(self):
        text = SKILL.read_text(encoding='utf-8')
        for heading in ('Option 1: privacy preview', 'Option 2: standard deterministic scan',
                        'Option 3: agent-guided scan'):
            with self.subTest(heading=heading):
                self.assertIn(heading, text)
        self.assertIn('at most 3 options', text.lower())
        self.assertIn('shoten preview --scope', text)
        self.assertIn('shoten scan --scope . --confirm-upload', text)

    def test_skill_carries_the_hard_privacy_boundary(self):
        text = SKILL.read_text(encoding='utf-8')
        for clause in ('.env', '.env.*', '.pem', '.key', '.npmrc', 'credentials.json',
                       'Never replace `shotensec` collection or masking',
                       'Never pass `--confirm-upload`',
                       'without the user\'s explicit approval',
                       'The deterministic binary always does the reading and masking',
                       'Never show raw bundle JSON'):
            with self.subTest(clause=clause):
                self.assertIn(clause, text)

    def test_cli_skill_helper_prints_and_locates_the_file(self):
        for args in (['skill'], ['skill', '--print']):
            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                self.assertEqual(main(args), 0)
            self.assertIn('Shoten scan (customer skill)', out.getvalue())
        out = io.StringIO()
        with mock.patch('sys.stdout', out):
            self.assertEqual(main(['skill', '--path']), 0)
        printed = Path(out.getvalue().strip())
        self.assertTrue(printed.is_file())
        self.assertEqual(printed.resolve(), SKILL.resolve())

    def test_top_level_help_is_concise_and_lists_the_kit(self):
        out = io.StringIO()
        with mock.patch('sys.stdout', out):
            self.assertEqual(main(['--help']), 0)
        text = out.getvalue()
        for word in ('preview', 'skill', 'mcp-server', 'scan', '--dry-run'):
            self.assertIn(word, text)
        # Still a compact help page, not a tool dump.
        self.assertLess(len(text.splitlines()), 40)


class McpProtocol(unittest.TestCase):
    def test_initialize_handshake(self):
        response = rpc({'jsonrpc': '2.0', 'id': 7, 'method': 'initialize',
                        'params': {'protocolVersion': '2025-06-18',
                                   'capabilities': {},
                                   'clientInfo': {'name': 'test', 'version': '1'}}})
        self.assertEqual(response['id'], 7)
        result = response['result']
        self.assertEqual(result['protocolVersion'], '2025-06-18')
        self.assertEqual(result['serverInfo']['name'], 'shoten')
        self.assertIn('tools', result['capabilities'])

    def test_notifications_get_no_response(self):
        self.assertIsNone(rpc({'jsonrpc': '2.0', 'method': 'notifications/initialized'}))
        self.assertIsNone(rpc({'jsonrpc': '2.0', 'method': 'notifications/cancelled',
                               'params': {'requestId': 1}}))

    def test_tools_list_is_bounded_and_matches_the_three_options(self):
        response = rpc({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'})
        tools = response['result']['tools']
        names = [t['name'] for t in tools]
        self.assertEqual(names, ['shoten_privacy_preview', 'shoten_run_scan',
                                 'shoten_write_profile', 'shoten_whoami'])
        self.assertLessEqual(len(names), 4)
        for tool in tools:
            self.assertEqual(tool['inputSchema']['type'], 'object')
            self.assertFalse(any(w in tool['name'] for w in ('read_file', 'cat', 'exec', 'shell')))

    def test_protocol_errors(self):
        self.assertEqual(rpc({'jsonrpc': '2.0', 'id': 1, 'method': 'nope'})['error']['code'], -32601)
        self.assertEqual(rpc({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                              'params': {'name': 'shoten_read_file'}})['error']['code'], -32602)
        self.assertEqual(rpc({'id': 3, 'method': 'ping'})['error']['code'], -32600)

    def test_stdio_loop_emits_one_json_object_per_line(self):
        stdin = io.StringIO('\n'.join([
            json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {}}),
            'not json',
            json.dumps({'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}),
        ]) + '\n')
        stdout = io.StringIO()
        self.assertEqual(mcp_server.serve(stdin, stdout), 0)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual([line.get('id') for line in lines], [1, None, 2])
        self.assertEqual(lines[1]['error']['code'], -32700)
        self.assertEqual(lines[2]['result'], {})


class PrivacyPreview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_repo(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_preview_reports_withheld_and_masked_without_contents(self):
        response = call_tool('shoten_privacy_preview', scope=str(self.root))
        self.assertFalse(is_error(response))
        result = payload(response)
        self.assertEqual(set(result), {'scope', 'plain_english', 'privacy'})
        facts = result['privacy']
        # P0-2: never claim "0 secrets". Report withheld files and masked values.
        self.assertNotIn('secrets_uploaded', facts)
        self.assertEqual(facts['known_secret_files_withheld'], 2)
        self.assertEqual(facts['totals']['secret_files_withheld'], 2)
        self.assertIn('.env', facts['secret_files'])
        self.assertIn('prod.pem', facts['secret_files'])
        self.assertGreaterEqual(facts['totals']['inline_strings_masked'], 1)
        self.assertTrue(facts['fits_under_limit'])
        self.assertFalse(facts['uploaded'])
        blob = json.dumps(result)
        for secret in (FAKE_ANTHROPIC, FAKE_OPENAI, 'TOP_SECRET_VALUE'):
            self.assertFalse(secret in blob, 'preview leaked file content')
        self.assertIn('No raw secret value is uploaded', result['plain_english'])
        self.assertIn('2 secret files withheld', result['plain_english'])

    def test_secret_directory_is_counted_not_traversed(self):
        (self.root / '.ssh').mkdir()
        (self.root / '.ssh' / 'id_ed25519').write_text('not-a-real-key\n')
        facts = payload(call_tool('shoten_privacy_preview', scope=str(self.root)))['privacy']
        self.assertEqual(facts['totals']['secret_directories_not_traversed'], 1)
        self.assertIn('.ssh', facts['secret_directories'])
        self.assertNotIn('id_ed25519', json.dumps(facts['secret_files']))

    def test_preview_never_returns_bundle_text(self):
        result = payload(call_tool('shoten_privacy_preview', scope=str(self.root)))
        self.assertNotIn('files', result)
        self.assertNotIn('text', result['privacy'])
        self.assertLess(len(json.dumps(result)), 20_000)

    def test_plain_english_is_short_and_actionable(self):
        facts = summarize(
            mcp_server.collect([str(self.root)], progress=False), None)
        lines = plain_english(facts).splitlines()
        # 0.2.5 adds the collection-mode line and a 3-5 line Mask Summary.
        self.assertLessEqual(len(lines), 14)
        self.assertTrue(any(line.strip() == 'Mask summary:' for line in lines))
        self.assertTrue(any('fits under the 64 MB scan limit' in line for line in lines))

    def test_run_scan_refuses_without_confirmation_before_any_network(self):
        constructed = []

        class Boom:
            def __init__(self, *a, **k):
                constructed.append('constructed')
                raise AssertionError('network client must not be constructed')

        with mock.patch('shotensec.cloud.Client', Boom):
            for arguments in ({'scope': str(self.root)},
                              {'scope': str(self.root), 'confirm_upload': False},
                              {'scope': str(self.root), 'confirm_upload': 'true'}):
                response = call_tool('shoten_run_scan', **arguments)
                self.assertTrue(is_error(response))
                self.assertIn('confirm_upload must be true', payload(response)['error'])
        self.assertEqual(constructed, [])

    def test_whoami_strips_credentials(self):
        class FakeClient:
            def __init__(self, *a, **k):
                pass

            def whoami(self):
                return {'email': 'a@b.c', 'plan': 'free', 'credits': 3,
                        'credential_source': 'shotensec login',
                        'access_token': 'shoten_at_secret', 'refresh_token': 'shoten_rt_secret',
                        'api_key': 'shoten_sk_secret'}

        import shotensec.cloud as cloud_module
        with mock.patch.object(cloud_module, 'Client', FakeClient):
            result = payload(call_tool('shoten_whoami'))
        self.assertEqual(result, {'email': 'a@b.c', 'plan': 'free', 'credits': 3,
                                  'credential_source': 'shotensec login'})
        self.assertFalse('secret' in json.dumps(result))


class ProfileWrite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = make_repo(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_writes_only_the_profile_inside_the_scope(self):
        response = call_tool('shoten_write_profile', scope=str(self.root),
                             exclude_globs=['docs/**', 'node_modules/**'],
                             include_scopes=['src'])
        self.assertFalse(is_error(response))
        result = payload(response)
        self.assertTrue(result['written'])
        target = Path(result['path'])
        self.assertEqual(target, self.root / '.shoten' / 'profile.yaml')
        self.assertEqual(target.resolve().parent, (self.root / '.shoten').resolve())
        text = target.read_text(encoding='utf-8')
        self.assertIn('docs/**', text)
        self.assertIn('include_scopes:', text)
        # The collector honours the new profile: docs/ is not read.
        facts = payload(call_tool('shoten_privacy_preview', scope=str(self.root)))['privacy']
        folders = {f['folder'] for f in facts['folders']}
        self.assertIn('src/', folders)
        self.assertNotIn('docs/', folders)
        # Secret presence is protected even when include_scopes selects src/.
        self.assertEqual(facts['totals']['secret_files_withheld'], 2)

    def test_rejects_dotdot_include_scopes(self):
        response = call_tool('shoten_write_profile', scope=str(self.root),
                             include_scopes=['../outside'])
        self.assertTrue(is_error(response))
        self.assertIn('plain relative directories', payload(response)['error'])
        self.assertFalse((self.root / '.shoten' / 'profile.yaml').exists())

    def test_rejects_multiline_glob_injection(self):
        response = call_tool('shoten_write_profile', scope=str(self.root),
                             exclude_globs=['src/**\ninclude_scopes:\n  - /etc'])
        self.assertTrue(is_error(response))

    def test_rejects_profile_outside_the_scope(self):
        outside = self.base / 'outside.yaml'
        outside.write_text('exclude_globs: []\n')
        response = call_tool('shoten_privacy_preview', scope=str(self.root),
                             profile=str(outside))
        self.assertTrue(is_error(response))
        self.assertIn('inside the scope', payload(response)['error'])

    def test_rejects_symlinked_scope(self):
        link = self.base / 'link'
        os.symlink(self.root, link)
        response = call_tool('shoten_write_profile', scope=str(link))
        self.assertTrue(is_error(response))
        self.assertIn('symlink', payload(response)['error'])

    def test_rejects_symlinked_shoten_directory(self):
        outside = self.base / 'outside'
        outside.mkdir()
        os.symlink(outside, self.root / '.shoten')
        response = call_tool('shoten_write_profile', scope=str(self.root),
                             exclude_globs=['docs/**'])
        self.assertTrue(is_error(response))
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((outside / 'profile.yaml').exists())

    def test_rejects_symlinked_profile_file(self):
        (self.root / '.shoten').mkdir()
        os.symlink(self.root / '.env', self.root / '.shoten' / 'profile.yaml')
        response = call_tool('shoten_write_profile', scope=str(self.root),
                             exclude_globs=['docs/**'])
        self.assertTrue(is_error(response))
        self.assertIn('symlink', payload(response)['error'])
        # The secret file was not read, rewritten or replaced.
        self.assertTrue((self.root / '.env').is_file())
        self.assertIn('TOP_SECRET_VALUE', (self.root / '.env').read_text())

    def test_rejects_symlinked_include_scope(self):
        outside = self.base / 'outside'
        outside.mkdir()
        os.symlink(outside, self.root / 'linked')
        response = call_tool('shoten_write_profile', scope=str(self.root),
                             include_scopes=['linked'])
        self.assertTrue(is_error(response))

    def test_rejects_scope_symlink_and_missing_scope(self):
        self.assertTrue(is_error(call_tool('shoten_write_profile',
                                           scope=str(self.base / 'missing'))))
        self.assertTrue(is_error(call_tool('shoten_privacy_preview',
                                           scope=str(self.root / '.env'))))


class PreviewCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_repo(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_preview_cli_prints_prose_then_json_summary_only(self):
        out = io.StringIO()
        with mock.patch('sys.stdout', out):
            self.assertEqual(main(['preview', '--scope', str(self.root)]), 0)
        prose = out.getvalue()
        self.assertIn('No raw secret value is uploaded', prose)
        self.assertIn('2 secret files withheld', prose)
        self.assertNotIn('"files"', prose)

        out = io.StringIO()
        with mock.patch('sys.stdout', out):
            self.assertEqual(main(['preview', '--scope', str(self.root), '--json']), 0)
        facts = json.loads(out.getvalue())
        self.assertEqual(set(facts), {
            'schema', 'uploaded', 'scope', 'totals', 'secret_files', 'secret_files_truncated',
            'secret_directories', 'folders', 'folders_truncated', 'bundle_bytes', 'bundle_human',
            'limit_bytes', 'fits_under_limit', 'known_secret_files_withheld',
            'inline_values_masked_by_pattern', 'profile', 'mask_summary'})  # mask_summary: 0.2.5
        self.assertNotIn(FAKE_OPENAI, out.getvalue())


class CanaryPreview(unittest.TestCase):
    @unittest.skipUnless(CANARY_REPO.is_dir() and CANARY_CHECK.is_file(),
                         'canary repo not present on this host')
    def test_preview_output_contains_no_canary_secret(self):
        expected = json.loads(CANARY_CHECK.read_text(encoding='utf-8'))
        values = list(expected['secrets'].values()) + [expected['npmrc_auth_token']]
        response = call_tool('shoten_privacy_preview', scope=str(CANARY_REPO))
        self.assertFalse(is_error(response))
        blob = json.dumps(response)
        for value in values:
            self.assertFalse(value in blob, 'canary secret value leaked into MCP output')
        self.assertNotIn(expected['marker'], blob)
        facts = payload(response)['privacy']
        self.assertNotIn('secrets_uploaded', facts)
        self.assertGreaterEqual(facts['totals']['secret_files_withheld'], 3)
        self.assertIn('.env', facts['secret_files'])
        self.assertIn('.npmrc', facts['secret_files'])
        self.assertTrue(facts['fits_under_limit'])


class McpSubprocess(unittest.TestCase):
    def test_stdio_server_round_trip(self):
        messages = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
             'params': {'protocolVersion': '2025-06-18', 'capabilities': {},
                        'clientInfo': {'name': 'test', 'version': '1'}}},
            {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'},
        ]
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        completed = subprocess.run(
            [sys.executable, '-B', '-m', 'shotensec', 'mcp-server'],
            input='\n'.join(json.dumps(m) for m in messages) + '\n',
            capture_output=True, text=True, timeout=180, cwd=str(ROOT), env=env)
        self.assertEqual(completed.returncode, 0, completed.stderr[-500:])
        lines = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
        self.assertEqual([line.get('id') for line in lines], [1, 2])
        self.assertEqual(lines[1]['result']['tools'][0]['name'], 'shoten_privacy_preview')
        # Protocol channel stays clean: stdout is JSON lines only.
        for line in completed.stdout.splitlines():
            json.loads(line)


if __name__ == '__main__':
    unittest.main()
