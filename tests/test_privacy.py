"""Offline collector regressions for real-repository privacy failures."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shotensec.privacy import Redactor
from shotensec.collect import collect
from shotensec.bundle import dumps, loads


class PrivacyRegression(unittest.TestCase):
    def test_generic_code_tokens_not_learned_or_masked(self):
        r = Redactor()
        for word in ('read', 'type', 'schema', 'string', 'number', 'boolean', 'true', 'false', 'null', 'None', 'value', 'data', 'error', 'authentication', 'SomeTokenType', 'provider-key', 'oauth-refresh', 'schema-definition'):
            text = 'token: ' + word
            self.assertEqual(r.text(text)[0], text)
        self.assertEqual(r.values, set())
        self.assertEqual(r.scrub('read error schema py.typed'), 'read error schema py.typed')

    def test_long_identifier_is_unchanged(self):
        text = 'x' * 100000 + '\ntoken: string\n'
        self.assertEqual(Redactor().text(text)[0], text)

    def test_secret_values_still_scrubbed_across_content_and_environment(self):
        r = Redactor()
        values = ['sk-ant-' + 'Z' * 24, 'aB7x9Q2zP4mN6rT8vW0y', 'canary-value-' + 'z' * 20]
        for secret in values:
            text, _ = r.text(json.dumps({'env': {'API_KEY': secret}}))
            self.assertNotIn(secret, text)
        text = json.dumps(r.scrub({'text': ' '.join(values), 'environment': {'OLLAMA_HOST': values[1]}}))
        for secret in values:
            self.assertNotIn(secret, text)

    def test_cline_style_paths_never_collide(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'types.ts').write_text('token: string\nsecret = read\npassword = schema\nkey = type\n')
            # Same basenames and type/word substrings across a large tree.
            for i in range(2300):
                folder = root / ('read' if i % 2 else 'schema') / str(i)
                folder.mkdir(parents=True)
                (folder/'py.typed').touch()
            b = loads(dumps(collect([root])))
            paths = [f['path'] for f in b['files']]
            self.assertEqual(len(paths), len(set(paths)))
            self.assertGreater(len(paths), 4500)
            self.assertFalse(any('[MASK' in p for p in paths))
            self.assertNotIn('[MASKED:literal]', dumps(b))

    def test_secret_paths_are_unique_and_references_consistent(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for i in range(2):
                secret = 'sk-ant-' + ('A' if i else 'B') * 24
                folder = root / secret
                folder.mkdir()
                (folder/'AGENTS.md').write_text('API_KEY="' + secret + '"')
            b = loads(dumps(collect([root])))
            self.assertEqual(len(b['files']), 5)
            self.assertEqual(len({f['path'] for f in b['files']}), 5)
            for rec in b['files'][1:]:
                self.assertIn('[MASKED:path-', rec['path'])
                self.assertNotIn('sk-ant-', rec['path'])
            other = collect([root])
            self.assertEqual(len(b['files']), len(other['files']))
            self.assertNotEqual([r['path'] for r in b['files']], [r['path'] for r in other['files']])
            self.assertNotEqual(dumps(b), dumps(other))  # per-collection private grouping key

    def test_tools_path_and_root_references_survive_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / ('sk-ant-' + 'C' * 24)
            root.mkdir()
            tools = root/'tools.json'
            tools.write_text('{}')
            b = loads(dumps(collect([root], tools_export=tools)))
            self.assertIn(b['inputs']['tools_path'], {f['path'] for f in b['files']})
            self.assertTrue(all(f['path'].startswith(b['scope']['roots'][0]) for f in b['files']))

    def test_scrub_does_not_cascade_or_rewrite_schema_keys(self):
        r = Redactor()
        secret = 'aB7x9Q2zP4mN6rT8vW0y'
        r.text('token="' + secret + '"')
        out = r.scrub({'status': 'read', 'kind': 'file', secret: secret + secret})
        self.assertEqual(out[secret], '[MASKED:literal]' * 2)
        self.assertEqual(out['status'], 'read')
        self.assertEqual(out['kind'], 'file')

    def test_npmrc_metadata_only_and_local_auth_detection(self):
        for content, label in [('registry=https://registry.npmjs.org/\n_authToken=\"\"\n_auth=\'\'\nusername=public\n', 'npmrc-auth-absent'), ('registry="https://registry.npmjs.org/"\n@scope:registry=https://example.test/\n# _auth=ignored\n', 'npmrc-auth-absent'),
                               ('//registry.npmjs.org/:_authToken=canary-test-12345\n', 'npmrc-auth-present'),
                               ('_auth=canary-test-12345\n', 'npmrc-auth-present'),
                               ('//registry.test/:_password=canary-test-12345\n', 'npmrc-auth-present')]:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as d:
                (Path(d)/'.npmrc').write_text(content)
                b = collect([d])
                rec = next(f for f in b['files'] if f['path'].endswith('/.npmrc'))
                self.assertEqual(rec['status'], 'secret')
                self.assertEqual(rec['text'], '')
                self.assertEqual(rec['credentials'], [{'line': 1, 'label': label}])
                self.assertNotIn('canary-test-12345', dumps(b))

    def test_optional_git_attributes_absent_or_present(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'.git/info').mkdir(parents=True)
            (root/'.git/config').write_text('[core]\nrepositoryformatversion=0\n')
            b = collect([root])
            self.assertFalse(any(f['status'] == 'error' for f in b['files']))
            self.assertFalse(any(f['path'].endswith('/info/attributes') for f in b['files']))
            (root/'.git/info/attributes').write_text('*.txt diff=unsafe\n')
            b = collect([root])
            self.assertTrue(any(f['path'].endswith('/info/attributes') and f['status'] == 'read' for f in b['files']))

    def test_dockerfiles_collected(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ('Dockerfile', 'Dockerfile.dev'):
                (Path(d)/name).write_text('FROM scratch\n')
            b = collect([d])
            self.assertTrue(all(f['status'] == 'read' for f in b['files'] if f['kind'] == 'file'))
