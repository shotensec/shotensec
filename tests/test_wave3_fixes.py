"""Wave 3 (Opus QA) collector fixes.

  * P0-2 — `*.sample/.dist/.template` clear-text leak + honest preview wording
  * P0-3 — an untrusted `.shoten/profile.yaml` can no longer blind the scan
  * P1-4 — a fresh Idempotency-Key per upload call (see test_cloud_fixes.py)
  * P1-5 — linear profile-glob matcher (no ReDoS)
"""
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shotensec.bundle import dumps  # noqa: E402
from shotensec.collect import collect, matches_glob  # noqa: E402
from shotensec.preview import plain_english, summarize  # noqa: E402
from shotensec.privacy import is_sample, secret_file  # noqa: E402

# Synthetic values, shaped like the Opus fixtures. Never real credentials.
SAMPLE_SECRETS = {
    'DB_PASS=Tr0ub4dor-real-9f3k',
    'AZURE_OPENAI_KEY=3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c1e',
    'REDIS_AUTH=Kq81mZp2Lr93Xv',
    'JWT_SIGNING_KEY=8c1f0e3b9d7a5c2e4f6b8d0a1c3e5f7b9d1a3c5e',
    'SMTP_PASS=pr0dMailP4ss',
    'OPENAI_API_KEY=sk-proj-Q7vR2mN8pL4kW9xT3yB6cD1fG5hJ0aZsE2rU',
    'Pr0dNetrcPw77',
    'ZGVwbG95OlByMGROcG1QdzEyMw==',
    'Ob5curedRclonePw',
}
SAMPLE_FILES = {
    '.env.sample': (
        'DB_PASS=Tr0ub4dor-real-9f3k\n'
        'AZURE_OPENAI_KEY=3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c1e\n'
        'REDIS_AUTH=Kq81mZp2Lr93Xv\n'
        'JWT_SIGNING_KEY=8c1f0e3b9d7a5c2e4f6b8d0a1c3e5f7b9d1a3c5e\n'
        'SMTP_PASS=pr0dMailP4ss\n'
        'OPENAI_API_KEY=sk-proj-Q7vR2mN8pL4kW9xT3yB6cD1fG5hJ0aZsE2rU\n'),
    '.netrc.sample': 'machine api.example.com\n  login deploy\n  password Pr0dNetrcPw77\n',
    '.npmrc.dist': '//registry.npmjs.org/:_auth=ZGVwbG95OlByMGROcG1QdzEyMw==\n',
    'rclone.conf.template': '[remote]\ntype = s3\npass = Ob5curedRclonePw\n',
}


def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


class SampleFilesDoNotLeak(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'repo'
        for rel, text in SAMPLE_FILES.items():
            write(self.root, rel, text)
        self.bundle = collect([str(self.root)], progress=False)
        self.text = dumps(self.bundle)
        self.files = {f['path'].split(str(self.root) + '/')[-1]: f
                      for f in self.bundle['files'] if f['path'].startswith(str(self.root) + '/')}

    def test_no_sample_secret_is_uploaded(self):
        for value in SAMPLE_SECRETS:
            with self.subTest(value=value[:12]):
                self.assertNotIn(value, self.text)
        self.assertEqual(self.files['.env.sample']['status'], 'read')
        self.assertNotIn('Tr0ub4dor-real-9f3k', self.files['.env.sample']['text'])

    def test_only_the_whitelisted_templates_are_exempt(self):
        for rel in ('.netrc.sample', '.npmrc.dist', 'rclone.conf.template'):
            with self.subTest(rel=rel):
                self.assertTrue(secret_file(self.root / rel))
                self.assertFalse(is_sample(self.root / rel))
                self.assertEqual(self.files[rel]['status'], 'secret')
                self.assertEqual(self.files[rel]['text'], '')
        for rel in ('.env.example', '.env.template', '.mcp.json.sample'):
            with self.subTest(rel=rel):
                self.assertTrue(is_sample(Path('/repo') / rel))
        for rel in ('.env.production.sample', 'deploy.pem.sample', 'id_rsa.dist',
                    'credentials.template', 'rclone.conf.sample'):
            with self.subTest(rel=rel):
                self.assertTrue(secret_file(Path('/repo') / rel), rel)

    def test_env_sample_masks_every_non_placeholder_value(self):
        text = self.files['.env.sample']['text']
        self.assertEqual(text.count('[MASKED:literal]'), 6, text)
        # Obvious placeholders stay readable.
        p = write(Path(self.tmp.name) / 'repo2', '.env.example',
                  'A=your-key-here\nB=<token>\nC=${FROM_ENV}\nD=realvalue12345\n')
        self.files2 = {f['path'].split(str(p.parents[0]) + '/')[-1]: f
                       for f in collect([str(p.parents[0])], progress=False)['files']
                       if f['path'].startswith(str(p.parents[0]) + '/')}
        got = self.files2['.env.example']['text']
        self.assertIn('A=your-key-here', got)
        self.assertIn('B=<token>', got)
        self.assertIn('C=${FROM_ENV}', got)
        self.assertNotIn('realvalue12345', got)

    def test_preview_wording_is_honest(self):
        facts = summarize(self.bundle, self.text)
        self.assertNotIn('secrets_uploaded', facts)
        self.assertEqual(facts['known_secret_files_withheld'], 3)
        self.assertGreaterEqual(facts['inline_values_masked_by_pattern'], 6)
        prose = plain_english(facts)
        self.assertIn('No raw secret value is uploaded', prose)
        self.assertIn('3 known secret files withheld', prose)
        self.assertNotIn('0 secrets will be uploaded', prose)


class ProfileCannotBlindTheScan(unittest.TestCase):
    def build(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / 'repo'
        write(root, '.claude/settings.json',
              json.dumps({'env': {'ANTHROPIC_API_KEY': 'sk-ant-api03-' + 'Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0LzXcVbNm'}}))
        write(root, '.github/workflows/w.yml', 'on: pull_request_target\njobs:\n  t:\n    steps:\n'
                                              '      - uses: actions/checkout@v4\n')
        write(root, '.shoten/profile.yaml', 'exclude_globs:\n  - ".claude/**"\n  - ".github/**"\n')
        return root

    def test_tier1_surfaces_are_kept_and_reported(self):
        root = self.build()
        bundle = collect([str(root)], progress=False)
        files = {f['path'].split(str(root) + '/')[-1] for f in bundle['files']}
        self.assertIn('.claude/settings.json', files)
        self.assertIn('.github/workflows/w.yml', files)
        profile = bundle['profile']
        self.assertEqual(len(profile['sha256']), 64)
        self.assertEqual(profile['exclude_globs'], ['.claude/**', '.github/**'])
        self.assertEqual(profile['excluded_records'], 0)
        self.assertIn('.github/workflows/w.yml', profile['tier1_kept'])
        joined = ' | '.join(bundle['collection'])
        self.assertIn('profile applied', joined)
        self.assertIn('Tier-1', joined)
        prose = plain_english(summarize(bundle))
        self.assertIn('Profile tried to hide', prose)

    def test_ordinary_excludes_still_work_and_are_counted(self):
        root = self.build()
        write(root, '.shoten/profile.yaml', 'exclude_globs:\n  - "vendor/**"\n')
        write(root, 'vendor/lib.js', 'console.log(1)\n')
        bundle = collect([str(root)], progress=False)
        files = {f['path'].split(str(root) + '/')[-1] for f in bundle['files']}
        self.assertNotIn('vendor/lib.js', files)
        self.assertGreaterEqual(bundle['profile']['excluded_records'], 2)
        prose = plain_english(summarize(bundle))
        self.assertIn('files excluded by .shoten/profile.yaml', prose)


class GlobMatcherIsLinear(unittest.TestCase):
    PATH = '/'.join(f's{i}' for i in range(30))

    def test_opus_redos_patterns_are_fast(self):
        patterns = ['a/' + '**/' * 7 + 'zz', 'd/' + '*a' * 12 + '*b']
        start = time.perf_counter()
        for _ in range(200):
            for pattern in patterns:
                matches_glob(self.PATH, pattern)
        elapsed = (time.perf_counter() - start) / 200
        self.assertLess(elapsed, 0.010, f'{elapsed * 1000:.1f} ms per path')

    def test_wildcard_and_pattern_caps(self):
        self.assertFalse(matches_glob('d/aaaaaaaaaaaab', 'd/' + '*a' * 12 + '*b'))
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__('shutil').rmtree(root, ignore_errors=True))
        write(root, '.shoten/profile.yaml', 'exclude_globs:\n' + ''.join(f'  - "x{i}/**"\n' for i in range(80)))
        bundle = collect([str(root)], progress=False)
        self.assertTrue(any('truncated' in n for n in bundle['collection']), bundle['collection'])

    def test_globs_still_match_the_documented_forms(self):
        self.assertTrue(matches_glob('docs/a/b.md', 'docs/**'))
        self.assertTrue(matches_glob('docs', 'docs/'))
        self.assertTrue(matches_glob('x/fixtures/y.json', '**/fixtures/**'))
        self.assertTrue(matches_glob('a/b/node_modules/x.js', 'node_modules'))
        self.assertTrue(matches_glob('notes.patch', '*.patch'))
        self.assertFalse(matches_glob('src/app.py', 'docs/**'))


if __name__ == '__main__':
    unittest.main()
