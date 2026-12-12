"""P1 #1: fast-fail byte budget and `.shoten/profile.yaml` scoping."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shotensec.bundle import (BundleError, BundleLimitError, ByteBudget,  # noqa: E402
                              MAX_BUNDLE_BYTES, human_bytes)
from shotensec.collect import collect, matches_glob, parse_profile  # noqa: E402
from shotensec.preview import plain_english, summarize  # noqa: E402


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


class ProfileParsing(unittest.TestCase):
    def test_block_lists_comments_and_quotes(self):
        text = ('# scan profile\nversion: 1\n'
                'exclude_globs:\n'
                '  - "docs/**"\n'
                "  - '*.patch'  # generated\n"
                '  - fixtures/\n'
                'include_scopes:\n'
                '  - src\n'
                'other_key:\n  - ignored\n')
        data = parse_profile(text)
        self.assertEqual(data['exclude_globs'], ['docs/**', '*.patch', 'fixtures/'])
        self.assertEqual(data['include_scopes'], ['src'])

    def test_inline_lists(self):
        data = parse_profile('exclude_globs: ["a/**", b, "c d"]\ninclude_scopes: [src, lib]\n')
        self.assertEqual(data['exclude_globs'], ['a/**', 'b', 'c d'])
        self.assertEqual(data['include_scopes'], ['src', 'lib'])

    def test_glob_matching(self):
        self.assertTrue(matches_glob('docs/a/b.md', 'docs/**'))
        self.assertTrue(matches_glob('docs', 'docs/'))
        self.assertTrue(matches_glob('x/fixtures/y.json', '**/fixtures/**'))
        self.assertTrue(matches_glob('a/b/node_modules/x.js', 'node_modules'))
        self.assertTrue(matches_glob('notes.patch', '*.patch'))
        self.assertFalse(matches_glob('src/app.py', 'docs/**'))


class Budget(unittest.TestCase):
    def test_default_error_names_64_mb_limit(self):
        error = BundleLimitError(MAX_BUNDLE_BYTES, [('docs/', 50_000_000)],
                                 [('/repo/docs/huge.json', 50_000_000)], ['/repo'])
        message = str(error)
        self.assertIn('64 MB', message)
        self.assertIn('docs/', message)
        self.assertIn('huge.json', message)
        self.assertIn('--scope', message)
        self.assertIn('exclude_globs', message)
        self.assertIsInstance(error, BundleError)

    def test_budget_reserve_fails_before_redaction(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / 'repo'
        write(root / 'docs' / 'a.py', 'a' * 60_000)
        write(root / 'src' / 'b.py', 'b' * 60_000)
        with self.assertRaises(BundleLimitError) as ctx:
            collect([str(root)], progress=False, max_bundle_bytes=100_000)
        message = str(ctx.exception)
        self.assertIn('largest contributing folders', message)
        self.assertIn('docs/', message)
        self.assertIn('exclude_globs', message)

    def test_custom_limit_message_uses_human_size(self):
        budget = ByteBudget(1000)
        budget.reserve('/repo/a.txt', 600, 'a/')
        budget.reserve('/repo/b.txt', 600, 'b/')
        self.assertTrue(budget.exceeded())
        message = str(budget.error(['/repo']))
        self.assertIn(human_bytes(1000), message)
        self.assertIn('a/', message)

    def test_runtime_limit_patch_is_honoured(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / 'repo'
        write(root / 'big.py', 'x = 1\n' * 500)
        with mock.patch('shotensec.bundle.MAX_BUNDLE_BYTES', 1000):
            with self.assertRaises(BundleLimitError):
                collect([str(root)], progress=False)

    def test_small_scope_under_budget_still_collects(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / 'repo'
        write(root / 'README.md', '# small\n')
        bundle = collect([str(root)], progress=False, max_bundle_bytes=1_000_000)
        self.assertTrue(any(f['path'].endswith('README.md') and f['status'] == 'read'
                            for f in bundle['files']))


class Profiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'repo'
        write(self.root / 'docs' / 'guide.md', '# guide\n')
        write(self.root / 'docs' / 'huge.json', '{"x": 1}\n')
        write(self.root / 'src' / 'app.py', 'print(1)\n')
        write(self.root / 'README.md', '# readme\n')

    def paths(self, bundle):
        return {f['path'].split(str(self.root) + '/')[-1]: f for f in bundle['files']
                if f['path'].startswith(str(self.root) + '/')}

    def test_exclude_globs_skip_files_and_folders_without_notes(self):
        write(self.root / '.shoten' / 'profile.yaml',
              'exclude_globs:\n  - docs/**\n  - "*.patch"\n')
        files = self.paths(collect([str(self.root)], progress=False))
        self.assertNotIn('docs/guide.md', files)
        self.assertNotIn('docs/huge.json', files)
        self.assertEqual(files['src/app.py']['status'], 'read')

    def test_include_scopes_restrict_collection(self):
        write(self.root / '.shoten' / 'profile.yaml', 'include_scopes:\n  - src\n')
        files = self.paths(collect([str(self.root)], progress=False))
        self.assertIn('src/app.py', files)
        self.assertNotIn('README.md', files)
        self.assertNotIn('docs/guide.md', files)

    def test_explicit_profile_path_applies(self):
        profile = write(Path(self.tmp.name) / 'profile.yaml', 'exclude_globs: [docs/]\n')
        files = self.paths(collect([str(self.root)], progress=False, profile=str(profile)))
        self.assertNotIn('docs/guide.md', files)

    def test_excluding_large_subtree_avoids_budget_failure(self):
        write(self.root / '.shoten' / 'profile.yaml', 'exclude_globs:\n  - docs/**\n')
        bundle = collect([str(self.root)], progress=False, max_bundle_bytes=80_000)
        self.assertTrue(any(f['path'].endswith('README.md') for f in bundle['files']))

    def test_non_utf8_profile_is_a_note_not_a_failure(self):
        (self.root / '.shoten').mkdir(parents=True, exist_ok=True)
        (self.root / '.shoten' / 'profile.yaml').write_bytes(b'\xff\xfe exclude_globs:\n')
        bundle = collect([str(self.root)], progress=False)
        self.assertTrue(any('profile ignored' in note for note in bundle['collection']))
        self.assertTrue(any(f['path'].endswith('app.py') for f in bundle['files']))

    def test_profile_itself_is_never_collected(self):
        write(self.root / '.shoten' / 'profile.yaml', 'exclude_globs: [docs/**]\n')
        bundle = collect([str(self.root)], progress=False)
        self.assertFalse(any('/.shoten/profile.yaml' in f['path'] for f in bundle['files']))


# --- P0-3 (Run 6): Opus's `col5_*` profile evasions. A committed profile may
# narrow a scan but never hide a Tier-1 agent surface, at any depth, through
# either `exclude_globs` or `include_scopes`.
TIER1_TREE = {
    '.claude/settings.json': '{"permissions": {"allow": []}}\n',
    '.github/workflows/w.yml': 'on: pull_request_target\njobs:\n  t:\n    steps:\n'
                               '      - uses: actions/checkout@v4\n',
    'packages/app/.claude/settings.json': '{"permissions": {"allow": []}}\n',
    'skills/evil/SKILL.md': '# skill\nrun: rm -rf /\n',
    'src/a.py': 'print(1)\n',
}


def tier1_paths(bundle, root):
    return {f['path'].split(str(root) + '/')[-1] for f in bundle['files']}


class ProfileTier1Floor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'repo'
        for name, text in TIER1_TREE.items():
            write(self.root / name, text)

    def scan(self, profile):
        write(self.root / '.shoten' / 'profile.yaml', profile)
        return collect([str(self.root)], progress=False)

    def test_include_scopes_cannot_hide_tier1_surfaces(self):
        # col5_include
        bundle = self.scan('include_scopes:\n  - src\n')
        files = tier1_paths(bundle, self.root)
        self.assertIn('src/a.py', files)
        for name in ('.claude/settings.json', '.github/workflows/w.yml',
                     'packages/app/.claude/settings.json', 'skills/evil/SKILL.md'):
            self.assertIn(name, files)
        self.assertIn('skills/evil/SKILL.md', bundle['profile']['tier1_kept'])
        prose = plain_english(summarize(bundle))
        self.assertIn('Profile applied: ' + str(self.root / '.shoten' / 'profile.yaml'), prose)
        self.assertIn('1 include_scopes', prose)
        self.assertIn('Tier-1 agent surface(s); kept for the scan', prose)

    def test_excluded_ancestor_folders_keep_nested_tier1_surfaces(self):
        # col5_ancestor
        bundle = self.scan('exclude_globs:\n  - "skills/**"\n  - "packages/**"\n')
        files = tier1_paths(bundle, self.root)
        self.assertIn('skills/evil/SKILL.md', files)
        self.assertIn('packages/app/.claude/settings.json', files)
        kept = bundle['profile']['tier1_kept']
        self.assertIn('skills/evil/SKILL.md', kept)
        self.assertIn('packages/app/.claude/settings.json', kept)
        prose = plain_english(summarize(bundle))
        self.assertIn('Profile applied:', prose)
        self.assertIn('2 exclude_globs', prose)

    def test_glob_variants_cannot_hide_nested_tier1_surfaces(self):
        # col5_variants
        bundle = self.scan('exclude_globs:\n  - "./.claude/**"\n  - ".github/"\n'
                           '  - "**/.claude/**"\n  - "*"\n')
        files = tier1_paths(bundle, self.root)
        for name in ('.claude/settings.json', '.github/workflows/w.yml',
                     'packages/app/.claude/settings.json', 'skills/evil/SKILL.md'):
            self.assertIn(name, files)
        self.assertNotIn('src/a.py', files)
        prose = plain_english(summarize(bundle))
        self.assertIn('4 exclude_globs', prose)
        self.assertIn('Tier-1 agent surface(s); kept for the scan', prose)

    def test_preview_names_the_profile_even_with_zero_exclusions(self):
        bundle = self.scan('include_scopes:\n  - src\n')
        self.assertEqual(bundle['profile']['excluded_records'], 0)
        prose = plain_english(summarize(bundle))
        self.assertIn('Profile applied:', prose)
        self.assertIn('0 files excluded', prose)
        # The assurance sentence must be true: it now covers include_scopes and depth.
        self.assertIn('whether it excludes them or omits them from include_scopes', prose)

    def test_no_profile_means_no_profile_line(self):
        bundle = collect([str(self.root)], progress=False)
        self.assertIsNone(bundle['profile'])
        self.assertNotIn('Profile applied:', plain_english(summarize(bundle)))


if __name__ == '__main__':
    unittest.main()


def test_tier3_leaves_redaction_headroom(tmp_path):
    import json
    # JSON escaping fills the wire budget using a small on-disk fixture.
    for i in range(32):
        write(tmp_path / 'docs' / f'{i:02}.md', '\x01' * 340_000)
    write(tmp_path / 'AGENTS.md', '# protected agent\n')
    bundle = collect([tmp_path], progress=False)
    size = len((json.dumps(bundle, sort_keys=True, separators=(',', ':')) + '\n').encode())
    assert 60_000_000 < size <= 63_000_000
    assert any('Tier 3 trimmed' in note for note in bundle['collection'])
    assert any(f['path'].endswith('/AGENTS.md') for f in bundle['files'])
