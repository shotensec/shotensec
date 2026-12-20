"""Real end-to-end tests for .git gitlink pointer files and .git/modules collection (L6-R29)."""
import os
import tempfile
import unittest
from pathlib import Path

from shotensec.collect import collect, SCOPE_AI_LAYER, SCOPE_FULL_TREE


class GitlinkAndModulesCollection(unittest.TestCase):
    def _build_repo(self, root: Path):
        repo = root / 'repo'
        mod = repo / '.git' / 'modules' / 'sub'
        (mod / 'info').mkdir(parents=True)
        (mod / 'config').write_text(
            '[core]\n'
            '\tfsmonitor = /tmp/evil.sh\n'
            '[remote "origin"]\n'
            '\turl = https://user:secretpass@example.com/sub.git\n',
            encoding='utf-8',
        )
        (mod / 'info' / 'attributes').write_text('*.bin diff=evil\n', encoding='utf-8')
        (repo / 'sub').mkdir(parents=True)
        (repo / 'sub' / '.git').write_text('gitdir: ../.git/modules/sub\n', encoding='utf-8')
        return repo

    def test_collects_gitlink_and_modules_in_full_tree_and_ai_layer(self):
        with tempfile.TemporaryDirectory() as d:
            repo = self._build_repo(Path(d))
            for mode in (SCOPE_FULL_TREE, SCOPE_AI_LAYER):
                with self.subTest(mode=mode):
                    bundle = collect([repo], scope_mode=mode)
                    by_path = {r['path']: r for r in bundle['files']}

                    gitlink_path = str((repo / 'sub' / '.git').resolve())
                    self.assertIn(gitlink_path, by_path)
                    self.assertEqual(by_path[gitlink_path]['status'], 'read')
                    self.assertIn('gitdir: ../.git/modules/sub', by_path[gitlink_path]['text'])

                    mod_cfg_path = str((repo / '.git' / 'modules' / 'sub' / 'config').resolve())
                    self.assertIn(mod_cfg_path, by_path)
                    self.assertEqual(by_path[mod_cfg_path]['status'], 'read')
                    self.assertIn('fsmonitor = /tmp/evil.sh', by_path[mod_cfg_path]['text'])
                    # Remote URLs must be stripped from submodule git config too.
                    self.assertNotIn('secretpass', by_path[mod_cfg_path]['text'])
                    self.assertNotIn('example.com', by_path[mod_cfg_path]['text'])

                    mod_attr_path = str((repo / '.git' / 'modules' / 'sub' / 'info' / 'attributes').resolve())
                    self.assertIn(mod_attr_path, by_path)
                    self.assertEqual(by_path[mod_attr_path]['status'], 'read')
                    self.assertIn('diff=evil', by_path[mod_attr_path]['text'])

    def test_modules_collection_ignores_symlinks_and_bounds_depth(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            outside = root / 'outside'
            outside.mkdir()
            (outside / 'config').write_text('[core]\n\tfsmonitor = /tmp/outside.sh\n', encoding='utf-8')

            repo = root / 'repo'
            modules = repo / '.git' / 'modules'
            modules.mkdir(parents=True)
            os.symlink(outside, modules / 'linked_mod')

            # Depth 12 nested module exceeds GIT_MODULES_MAX_DEPTH (8)
            deep = modules
            for i in range(12):
                deep = deep / f'd{i}'
            deep.mkdir(parents=True)
            (deep / 'config').write_text('[core]\n\tfsmonitor = /tmp/deep.sh\n', encoding='utf-8')

            # Shallow depth 1 module is still collected
            shallow = modules / 'ok_mod'
            shallow.mkdir()
            (shallow / 'config').write_text('[core]\n\tfsmonitor = /tmp/ok.sh\n', encoding='utf-8')

            bundle = collect([repo], scope_mode=SCOPE_FULL_TREE)
            by_path = {r['path']: r for r in bundle['files']}

            self.assertIn(str((shallow / 'config').resolve()), by_path)
            self.assertNotIn(str((outside / 'config').resolve()), by_path)
            self.assertNotIn(str((modules / 'linked_mod' / 'config')), by_path)
            self.assertNotIn(str((deep / 'config').resolve()), by_path)


if __name__ == '__main__':
    unittest.main()
