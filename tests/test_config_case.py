"""AI-layer discovery is conservative across case conventions, paths stay exact."""
import json
from pathlib import Path
import tempfile
import unittest

from shotensec.collect import ai_layer_path, collect


class ConfigCase(unittest.TestCase):
    def test_directory_case_is_collected_without_merging(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            names = ('.CLAUDE/SETTINGS.JSON', '.claude/Settings.json', '.claude/settings.json',
                     '.CoDeX/CONFIG.TOML')
            for name in names:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('{}' if path.suffix.lower() == '.json' else 'sandbox_mode = "read-only"\n')
            bundle = collect([root], home=False, system=False, scope_mode='ai-layer')
            records = {r['path']: r for r in bundle['files']}
            for name in names:
                with self.subTest(path=name):
                    self.assertTrue(ai_layer_path(name))
                    self.assertEqual(records[str(root / name)]['status'], 'read')

    def test_near_directory_names_stay_unrelated(self):
        for name in ('.CLAUDE-backup/SETTINGS.JSON', 'application/Settings.json', '.CODEX-old/CONFIG.TOML'):
            with self.subTest(path=name):
                self.assertFalse(ai_layer_path(name))
