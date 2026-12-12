"""P2 #2/#3/#7: discoverable help, missing-git note, stderr-only progress."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shotensec.__main__ import collect_main, main  # noqa: E402
from shotensec.collect import collect  # noqa: E402


class Help(unittest.TestCase):
    def test_top_level_help_lists_commands_and_dry_run(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(['--help']), 0)
        text = out.getvalue()
        for word in ('login', 'whoami', 'logout', 'scan', '--dry-run'):
            with self.subTest(word=word):
                self.assertIn(word, text)

    def test_shotensec_help_path_is_identical(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(['-h']), 0)
        self.assertIn('whoami', out.getvalue())

    def test_collector_help_mentions_subcommands_and_dry_run(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stdout(out):
                collect_main(['--help'])
        self.assertEqual(ctx.exception.code, 0)
        text = out.getvalue()
        for word in ('login', 'whoami', 'logout', 'scan', '--dry-run'):
            self.assertIn(word, text)

    def test_scan_help_explains_confirmation(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stdout(out):
                main(['scan', '--help'])
        self.assertIn('--confirm-upload', out.getvalue())


class MissingGit(unittest.TestCase):
    def test_missing_git_records_collection_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            (root / '.git').mkdir(parents=True)
            (root / '.git' / 'config').write_text('[core]\n\trepositoryformatversion = 0\n')
            (root / 'app.py').write_text('print(1)\n')
            with mock.patch('shotensec.collect.shutil.which', return_value=None):
                bundle = collect([str(root)], progress=False)
        self.assertIn('git not found on PATH; tracked/ignored counts unavailable',
                      bundle['collection'])


class Progress(unittest.TestCase):
    def test_progress_is_stderr_only_and_stdout_stays_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            for i in range(6):
                (root / f'f{i}.py').write_text('x = 1\n')
            stream = io.StringIO()
            collect([str(root)], progress=True, progress_stream=stream,
                    progress_every=1, progress_interval=0)
            self.assertIn('collecting:', stream.getvalue())

            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    mock.patch('shotensec.cloud.Client.print_quota_best_effort', return_value=None):
                self.assertEqual(collect_main(['--scope', str(root), '--dry-run',
                                               '--profile', str(root / 'none.yaml')]), 0)
            self.assertEqual(json.loads(out.getvalue())['schema_version'], 1)
            # Nothing but collection failure text may reach stderr; a clean dry-run is silent.
            self.assertEqual(err.getvalue(), '')


if __name__ == '__main__':
    unittest.main()
