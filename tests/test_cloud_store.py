"""Credential store and client config for `shotensec login` (no network)."""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shotensec import cloud  # noqa: E402
from shotensec.__main__ import main  # noqa: E402

CREDS = {'access_token': 'shoten_at_' + 'a' * 16 + '_' + 'b' * 64, 'refresh_token': 'shoten_rt_x',
         'access_expires_at': 9999999999}


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / 'shotensec'
        self.env = {'SHOTENSEC_CONFIG_DIR': str(self.dir)}

    def test_save_is_0600_in_0700_dir_and_roundtrips(self):
        path = cloud.save_credentials(CREDS, self.env)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.dir.stat().st_mode), 0o700)
        self.assertEqual(cloud.load_credentials(self.env), CREDS)
        self.assertEqual([p.name for p in self.dir.iterdir()], ['credentials.json'])  # no temp left

    def test_group_readable_file_is_refused(self):
        path = cloud.save_credentials(CREDS, self.env)
        os.chmod(path, 0o644)
        with self.assertRaises(cloud.CloudError) as ctx:
            cloud.load_credentials(self.env)
        self.assertEqual(ctx.exception.code, 'unsafe_credentials')

    def test_symlinked_file_and_dir_are_refused(self):
        self.dir.mkdir(mode=0o700)
        target = Path(self.tmp.name) / 'elsewhere.json'
        target.write_text(json.dumps(CREDS)); os.chmod(target, 0o600)
        (self.dir / 'credentials.json').symlink_to(target)
        with self.assertRaises(cloud.CloudError):
            cloud.load_credentials(self.env)
        link_dir = Path(self.tmp.name) / 'linkdir'
        link_dir.symlink_to(Path(self.tmp.name))
        with self.assertRaises(cloud.CloudError):
            cloud.save_credentials(CREDS, {'SHOTENSEC_CONFIG_DIR': str(link_dir)})

    def test_xdg_default_location(self):
        self.assertEqual(cloud.config_dir({'XDG_CONFIG_HOME': '/x/cfg'}), Path('/x/cfg/shotensec'))
        self.assertEqual(cloud.config_dir({}), Path.home() / '.config' / 'shotensec')

    def test_api_url_must_be_https_except_localhost(self):
        self.assertEqual(cloud.api_base({}), 'https://api.shotensec.com')
        self.assertEqual(cloud.api_base({'SHOTEN_API_URL': 'http://127.0.0.1:8000/'}), 'http://127.0.0.1:8000')
        with self.assertRaises(cloud.CloudError):
            cloud.api_base({'SHOTEN_API_URL': 'http://api.shotensec.com'})

    def test_env_key_must_look_like_a_key(self):
        client = cloud.Client(env={'SHOTEN_API_KEY': 'not-a-key'}, transport=lambda *a: (500, {}))
        with self.assertRaises(cloud.CloudError) as ctx:
            client.auth_token()
        self.assertEqual(ctx.exception.code, 'invalid_api_key_env')

    def test_legacy_flag_form_still_collects(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'CLAUDE.md').write_text('hi\n')
            out = Path(self.tmp.name) / 'b.json'
            self.assertEqual(main(['--scope', d, '--out', str(out)]), 0)
            self.assertEqual(main(['collect', '--scope', d, '--out', str(out) + '2']), 0)
            self.assertEqual(json.loads(out.read_text())['schema_version'], 1)


if __name__ == '__main__':
    unittest.main()
