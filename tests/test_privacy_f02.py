"""Privacy regressions: synthetic credentials must be masked before upload;
code/type words must remain unchanged."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shotensec.privacy import Redactor
from shotensec.collect import collect
from shotensec.bundle import dumps

# Deliberately generated fixture; never a provider-issued credential.
STRIPE = 'sk_live_' + 'a1B2' * 8
JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.abcDEF123ghiJKL456'

# Audit R13: (input text, secret that must not survive)
R13 = {
    'short_password': ('password: "Summer2024!"', 'Summer2024!'),
    'alpha_passphrase': ('db_password = "CorrectHorseBatteryStaple"', 'CorrectHorseBatteryStaple'),
    'stripe_bare': ('export PAY=' + STRIPE, STRIPE),
    'stripe_env_name': (json.dumps({'env': {'STRIPE_SK': STRIPE}}), STRIPE),
    'jwt_service_role': ('SUPABASE_SERVICE_ROLE=' + JWT, JWT),
    'mcp_arg_flag': ('{"args": ["--key", "Zx9Qw7Er5Ty3Ui1Op0AsDfGh"]}', 'Zx9Qw7Er5Ty3Ui1Op0AsDfGh'),
    'google_key_header': ('{"headers": {"X-Goog-Api-Key": "AIzaSyA1234567890abcdefghijklmnopqrstu"}}',
                          'AIzaSyA1234567890abcdefghijklmnopqrstu'),
}

MORE = {
    'stripe_restricted': ('k = "rk_test_' + 'a1B2' * 6 + '"', 'rk_test_' + 'a1B2' * 6),
    'stripe_webhook': ('WH=whsec_' + 'Ab3' * 10, 'whsec_' + 'Ab3' * 10),
    'jwt_bare_in_prose': ('use ' + JWT + ' as bearer', JWT),
    'gitlab': ('x glpat-' + 'Ab1_' * 6, 'glpat-' + 'Ab1_' * 6),
    'npm': ('//r/:x npm_' + 'A1b2C3' * 6, 'npm_' + 'A1b2C3' * 6),
    'aws_sts': ('id ASIA' + 'ABCDEFGHIJKLMNOP', 'ASIAABCDEFGHIJKLMNOP'),
    'slack_xoxe': ('xoxe-1-' + 'abcDEF123' * 3, 'xoxe-1-' + 'abcDEF123' * 3),
    'slack_webhook': ('url: https://hooks.slack.com/services/T000/B000/' + 'Xy9' * 8,
                      'https://hooks.slack.com/services/T000/B000/' + 'Xy9' * 8),
    'flag_pass_eq': ('mysql --pass=hunter2xyz', 'hunter2xyz'),
    'flag_pwd': ('tool --pwd s3cr3tValue1', 's3cr3tValue1'),
    'flag_auth_array': ('{"args": ["--auth", "Tk_9fj2kd93kd02"]}', 'Tk_9fj2kd93kd02'),
    'env_opaque_value': ('{"env": {"MY_THING": "Q7w8E9r0T1y2U3i4"}}', 'Q7w8E9r0T1y2U3i4'),
    'yaml_short_password': ('db:\n  password: abc123!\n', 'abc123!'),
    'passphrase_key': ('PASSPHRASE="purple monkey dishwasher"', None),   # spaces: see note
    'numeric_password': ('password: 84720193', '84720193'),
}


class F02Regression(unittest.TestCase):
    def assertMasked(self, text, secret):
        out, _ = Redactor().text(text)
        self.assertNotEqual(out, text)   # numeric values are replaced by 0, others by a MASK marker
        if secret:
            self.assertNotIn(secret, out)

    def test_every_audit_r13_case_is_masked(self):
        for name, (text, secret) in R13.items():
            with self.subTest(name):
                self.assertMasked(text, secret)

    def test_additional_secret_shapes_are_masked(self):
        for name, (text, secret) in MORE.items():
            if secret is None:
                continue
            with self.subTest(name):
                self.assertMasked(text, secret)

    def test_pattern_hits_are_reported_as_credentials(self):
        for text, label in ((STRIPE, 'stripe'), (JWT, 'jwt'), ('glpat-' + 'Ab1_' * 6, 'gitlab')):
            with self.subTest(label):
                _, obs = Redactor().text('x ' + text)
                self.assertIn(label, {o['label'] for o in obs})

    def test_keyed_secret_is_scrubbed_everywhere_in_the_bundle(self):
        r = Redactor()
        r.text('password: "Summer2024!"')
        out = json.dumps(r.scrub({'text': 'echo Summer2024! > log', 'environment': {'X': 'Summer2024!'}}))
        self.assertNotIn('Summer2024!', out)

    def test_short_keyed_values_are_not_learned_globally(self):
        r = Redactor()
        out, _ = r.text('password: "abc123!"')
        self.assertNotIn('abc123!', out)
        self.assertEqual(r.keyed, set())       # < 8 chars: masked in place, not scrubbed bundle-wide

    def test_type_words_placeholders_and_code_refs_survive(self):
        keep = ['password: string', 'password = schema', 'secret = read', 'token: SomeTokenType',
                'password: ${DB_PASSWORD}', 'password: "<your password>"', 'password = os.environ.get("PW")',
                'password: process.env.DB_PASS', 'password_file: /run/secrets/pg_password',
                'secretName: my-db-secret', 'max_tokens: 4096', 'token_type: bearer', 'password: changeme',
                'api_key: $OPENAI_API_KEY', 'password_min_length: 12', 'auth: true',
                '"args": ["--key-file", "/etc/key.pem"]']
        for text in keep:
            with self.subTest(text):
                r = Redactor()
                self.assertEqual(r.text(text)[0], text)
                self.assertEqual(r.values | r.keyed, set())

    def test_benign_env_values_survive(self):
        text = json.dumps({'env': {'NODE_ENV': 'production', 'PORT': '8080', 'DEBUG': 'true',
                                   'OLLAMA_HOST': 'http://localhost:11434', 'HOST': 'localhost:11434',
                                   'HOME_DIR': '/home/user', 'TOKEN': '${GITHUB_TOKEN}'}})
        self.assertEqual(Redactor().text(text)[0], text)

    def test_collected_mcp_config_never_carries_the_audit_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / '.mcp.json').write_text(json.dumps({'mcpServers': {
                'pay': {'command': 'npx', 'args': ['pay-mcp', '--key', 'Zx9Qw7Er5Ty3Ui1Op0AsDfGh'],
                        'env': {'STRIPE_SK': STRIPE, 'SUPABASE_SERVICE_ROLE': JWT}}}}))
            (root / 'config.yaml').write_text('db:\n  password: "Summer2024!"\n  db_password: CorrectHorseBatteryStaple\n')
            text = dumps(collect([root]))
            for secret in (STRIPE, JWT, 'Zx9Qw7Er5Ty3Ui1Op0AsDfGh', 'Summer2024!', 'CorrectHorseBatteryStaple'):
                self.assertNotIn(secret, text)


if __name__ == '__main__':
    unittest.main()
