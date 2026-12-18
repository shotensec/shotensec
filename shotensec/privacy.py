"""Local privacy filtering. Does not assess security or load private rules."""
import re
import base64
import json
import hashlib
import secrets
import hmac
import math
from collections import Counter

SECRET_NAMES = {
    '.env', 'credentials', 'id_rsa', 'id_ed25519', 'id_ecdsa',
    '.npmrc', '.pypirc', '.netrc',
    'service-account.json', 'service_account.json',
    '.git-credentials', 'credentials.json', '.credentials.json',
    'secrets.json', 'auth.json', 'rclone.conf',
    '.envrc',  # direnv: exported credentials; presence only
}
SECRET_SUFFIXES = {'.pem', '.key', '.p12', '.pfx'}
# Inert templates are documentation, not live credentials. The exemption is
# deliberately narrow (P0-2, Wave 3 audit): only these exact names are read as
# text. A trailing `.sample`/`.dist`/`.template` never makes a known credential
# file safe.
SAMPLE_NAMES = frozenset({'.env.example', '.env.sample', '.env.template', '.mcp.json.sample'})
# Families that stay hard-withheld regardless of suffix (`.netrc.sample`,
# `rclone.conf.template`, `id_rsa.dist`, `deploy.pem.sample`, …).
HARD_SECRET_PREFIXES = ('credentials.', 'service-account', 'service_account', 'secrets.json',
                        'auth.json', '.git-credentials', '.envrc',
                        '.netrc', '.npmrc', '.pypirc', 'rclone.conf', 'id_')
NON_SECRET_NAMES = {
    'tokens.json', 'design-tokens.json', 'tokenizer.json',
    'tokenizer_config.json', 'special_tokens_map.json',
}
KEY = (r'(?:[\w.-]*(?:api[-_]?key|secret|token|password|passwd|passphrase|private[-_]?key|access[-_]?key|'
       r'credential|[_-](?:key|auth|cookie)(?![\w.-])|service[-_]?role|_sk(?![A-Za-z0-9]))[\w.-]*|authorization|cookie)')
SENSITIVE_KEY = re.compile(KEY, re.I)
PATTERNS = [
    ('anthropic', r'sk-ant-[A-Za-z0-9_-]{20,}'),
    ('openai', r'sk-(?:proj-)?[A-Za-z0-9_-]{20,}'),
    ('github', r'gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}'),
    ('aws-access-key', r'(?:AKIA|ASIA)[0-9A-Z]{16}'),
    ('slack', r'xox[a-z]-[A-Za-z0-9-]{10,}'),
    ('slack-webhook', r'https://hooks\.slack\.com/services/[A-Za-z0-9_/-]{20,}'),
    ('stripe', r'\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|\bwhsec_[A-Za-z0-9]{24,}'),
    ('jwt', r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'),
    ('gitlab', r'\bglpat-[A-Za-z0-9_-]{20,}'),
    ('npm', r'\bnpm_[A-Za-z0-9]{36}\b'),
    ('google-api', r'AIza[0-9A-Za-z_-]{35}'),
    ('perplexity', r'\bpplx-[A-Za-z0-9_-]{20,}'),
    ('tavily', r'\btvly-[A-Za-z0-9_-]{20,}'),
    ('huggingface', r'hf_[A-Za-z0-9]{30,}'),
    ('private-key', r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)'),
]
PATTERNS = [(label, re.compile(rx)) for label, rx in PATTERNS]
# Necessary literal prefixes only: absence proves that a regex cannot match.
PATTERN_HINTS = {
    'anthropic': ('sk-ant-',), 'openai': ('sk-',),
    'github': ('ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'),
    'aws-access-key': ('AKIA', 'ASIA'), 'slack': ('xox',),
    'slack-webhook': ('https://hooks.slack.com/services/',),
    'stripe': ('sk_live_', 'sk_test_', 'rk_live_', 'rk_test_', 'whsec_'),
    'jwt': ('eyJ',), 'gitlab': ('glpat-',), 'npm': ('npm_',),
    'google-api': ('AIza',), 'huggingface': ('hf_',),
    'perplexity': ('pplx-',), 'tavily': ('tvly-',),
    'private-key': ('-----BEGIN ',),
}

ASSIGN = re.compile(r'''(?i)(?<![\w.-])(["']?''' + KEY + r'''["']?\s*[:=]\s*)(?:"((?:\\.|[^"\\\n])*)"|'([^'\n]*)'|((?![\[{])[^\s,;}\n"'`]+))''')
ASSIGN_START = re.compile(r'''(?<![\w.-])["']?[\w.-]+["']?\s*[:=]\s*''')
# Bare --key/--pass/--pwd/--auth carry secrets in MCP server args too (F02).
FLAG_NAME = r'(?:' + KEY + r'|(?:key|pass|pwd|auth)(?![\w-]))'
FLAG = re.compile(r'(?i)(--' + FLAG_NAME + r'(?:=|\s+))([^\s"\'`]+)')
# Match shell assignments/flags within serialized strings without decoding the
# surrounding document (which would change quoting, offsets and line numbers).
INLINE_VALUE = r"""(?:(?P<quote>\\*["'])(?P<quoted>[^\n]*?)(?P=quote)|(?P<bare>[^\s,;}\n"'`\\]+))"""
INLINE_PREFIX = r"(?i)(?<![\w.-])(?P<prefix>(?P<name>[\w.-]+)\s*=\s*|--(?P<flag>[\w-]+)(?:=|[ \t]+))"
INLINE_START = re.compile(INLINE_PREFIX)
INLINE = re.compile(INLINE_PREFIX + INLINE_VALUE)


URL_AUTH = re.compile(r'(\b[a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@]+)@')
URL_QUERY_SECRET = re.compile(r'''(?i)([?&](?:[\w.-]*(?:api[-_]?key|token|secret|password)[\w.-]*|key)=)([^&#\s"'<>`]+)''')
BEARER = re.compile(r'(?i)(\b(?:Bearer|Basic)\s+)([A-Za-z0-9._~+|/-]+=*)')
# Recover partial masks from older collectors or earlier shape-specific passes.
MASK_PIPE_RESIDUE = re.compile(r'(\[MASK[^\]\r\n]*\])\|([A-Za-z0-9]{12,}[A-Za-z0-9._~+|/=-]*)')


# Values the bundle contract constrains; redaction may not rewrite them.
PROTECTED_FIELDS = frozenset({'status', 'kind', 'schema_version', 'id'})
PATH_FIELDS = frozenset({'path', 'root', 'roots', 'home_path', 'tools_path', 'startup_files', 'config'})


def secret_literal(value):
    # Assignment names are only hints: TypeScript types and identifiers are not secrets.
    if placeholder(value):
        return False
    if any(rx.fullmatch(value) for _, rx in PATTERNS):
        return True
    if len(value) < 12:
        return False
    if value.startswith(('[MASK', '${')) or re.search(r'\s|[(){}<>]', value):
        return False
    counts = Counter(value)
    entropy = -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())
    if re.fullmatch(r'[A-Za-z_][A-Za-z_.]*', value):
        return len(value) >= 16 and value.islower() and entropy >= 3.8
    # Hyphenated English labels (provider-key, oauth-refresh) are identifiers
    # too. Require digits/symbols or a long opaque run, not separators alone.
    opaque_run = len(value) >= 20 and bool(re.search(r'([A-Za-z0-9])\1{7,}', value))
    shaped = bool(re.search(r'\d|[^A-Za-z0-9_.-]', value)) or opaque_run
    return bool(re.search(r'[A-Za-z]', value)) and shaped and (entropy >= 3 or opaque_run)


# 0.2.5 (Akai Tek Labs / OWASP BLT audit): a value learned under a sensitive key
# name was scrubbed from every file in the bundle. An ordinary word such as
# `wrangler` (`password: wrangler`) then replaced `bunx wrangler dev`,
# `wrangler.toml` and `cli-wrangler` 809 times across 320 files. Only shaped or
# high-entropy values are evidence of a secret wherever they appear; plain words
# and host:port values stay masked where they were assigned and elsewhere in
# that same file, never bundle-wide.
LOW_ENTROPY_WORD = re.compile(r'[A-Za-z]+(?:[-_.][A-Za-z]+)*')
HOST_PORT = re.compile(r'[A-Za-z0-9.-]+:\d{2,5}')
# 0.2.6 (Akai Tek Labs 0.2.5 re-test): `owasp-blt/blt` passed secret_literal
# (the `/` counted as a symbol, entropy 3.2) and was scrubbed bundle-wide,
# including inside 45 GitLab issue URLs. Repository slugs and relative paths
# made of plain words are identifiers, not secret shapes.
SLUG_PATH = re.compile(r'(?:\.{1,2}/|~/|/)?\.?[A-Za-z0-9][\w.-]*(?:/\.?[A-Za-z0-9][\w.-]*){1,7}/?')
PLAIN_WORD = re.compile(r'[a-z]+\d{0,4}|[A-Z][a-z]+|[A-Z]+|\d{1,4}')


def plain_slug(value):
    """True for `org/repo`, `src/app/views.py`: every segment made of plain words.

    Base64 keys with `/` fail: their segments mix case inside a word
    (`wJalrXUtnFEMI`) or carry long opaque runs.
    """
    if not SLUG_PATH.fullmatch(value):
        return False
    for segment in re.split(r'/+', value.strip('/~.')):
        if not segment or segment in ('.', '..'):
            continue
        words = [w for w in re.split(r'[-_.]+', segment) if w]
        # Every segment needs letters: `Summer/2024` stays a credential shape.
        if not words or not all(PLAIN_WORD.fullmatch(w) for w in words) or any(secret_literal(w) for w in words) \
                or not re.search(r'[A-Za-z]', segment):
            return False
    return True


def global_literal(value):
    """True when a learned value may be scrubbed from every file (cross-file)."""
    v = value.strip()
    if len(v) < 8 or placeholder(v):
        return False
    if any(rx.fullmatch(v) for _, rx in PATTERNS):
        return True
    if HOST_PORT.fullmatch(v) or plain_slug(v):
        return False
    if LOW_ENTROPY_WORD.fullmatch(v):
        # Letters and separators only: a word, tool or identifier. Only a long,
        # high-entropy all-lowercase passphrase (secret_literal) is promoted.
        return secret_literal(v)
    if secret_literal(v):
        return True
    # A short keyed password with digits or symbols (`Summer2024!`) is still a
    # credential shape, not prose; keep the pre-0.2.5 bundle-wide protection.
    return bool(re.search(r'\d|[^A-Za-z0-9_.-]', v)) and bool(re.search(r'[A-Za-z]', v)) and not re.search(r'\s', v)


def _local_pattern(values):
    words = sorted(values, key=lambda w: (-len(w), w))
    return re.compile(r'(?<![A-Za-z0-9_])(?:' + '|'.join(re.escape(w) for w in words) + r')(?![A-Za-z0-9_])')



# F02: under a sensitive key, length/entropy are not evidence of safety. A short
# password ("Summer2024!") or an all-letter passphrase is still a secret. Only
# type/keyword words, placeholders, paths/URLs and code references are spared.
CODE_WORDS = frozenset('''
string str number int integer float bool boolean true false null none nil undefined any
unknown object array list dict map bytes buffer void read write type schema value data
error optional required secret password token key auth bearer basic oauth jwt env
'''.split())
PASSWORD_KEY = re.compile(r'(?i)pass(?:word|wd|phrase)?(?![a-z])|pwd|secret|private[-_]?key|'
                          r'service[-_]?role|credential|_sk(?![a-z0-9])')
NAME_KEY = re.compile(r'(?i)(?:name|ref|file|path|id|type|class|mode|source|provider|url|uri|header|'
                      r'length|len|count|policy|env|var|field|kind|format|min|max)["\']?\s*$')


def placeholder(value):
    v = value.strip()
    return (not v or v.lower() in ('0123456789abcdef', 'abcdef0123456789') or 'example' in v.lower() or '...' in v or '…' in v or r'\u2026' in v.lower() or v.startswith(('[MASK', '${', '$(', '{{', '<', '%')) or bool(re.fullmatch(r'\$[A-Za-z_][A-Za-z0-9_]*', v))
            or v.startswith('{') or bool(re.fullmatch(r'(?i)(?:x{3,}|\*{3,}|\.{3,}|your[-_ ].*|replace[-_ ].*|change_?me|redacted|example|dummy|test|default_key|ws-token|placeholder)', v)))


PATH_PREFIXES = ('/', '~', './', '../')


def inert_path(value):
    """True for a path-looking value that is not itself a credential (0.2.6).

    A leading `/` used to exempt any value, but 1 in 64 base64 secrets starts
    with `/` (`/abcDEF1234567890+/xyz==`). Such values are exempt only when they
    are plain paths or carry no secret shape.
    """
    v = value.strip()
    if not v.startswith(PATH_PREFIXES):
        return False
    return plain_slug(v) or not secret_literal(v)


NON_CREDENTIAL_KEY = re.compile(r'(?i)(?:_PATH|_URL|_BASE|_EMAIL_ADDRESS|_USER_NAME|_USERNAME)["\']?\s*[:=]?\s*$')


def credential_key(key):
    """Privacy masking may hide config literals without claiming credentials."""
    key = key.strip(" \t\r\n\"':=")
    return not (NON_CREDENTIAL_KEY.search(key) or
                re.search(r'(?i)(?:^|[_-])public[-_]?key$', key))


def keyed_secret(key, value):
    """True when `value`, assigned to the sensitive name `key`, must be masked."""
    v = value.strip()
    if placeholder(v) or not credential_key(key) or re.fullmatch(r'-?\d+(?:\.\d+)?', v):
        return False
    if re.fullmatch(r'[~^<>=v]*\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?', v):
        return False  # dependency version, including auth-token packages
    if any(rx.fullmatch(v) for _, rx in PATTERNS):
        return True
    if inert_path(v) or v.startswith(('http://', 'https://', 'process.env', 'os.environ', 'env.')):
        return False   # paths/URLs; credentials inside URLs are masked by URL_AUTH
    if re.fullmatch(r'\.[A-Za-z_][\w.-]*', v):  # hidden file/directory, e.g. .continue
        return False
    if re.search(r'[\x00-\x1f\x7f\\]|(?i:%(?:0[0-9a-f]|1[0-9a-f]|7f))', v):
        return False  # escaped code/test strings, not a credential literal
    if re.fullmatch(r'\\+', v):
        return False
    if re.match(r'[A-Za-z]:\\', v) or re.fullmatch(r'[^\s]+/[^/\s]+\.[A-Za-z][A-Za-z0-9]*', v):
        return False
    if re.fullmatch(r'[\w.-]+\.[\w.-]+/[\w./-]+', v):
        return False  # namespaced protocol/registry identifier
    if v.lower() in CODE_WORDS or re.search(r'[\s(){}<>\[\]]', v):
        return False
    if re.fullmatch(r'[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+!?', v):   # dotted code reference
        return False
    if secret_literal(v):
        return True
    if PASSWORD_KEY.search(key) and not NAME_KEY.search(key):
        return len(v) >= 6 and not re.fullmatch(r'[a-z]+(?:_[a-z]+)+', v)
    return len(v) >= 8 and bool(re.search(r'\d', v)) and bool(re.search(r'[A-Za-z]', v))


def env_secret(value):
    """Values inside an MCP/tool `env` object are secret unless plainly not (F02)."""
    v = value.strip()
    if placeholder(v) or re.fullmatch(r'[a-z]+(?:[A-Z][a-z]+)+', v):
        return False
    if inert_path(v) or v.startswith(('http://', 'https://')):
        return False
    if re.match(r'[A-Za-z]:\\', v) or re.fullmatch(r'[^\s]+/[^/\s]+\.[A-Za-z][A-Za-z0-9]*', v):
        return False
    if secret_literal(v):
        return True
    if v.lower() in CODE_WORDS or re.fullmatch(r'-?\d+(?:\.\d+)?', v):
        return False
    if inert_path(v) or re.match(r'[A-Za-z]:\\', v) or re.fullmatch(r'[a-z][a-z0-9+.-]*://[^\s@]+', v):
        return False
    if re.fullmatch(r'[A-Za-z0-9.-]+:\d{2,5}', v) or re.fullmatch(r'[a-z][a-z._-]*', v):
        return False
    return len(v) >= 8 and bool(re.search(r'[A-Z]|\d', v)) and not re.search(r'\s', v)


ENV_BLOCK = re.compile(r'("env"\s*:\s*\{)([^{}]*)(\})')
ENV_PAIR = re.compile(r'("[^"\\\n]+"\s*:\s*")((?:\\.|[^"\\])*)(")')

MULTILINE = [(quote, re.compile(r'(?i)(?<![\w.-])([\"\']?' + KEY + r'[\"\']?\s*[:=]\s*' + re.escape(quote) + r')([\s\S]*?)(' + re.escape(quote) + r')')) for quote in ('"""', "'''")]
# Necessary delimiters only: absence proves the costly key-aware regex cannot
# match. Keep \s (including newlines), exactly as the full patterns do.
MULTILINE_START = {quote: re.compile(r'[:=]\s*' + re.escape(quote)) for quote, _ in MULTILINE}
YAML_BLOCK_START = re.compile(r':\s*[|>][-+]?[^\n]*\n')

YAML_BLOCK = re.compile(r'(?im)^([ \t]*' + KEY + r'\s*:\s*[|>][-+]?[^\n]*\n)((?:[ \t]+[^\n]*(?:\n|$))+)')
FLAG_ARRAY = re.compile(r'''(?i)(["']--''' + FLAG_NAME + r'''["']\s*,\s*")((?:\\.|[^"\\])*)(")''')
BEARER_HINT = re.compile(r'(?i)bearer|basic')


def is_sample(path):
    """True only for a whitelisted inert template (`.env.sample`, `.mcp.json.sample`)."""
    return path.name.lower() in SAMPLE_NAMES


# 0.2.6 (Akai Tek Labs 0.2.5 re-test): masking every value of `.env.example`
# hid PORT, DEBUG, LOG_LEVEL and BLT_API_BASE_URL. A sample value is masked when
# its key name is broadly credential-like (wider than SENSITIVE_KEY on purpose:
# DB_PASS, REDIS_AUTH, SENTRY_DSN, SESSION_*, DATABASE_URL) or when the value
# itself has a credential shape, whatever the key.
ENV_SAMPLE_SECRET_KEY = re.compile(
    r'(?i)key|secret|token|pass|pwd|auth|cred|private|dsn|webhook|signing|salt|cert|cookie|session|'
    r'jwt|bearer|otp|sid|database|db_?ur[il]|redis|mongo|amqp|broker|conn(?:ection)?_?str|_uri\b')
ENV_SAMPLE_PLAIN = re.compile(r'(?i)-?\d+(?:\.\d+)*|true|false|yes|no|on|off|null|none|'
                              r'v?\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?|'
                              r'(?:debug|info|notice|warn(?:ing)?|error|critical|fatal|trace|verbose|silent)')


def env_sample_value_secret(value):
    """True when a `.env.example` value under a non-credential key still looks secret."""
    if any(rx.search(value) for _, rx in PATTERNS):
        return True
    v = re.split(r'\s+#', value.strip(), maxsplit=1)[0].strip().strip('"\'')  # drop inline comment
    if not v or placeholder(v) or ENV_SAMPLE_PLAIN.fullmatch(v):
        return False
    if ',' in v and '://' not in v and not re.search(r'\s', v):
        # `ALLOWED_HOSTS=localhost,127.0.0.1`: judge each item, mask if any is secret.
        return any(env_sample_value_secret(item) for item in v.split(',') if item)
    if any(rx.search(v) for _, rx in PATTERNS):
        return True
    if '://' in v:
        auth = URL_AUTH.search(v)
        return bool(auth and not placeholder(auth.group(2))) or bool(URL_QUERY_SECRET.search(v))
    if inert_path(v) or HOST_PORT.fullmatch(v):
        return False
    return secret_literal(v) or global_literal(v)


def _sample_value(value):
    """(value without quotes or inline comment, trailing comment) for one sample line.

    0.2.6 audit: `DB_PASS=mysecret123 # example` must be judged on `mysecret123`;
    the comment word "example" made placeholder() spare the whole line.
    """
    v = value.strip()
    if v[:1] == '#':
        return '', v                      # empty value followed by a comment
    if v[:1] in ('"', "'"):
        end = v.find(v[0], 1)
        if end > 0:
            return v[1:end], v[end + 1:]
        return v[1:], ''
    m = re.search(r'\s+#', v)
    return (v[:m.start()], v[m.start():]) if m else (v, '')


def mask_env_sample(text):
    """Mask credential values in an inert `.env.*` sample.

    Masked: values under a credential-like key name (`ENV_SAMPLE_SECRET_KEY`)
    and any value with a credential shape (provider pattern, URL credentials,
    high entropy, letters+digits/symbols). Plain config placeholders (ports,
    booleans, log levels, URLs without credentials, paths) stay readable.
    """
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip('\r\n')
        eol = line[len(body):]
        stripped = body.lstrip()
        if not stripped or stripped.startswith('#') or '=' not in body:
            out.append(line)
            continue
        key, sep, value = body.partition('=')
        raw, _comment = _sample_value(value)   # a masked line drops its comment, as in 0.2.5
        name = key.strip().split()[-1] if key.strip() else ''
        if raw and not placeholder(raw) and (ENV_SAMPLE_SECRET_KEY.search(name) or not name
                                             or env_sample_value_secret(raw)):
            quote = '"' if value.lstrip().startswith('"') else "'" if value.lstrip().startswith("'") else ''
            out.append(f'{key}{sep}{quote}[MASKED:literal]{quote}{eol}')
        else:
            out.append(line)
    return ''.join(out)


def secret_file(path):
    n = path.name.lower()
    if any(x in ('.private', '.ssh', '.aws', '.gnupg', '.kube') for x in path.parts):
        return True
    if n in NON_SECRET_NAMES:
        return False
    if n == 'config.json' and path.parent.name == '.docker' or n == 'hosts.yml' and path.parent.name == 'gh':
        return True
    # A sample/dist/template suffix must never launder a known credential file.
    if n.startswith(HARD_SECRET_PREFIXES) or '.pem.' in n or '.key.' in n \
            or path.suffix.lower() in SECRET_SUFFIXES:
        return True
    if is_sample(path):
        return False
    return n in SECRET_NAMES or n.startswith('.env.') or path.suffix.lower() in SECRET_SUFFIXES


def literal_pattern(secrets):
    """Prefix-factored literal alternation; preserves leftmost/longest matching.

    A flat 12k-secret alternation tests thousands of branches at each candidate
    byte. This radix trie shares prefixes in the regex engine. An explicit stack
    avoids recursion limits even for adversarial nested-prefix values.
    """
    words = sorted(set(secrets))
    output = []
    tasks = [(words, 0, 0)] if words else []
    while tasks:
        task = tasks.pop()
        if isinstance(task, str):
            output.append(task)
            continue
        group, offset, depth = task
        if depth >= 32:
            output.append("(?:" + "|".join(re.escape(w[offset:]) for w in sorted(group, key=lambda w: (-len(w), w))) + ")")
            continue
        first, last = group[0], group[-1]
        end = offset
        while end < min(len(first), len(last)) and first[end] == last[end]:
            end += 1
        output.append(re.escape(first[offset:end]))
        if len(group) == 1:
            continue
        children = {}
        terminal = False
        for word in group:
            if len(word) == end:
                terminal = True
            else:
                children.setdefault(word[end], []).append(word)
        branches = list(children.values())
        output.append('(?:')
        sequence = []
        for i, child in enumerate(branches):
            if i:
                sequence.append('|')
            sequence.append((child, end, depth + 1))
        if terminal:
            sequence.append('|')  # longer literals win before an empty suffix
        sequence.append(')')
        tasks.extend(reversed(sequence))
    return re.compile(''.join(output)) if words else None


class _LiteralMatcher:
    """Use C-level literal-prefix searches for large multi-prefix corpora.

    One huge alternation with dozens of starting characters tests trie branches
    at nearly every prose character. Separate first-character tries let re skip
    directly to a literal prefix. A heap merges matches against the original
    string, preserving leftmost/longest and non-cascading substitution.
    """
    def __init__(self, words):
        self.all = literal_pattern(words)
        groups = {}
        for word in words:
            if word:
                groups.setdefault(word[0], []).append(word)
        self.groups = [literal_pattern(group) for group in groups.values()] if len(words) >= 128 else []

    def sub(self, replacement, text):
        if not self.all:
            return text
        if len(text) < 8192 or len(self.groups) < 2:
            return self.all.sub(replacement, text)
        import heapq
        heap = []
        for index, pattern in enumerate(self.groups):
            match = pattern.search(text)
            if match:
                heap.append((match.start(), index, match))
        heapq.heapify(heap)
        chunks, end = [], 0
        while heap:
            start, index, match = heapq.heappop(heap)
            if start >= end:
                chunks.extend((text[end:start], replacement(match) if callable(replacement) else match.expand(replacement)))
                end = match.end()
            # Overlapping candidates must be searched again from the selected
            # match's end; finditer per group would silently lose some matches.
            match = self.groups[index].search(text, end)
            if match:
                heapq.heappush(heap, (match.start(), index, match))
        if not chunks:
            return text
        chunks.append(text[end:])
        return ''.join(chunks)


class Redactor:
    def __init__(self):
        # 2026-12-18 (defect D): credential grouping tags are HMACs under a random key
        # that lives only in this object (one collection). It is never written,
        # printed or uploaded, so a bundle holder cannot confirm a guessed weak
        # secret offline; equal secrets still group within this one bundle. A
        # fixed-prefix or public-salt hash would not have that property.
        self._group_key = secrets.token_bytes(32)
        self.values = set()
        self.keyed = set()   # keyed secrets with credential structure (F02); scrubbed bundle-wide
        # 0.2.5: low-entropy keyed values (plain words, host:port) are masked in the
        # file they came from only. `_local` lives for one text() call; the counter
        # lets the preview report how many values were kept file-scoped.
        self._local = set()
        self.file_scoped = 0

    def group_tag(self, value):
        """Within-bundle grouping tag (32 hex). Not comparable across collections."""
        return hmac.new(self._group_key, b'shoten-cred-group-v2:' + value.encode('utf-8'),
                        hashlib.sha256).hexdigest()[:32]

    def learn(self, value):
        v = value.strip()
        if len(v) >= 8 and v not in self.values and v not in self.keyed:
            if secret_literal(v) and global_literal(v):
                self.values.add(v)
            elif global_literal(v):
                self.keyed.add(v)
            elif v not in self._local:
                self._local.add(v)
                self.file_scoped += 1

    def replacement(self, value):
        if placeholder(value):
            return value
        if not value or value == '[MASKED:literal]' or value == '[MASK]' or re.fullmatch(r'\$\{[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\}', value):
            return value
        if value not in self.values and value not in self.keyed and secret_literal(value) and global_literal(value):
            self.values.add(value)
        try:
            decoded = json.loads('"' + value + '"')
            if isinstance(decoded, str) and decoded != value and secret_literal(decoded) and global_literal(decoded):
                self.values.add(decoded)
        except ValueError:
            pass
        # Preserve multiline positions and the old >8-character literal check.
        marker = '[MASKED:literal]' if len(value) > 8 else '[MASK]'
        return marker + '\n' * value.count('\n')

    def text(self, text):
        observations = []
        original = text
        self._local = set()
        def mask(value, label='literal', line=None, credential=True):
            if credential and value and not placeholder(value):
                if line is None:
                    offset = original.find(value)
                    line = original.count('\n', 0, max(0, offset)) + 1
                observations.append(dict(line=line, label=label, fingerprint=self.group_tag(value)))
            return self.replacement(value)
        for label, rx in PATTERNS:
            if not any(hint in text for hint in PATTERN_HINTS[label]):
                continue
            source, line, previous = text, 1, 0
            def mask_match(m):
                nonlocal line, previous
                line += source.count('\n', previous, m.start())
                previous = m.start()
                raw = m.group()
                if placeholder(raw):
                    return raw
                observation = {
                    'line': line, 'label': label,
                    'fingerprint': self.group_tag(raw),
                }
                # Unverified payload metadata only; never export other claims.
                if label == 'jwt':
                    payload = raw.split('.')[1]
                    if len(payload) <= 16384:
                        try:
                            decoded = json.loads(base64.b64decode(
                                payload + '=' * (-len(payload) % 4), altchars=b'-_', validate=True))
                            role = decoded.get('role') if isinstance(decoded, dict) else None
                            if type(role) is str and role in ('anon', 'service_role'):
                                observation['role'] = role
                        except (ValueError, UnicodeError, RecursionError):
                            pass
                observations.append(observation)
                return self.replacement(m.group())
            text = rx.sub(mask_match, text)
        # Query values must be isolated before assignment masking consumes a URL.
        if '?' in text:
            text = URL_QUERY_SECRET.sub(lambda m: m.group(1) + mask(
                m.group(2), 'url-query', m.string.count('\n', 0, m.start()) + 1) if not placeholder(m.group(2)) else m.group(), text)
        bearer = bool(BEARER_HINT.search(text))
        if bearer:
            text = BEARER.sub(lambda m: m.group(1) + mask(m.group(2)), text)
        def inline(m):
            name = m.group('name') or m.group('flag')
            if not (SENSITIVE_KEY.fullmatch(name) or
                    (m.group('flag') and re.fullmatch(r'(?i)key|pass|pwd|auth', name))):
                return m.group()
            value = m.group('quoted') if m.group('quote') else m.group('bare')
            if not keyed_secret(('--' if m.group('flag') else '') + name, value):
                return m.group()
            self.learn(value)
            quote = m.group('quote') or ''
            return m.group('prefix') + quote + mask(
                value, line=m.string.count('\n', 0, m.start()) + 1) + quote
        if '=' in text or '--' in text:
            parts, end = [], 0
            for candidate in INLINE_START.finditer(text):
                if candidate.start() < end:
                    continue
                name = candidate.group('name') or candidate.group('flag')
                if not (SENSITIVE_KEY.fullmatch(name) or
                        (candidate.group('flag') and name.lower() in ('key', 'pass', 'pwd', 'auth'))):
                    continue
                match = INLINE.match(text, candidate.start())
                if match:
                    replacement = inline(match)
                    if replacement != match.group():
                        parts.extend((text[end:match.start()], replacement))
                        end = match.end()
            if parts:
                text = ''.join(parts) + text[end:]
        def assignment(m):
            key = m.group(1).rstrip().rstrip(':=').rstrip().strip("\"'")
            if not SENSITIVE_KEY.fullmatch(key):
                return m.group(0)
            val = next((v for v in m.groups()[1:] if v is not None), '')
            quote = '"' if m.group(2) is not None else "'" if m.group(3) is not None else ''
            if not quote and val in ('|','>','|-','|+','>-','>+'):
                return m.group(0)
            if not keyed_secret(m.group(1).rstrip(' \t:="\''), val):
                return m.group(0)
            self.learn(val)
            replacement = mask(val, line=m.string.count('\n', 0, m.start()) + 1, credential=credential_key(key))
            if not quote and re.fullmatch(r'-?\d+(?:\.\d+)?|true|false|null', val):
                replacement = '0' if val[0] in '-0123456789' else 'null'
            return m.group(1) + quote + replacement + quote
        # TOML/Python triple-quoted values and YAML block scalars need whole-value masking.
        for quote, multiline in MULTILINE:
            if quote not in text or not MULTILINE_START[quote].search(text):
                continue
            text = multiline.sub(lambda m: m.group(1) + mask(m.group(2), credential=credential_key(m.group(1).split(':', 1)[0].split('=', 1)[0])) + m.group(3), text)
        def block(m):
            self.values.update(line.strip() for line in m.group(2).splitlines()
                               if secret_literal(line.strip()) and global_literal(line.strip()))
            lines = m.group(2).splitlines(keepends=True)
            return m.group(1) + ''.join(re.match(r'[ \t]*', line).group() + '[MASKED:literal]' + ('\n' if line.endswith('\n') else '') for line in lines)
        if ':' in text and ('|' in text or '>' in text) and YAML_BLOCK_START.search(text):
            text = YAML_BLOCK.sub(block, text)
        def env_pair(m):
            if not credential_key(m.group(1).split(':', 1)[0].strip('\"')) or not env_secret(m.group(2)):
                return m.group(0)
            self.learn(m.group(2))
            return m.group(1) + mask(m.group(2), credential=credential_key(m.group(1).split(':', 1)[0].strip('\"'))) + m.group(3)
        if '"env"' in text:
            text = ENV_BLOCK.sub(lambda m: m.group(1) + ENV_PAIR.sub(env_pair, m.group(2)) + m.group(3), text)
        # Locate assignment prefixes cheaply, then test only actual key names.
        # Do not consume non-secret values: they can contain embedded assignments.
        parts, end = [], 0
        for candidate in ASSIGN_START.finditer(text):
            if candidate.start() < end:
                continue
            key = candidate.group().rstrip().rstrip(':=').rstrip().strip("\"'")
            if not SENSITIVE_KEY.fullmatch(key):
                continue
            match = ASSIGN.match(text, candidate.start())
            if match:
                parts.extend((text[end:match.start()], assignment(match)))
                end = match.end()
        if parts:
            text = ''.join(parts) + text[end:]
        # JSON command arrays commonly place a flag and its secret in adjacent strings.
        if '--' in text:
            def flag_value(m):
                name = re.search(r'--[\w-]+', m.group(1)).group()
                value = m.group(2)
                if not keyed_secret(name, value):
                    return m.group()
                self.learn(value)
                suffix = m.group(3) if m.re is FLAG_ARRAY else ''
                return m.group(1) + mask(
                    value, line=m.string.count('\n', 0, m.start()) + 1) + suffix
            text = FLAG_ARRAY.sub(flag_value, text)
            text = FLAG.sub(flag_value, text)
        if '://' in text and '@' in text:
            text = URL_AUTH.sub(lambda m: m.group(1) + mask(m.group(2)) + '@', text)
        if bearer:
            text = BEARER.sub(lambda m: m.group(1) + mask(m.group(2)), text)
        text = MASK_PIPE_RESIDUE.sub(lambda m: mask(
            m.group(2), line=m.string.count('\n', 0, m.start()) + 1), text)
        # File-scoped literal masks: other occurrences in this same text only,
        # as whole tokens. Never added to the bundle-wide scrub (0.2.5).
        if self._local:
            text = _local_pattern(self._local).sub('[MASKED:literal]', text)
            self._local = set()
        return text, observations

    def scrub(self, value):
        # Compile once per bundle, replace once per string. Never cascade masks.
        secrets = sorted({s for s in self.values if secret_literal(s) and global_literal(s)}
                         | {s for s in self.keyed if global_literal(s)}, key=lambda s: (-len(s), s))
        rx = _LiteralMatcher(secrets) if secrets else None
        def path_label(text):
            # Distinct secrets must not collapse distinct evidence paths. Digest
            # labels also preserve parent/child and cross-record references.
            def marker(m):
                return '[MASKED:path-' + self.group_tag(m.group()) + ']'
            if rx:
                text = rx.sub(marker, text)
            for _, pattern in PATTERNS:
                text = pattern.sub(lambda m: m.group() if placeholder(m.group()) else marker(m), text)
            return text
        def walk(v, field=''):
            if isinstance(v, str):
                if field in PATH_FIELDS:
                    return path_label(v)
                return rx.sub('[MASKED:literal]', v) if rx else v
            if isinstance(v, list):
                return [walk(x, field) for x in v]
            if isinstance(v, dict):
                return {k: (x if k in PROTECTED_FIELDS else walk(x, k)) for k, x in v.items()}
            return v
        return walk(value)
