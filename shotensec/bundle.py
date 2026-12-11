"""Versioned evidence contract. Shared data validation, no private decisions."""
import hashlib
import json
import math
import re
import shlex

SCHEMA_VERSION = 1
BUNDLE_LIMIT_BYTES = 64_000_000
MAX_BUNDLE_BYTES = BUNDLE_LIMIT_BYTES
MAX_RECORDS = 50_000
MAX_TEXT_BYTES = 2_000_000
MAX_DEPTH = 32


class BundleError(ValueError):
    pass


BUNDLE_LIMIT_LABEL = '64 MB'


def human_bytes(count):
    value = float(max(0, int(count)))
    for unit in ('B', 'KB', 'MB', 'GB'):
        if value < 1024 or unit == 'GB':
            return f'{value:,} {unit}' if unit == 'B' else f'{value:.1f} {unit}'
        value /= 1024
    return f'{value:.1f} GB'


class BundleLimitError(BundleError):
    """Actionable local fast-fail when collection crosses the bundle budget.

    The message is printed to the customer's own stderr. It names the limit and
    the largest contributing folders/files so the next scan can be narrowed;
    it never leaves the machine as part of an upload.
    """

    def __init__(self, limit, folders=(), files=(), roots=()):
        self.limit = int(limit)
        self.folders = tuple(folders)
        self.files = tuple(files)
        self.roots = tuple(roots)
        super().__init__(self.explain())

    def explain(self):
        label = BUNDLE_LIMIT_LABEL if self.limit == BUNDLE_LIMIT_BYTES else human_bytes(self.limit)
        lines = [f'collection stopped: bundle exceeds the {label} '
                 f'({self.limit:,}-byte) Shoten limit']
        if self.folders:
            lines.append('largest contributing folders:')
            lines.extend(f'  {i}. {name} ({human_bytes(size)})'
                         for i, (name, size) in enumerate(self.folders, 1))
        if self.files:
            lines.append('largest contributing files:')
            lines.extend(f'  {i}. {name} ({human_bytes(size)})'
                         for i, (name, size) in enumerate(self.files, 1))
        lines.append('next step: narrow the scan with `--scope <subdir>` or add '
                     '`exclude_globs` to .shoten/profile.yaml')
        patterns = [name for name, _ in self.folders if not name.startswith('(')]
        if not patterns:
            patterns = [str(name) for name, _ in self.files]
            patterns = [str(name).removeprefix(str(root).rstrip('/') + '/')
                        for name in patterns for root in self.roots
                        if str(name).startswith(str(root).rstrip('/') + '/')]
        if patterns and self.roots:
            command = ['shoten', 'collect']
            for root in self.roots:
                command += ['--scope', str(root)]
            for pattern in patterns:
                command += ['--exclude', pattern]
            command += ['--dry-run']
            lines.append('retry locally (agent/config/skill surfaces remain protected):')
            lines.append('  ' + shlex.join(command))
        return '\n'.join(lines)


class ByteBudget:
    """Running bundle budget, updated before and after each record.

    `reserve()` counts a text file's declared size before it is read, so a
    large repository fails fast instead of paying full redaction cost first.
    `add()` counts the serialized record as a second, accurate guard.
    """

    def __init__(self, limit=MAX_BUNDLE_BYTES):
        self.limit = int(limit)
        self.total = 0
        self.raw_total = 0
        self.files = {}
        self.labels = {}

    def _record(self, path, size, folder):
        path = str(path)
        self.files[path] = max(self.files.get(path, 0), max(0, int(size)))
        self.labels[path] = folder or '(scope root)'

    def reserve(self, path, size, folder=''):
        """Account declared text bytes before the file is opened."""
        size = max(0, int(size))
        self.raw_total += size
        self._record(path, size, folder)
        return self.raw_total

    def add(self, path, size, folder=''):
        """Account the serialized record size after it is built."""
        size = max(0, int(size))
        self.total += size
        self._record(path, size, folder)
        return self.total

    def exceeded(self):
        return self.total > self.limit or self.raw_total > self.limit

    def top(self, count=5):
        folders = {}
        for path, size in self.files.items():
            label = self.labels.get(path, '(scope root)')
            folders[label] = folders.get(label, 0) + size
        rank = lambda items: sorted(items.items(), key=lambda kv: (-kv[1], kv[0]))[:count]
        return rank(folders), rank(self.files)

    def error(self, roots=()):
        folders, files = self.top(5)
        return BundleLimitError(self.limit, folders, files, roots)


def require(ok, message):
    if not ok:
        raise BundleError(message)


def shape(value, fields):
    require(type(value) is dict and set(value) == set(fields), 'invalid record fields')
    for key, typ in fields.items():
        require(type(value[key]) is typ, f'invalid type for {key}')


def _bounded(value, depth=0, budget=None):
    if budget is None:
        budget = [2_000_000]
    budget[0] -= 1
    require(budget[0] >= 0 and depth <= MAX_DEPTH, 'bundle too complex')
    if type(value) is str:
        require(len(value.encode('utf-8')) <= MAX_TEXT_BYTES, 'string too large')
    elif type(value) is dict:
        for k, v in value.items():
            require(type(k) is str, 'non-string key')
            _bounded(k, depth + 1, budget)
            _bounded(v, depth + 1, budget)
    elif type(value) is list:
        require(len(value) <= MAX_RECORDS, 'too many array items')
        for v in value:
            _bounded(v, depth + 1, budget)
    else:
        require(value is None or type(value) in (bool, int, float), 'invalid JSON value')
        if type(value) in (int, float):
            require(abs(value) <= 2**64 and (type(value) is int or math.isfinite(value)), 'invalid number')


def validate(bundle):
    _bounded(bundle)
    required = dict(schema_version=int, collector=dict, scope=dict, files=list, system=dict, inputs=dict, collection=list)
    require(type(bundle) is dict and set(bundle) in (set(required), set(required) | {'profile'}),
            'invalid record fields')
    for key, typ in required.items():
        require(type(bundle[key]) is typ, f'invalid type for {key}')
    require(bundle['schema_version'] == SCHEMA_VERSION, 'unsupported bundle version')
    shape(bundle['collector'], dict(version=str, catalog_version=str, catalog_sha256=str))
    shape(bundle['scope'], dict(roots=list, home=bool, system=bool, home_path=str, host=str))
    require(all(type(s) is str and s.startswith('/') for s in bundle['scope']['roots']), 'invalid roots')
    require(type(bundle['scope']['home_path']) is str, 'invalid home path')
    if bundle.get('profile') is not None:
        require(type(bundle['profile']) is dict, 'invalid profile metadata')
    records = bundle['files']
    require(len(records) <= MAX_RECORDS, 'too many records')
    paths, ids = set(), set()
    for f in records:
        optional = {'git_tracked', 'git_in_origin'}
        shape({k: v for k, v in f.items() if k not in optional},
              dict(id=str, path=str, kind=str, bytes=int, status=str, text=str, invalid_utf8=bool, credentials=list, model=dict))
        for field in optional & f.keys():
            require(type(f[field]) is bool, f'invalid type for {field}')
        require(f['path'].startswith('/') and '\x00' not in f['path'], 'invalid evidence path')
        require(f['path'] not in paths and f['id'] not in ids, 'duplicate evidence reference')
        require(f['id'] == hashlib.sha256(f['path'].encode()).hexdigest(), 'inconsistent evidence ID')
        paths.add(f['path']); ids.add(f['id'])
        require(f['kind'] in ('file', 'dir', 'symlink'), 'invalid file kind')
        require(f['status'] in ('read', 'metadata', 'secret', 'symlink', 'limit', 'error'), 'invalid read status')
        require(f['bytes'] >= 0, 'negative file size')
        require(f['status'] == 'read' or not f['text'], 'text in unread record')
        for c in f['credentials']:
            require(type(c) is dict, 'invalid credential record')
            shape({k: v for k, v in c.items() if k not in ('fingerprint', 'role')},
                  dict(line=int, label=str))
            require(c['line'] > 0, 'invalid credential location')
            if 'fingerprint' in c:
                require(type(c['fingerprint']) is str and
                        re.fullmatch(r'[a-fA-F0-9]{16,64}', c['fingerprint']),
                        'invalid credential fingerprint')
            if 'role' in c:
                require(c['label'] == 'jwt' and type(c['role']) is str and
                        c['role'] in ('anon', 'service_role'), 'invalid credential role')
        m = f['model']
        if m:
            shape(m, dict(kind=str, zip_directory=bool, zip_prefix=int, archive_error=str, pickles=list, keras=list, templates=list, gguf_error=str, tensor_error=str, tensor_count=int, tensor_end=int, tensor_note=str, trailing=dict))
            require(m['zip_prefix'] >= 0 and m['tensor_count'] >= 0 and m['tensor_end'] >= 0, 'invalid model measurements')
            for w in m['pickles']:
                shape(w, dict(member=str, globals=list, special=list, calls=int, error=str, pickles=int))
                require(all(type(g) is list and len(g) == 2 and all(type(x) is str for x in g) for g in w['globals']), 'invalid globals')
                require(all(type(x) is str for x in w['special']), 'invalid opcodes')
                require(w['calls'] >= 0 and 0 <= w['pickles'] <= 8, 'invalid pickle counts')
            for k in m['keras']:
                shape(k, dict(member=str, text=str))
            for t in m['templates']:
                shape(t, dict(key=str, text=str, sha256=str))
                require(len(t['sha256']) == 64, 'invalid template digest')
            shape(m['trailing'], dict(nonzero=bool, prefix_hex=str, mz=bool, dos_message=bool))
            try:
                require(len(bytes.fromhex(m['trailing']['prefix_hex'])) <= 16, 'trailing prefix too large')
            except ValueError as e:
                raise BundleError('invalid trailing prefix') from e
    shape(bundle['inputs'], dict(baseline=dict, has_baseline=bool, tools_path=str))
    require(not bundle['inputs']['tools_path'] or bundle['inputs']['tools_path'] in paths, 'missing tools reference')
    baseline = bundle['inputs']['baseline']
    require(set(baseline) <= {'deny', 'permission_rules', 'tool_definitions'}, 'unexpected baseline fields')
    if 'deny' in baseline:
        require(type(baseline['deny']) is list and all(type(x) is str for x in baseline['deny']), 'invalid baseline deny rules')
    if 'permission_rules' in baseline:
        require(type(baseline['permission_rules']) is list, 'invalid baseline permissions')
        for p in baseline['permission_rules']:
            require(type(p) is dict and set(p) <= {'config','allow','ask','deny'} and type(p.get('config')) is str, 'invalid baseline permission record')
            for k in ('allow','ask','deny'):
                require(type(p.get(k, [])) is list and all(type(x) is str for x in p.get(k, [])), 'invalid permission strings')
    if 'tool_definitions' in baseline:
        require(type(baseline['tool_definitions']) is dict, 'invalid baseline tools')
        for server in baseline['tool_definitions'].values():
            require(type(server) is dict and type(server.get('tools')) is dict and type(server.get('version','')) is str, 'invalid baseline server')
            for tool in server['tools'].values():
                require(type(tool) is dict and type(tool.get('inputSchema', {})) is dict and all(type(tool.get(k,'')) is str for k in ('schema_sha256','description_sha256')), 'invalid baseline tool')

    sys = bundle['system']
    shape(sys, dict(packages=list, commands=dict, environment=dict, processes=list, git=list, extensions=list, startup_files=list))
    require(set(sys['commands']) <= {'ollama', 'llama-server', 'llama-cli', 'docker'}, 'unknown command observation')
    require(all(v is None or type(v) is str for v in sys['commands'].values()), 'invalid command output')
    require(set(sys['environment']) <= {'OLLAMA_HOST', 'OLLAMA_ORIGINS'}, 'unexpected environment value')
    require(all(type(v) is str for v in sys['environment'].values()), 'invalid environment')
    for p in sys['packages']:
        shape(p, dict(name=str, version=str))
    for p in sys['processes']:
        shape(p, dict(pid=str, name=str, uid=int, env_keys=list, env_readable=bool))
        require(p['pid'].isdigit() and all(type(x) is str for x in p['env_keys']), 'invalid process')
    for g in sys['git']:
        shape(g, dict(root=str, path=str, tracked=int, ignored=int))
        require(g['root'] in bundle['scope']['roots'] and g['path'] in paths and g['tracked'] in (-1, 0, 1, 128) and g['ignored'] in (-1, 0, 1, 128), 'invalid git observation')
    for e in sys['extensions']:
        shape(e, dict(name=str, where=str))
    require(all(type(p) is str and p in paths for p in sys['startup_files']), 'missing startup reference')
    require(all(type(x) is str for x in bundle['collection']), 'invalid collection notes')
    return bundle


def dumps(bundle):
    validate(bundle)
    text = json.dumps(bundle, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False) + '\n'
    require(len(text.encode()) <= MAX_BUNDLE_BYTES, 'bundle too large')
    return text


def loads(text):
    require(type(text) in (str, bytes) and len(text) <= MAX_BUNDLE_BYTES, 'bundle too large')
    if type(text) is str:
        require(len(text.encode()) <= MAX_BUNDLE_BYTES, 'bundle too large')
    def pairs(items):
        d = {}
        for k, v in items:
            require(k not in d, 'duplicate bundle key')
            d[k] = v
        return d
    try:
        return validate(json.loads(text, object_pairs_hook=pairs, parse_constant=lambda _: require(False, 'invalid number')))
    except (ValueError, RecursionError, UnicodeError) as e:
        raise BundleError('invalid evidence bundle: ' + type(e).__name__) from e
