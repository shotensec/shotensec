"""Optional local MCP server for coding agents — stdlib only, no network of its own.

Transport: newline-delimited JSON-RPC 2.0 over stdio (the MCP stdio transport).
Stdout carries protocol messages only; every diagnostic goes to stderr.

Privacy boundary (enforced here, deliberately narrow):
- There is no generic file-read tool. The only file the server writes is
  `<scope>/.shoten/profile.yaml`, validated to stay inside `<scope>`.
- Preview and scan delegate to the deterministic collectors; masking never
  happens in this module.
- `shoten_run_scan` refuses unless `confirm_upload is True`, which the customer
  skill only sends after the user's explicit approval in the current turn.
- Tool results never contain bundle text, secret file content, API keys or
  tokens. Preview reports secret *names* and counts only.
"""
import json
import os
import stat
import sys
from pathlib import Path

from . import __version__
from .bundle import BundleError, BundleLimitError, dumps
from .collect import PROFILE_MAX_BYTES, PROFILE_NAME, collect, parse_profile
from .privacy import secret_file
from .preview import plain_english, summarize

PROTOCOL_VERSION = '2025-06-18'
SUPPORTED_VERSIONS = ('2025-06-18', '2025-03-26', '2024-11-05')
SERVER_NAME = 'shoten'
SERVER_INSTRUCTIONS = (
    'Local Shoten collector tools. All collection and secret masking is performed by the '
    'deterministic shotensec binary. Always run shoten_privacy_preview first, then ask the '
    'user before calling shoten_run_scan with confirm_upload: true. Never read secret files '
    '(.env, .pem, .key, .npmrc, credentials.json) yourself.'
)


class ToolError(Exception):
    """A safe, customer-readable tool failure (no file content, no secrets)."""


# ---------------------------------------------------------------- validation

def _scope_path(args):
    value = args.get('scope')
    if not isinstance(value, str) or not value.strip():
        raise ToolError('scope must be a non-empty directory path')
    if '\x00' in value:
        raise ToolError('scope contains an invalid character')
    path = Path(os.path.abspath(os.path.expanduser(value.strip())))
    if not path.exists():
        raise ToolError(f'scope not found: {path}')
    if path.is_symlink():
        raise ToolError('scope must not be a symlink')
    if not path.is_dir():
        raise ToolError('scope must be a directory')
    if path.resolve() == Path('/'):
        raise ToolError('refusing the filesystem root; name a project folder')
    if secret_file(path):
        raise ToolError('scope looks like a secret directory; name the project folder instead')
    return path


def _profile_path(args, scope):
    value = args.get('profile')
    if value in (None, ''):
        return None
    if not isinstance(value, str) or '\x00' in value:
        raise ToolError('profile must be a file path')
    path = Path(os.path.abspath(os.path.expanduser(value.strip())))
    if path.is_symlink():
        raise ToolError('profile must not be a symlink')
    if not path.is_file():
        raise ToolError('profile not found')
    if secret_file(path):
        raise ToolError('refusing a secret file as profile input')
    resolved, root = path.resolve(), scope.resolve()
    if root not in resolved.parents:
        raise ToolError('profile must live inside the scope')
    return str(resolved)


def _glob_list(args, key):
    value = args.get(key)
    if value in (None, ''):
        return []
    if isinstance(value, str):
        value = [item.strip() for item in value.replace('\r', '\n').replace('\n', ',').split(',')]
    if not isinstance(value, list):
        raise ToolError(f'{key} must be a list of strings')
    out = []
    for item in value:
        if not isinstance(item, str):
            raise ToolError(f'{key} must contain only strings')
        text = item.strip()
        if not text:
            continue
        if len(text) > 200:
            raise ToolError(f'{key} entries must be at most 200 characters')
        if any(ch in text for ch in ('\x00', '\n', '\r')):
            raise ToolError(f'{key} entries must be single-line')
        if text[0] in ('-', '#'):
            raise ToolError(f'{key} entries must not start with {text[0]!r}')
        if text.startswith('/'):
            raise ToolError(f'{key} entries must be relative to the scope')
        if text not in out:
            out.append(text)
    return out


# ---------------------------------------------------------------- tools

def _scope_mode(args):
    full = args.get('full_tree', False)
    if not isinstance(full, bool):
        raise ToolError('full_tree must be a boolean')
    # 0.2.5: the AI layer is the default; the whole tree needs an explicit opt-in.
    return 'full-tree' if full else 'ai-layer'


def tool_privacy_preview(args):
    scope = _scope_path(args)
    profile = _profile_path(args, scope)
    bundle = collect([str(scope)], profile=profile, progress=False, scope_mode=_scope_mode(args))
    text = dumps(bundle)
    facts = summarize(bundle, text)
    return {
        'scope': facts['scope'],
        'plain_english': plain_english(facts),
        'privacy': facts,
    }


def tool_run_scan(args):
    confirm = args.get('confirm_upload')
    if confirm is not True:
        raise ToolError('refused: confirm_upload must be true, and only after the user explicitly '
                        'approved this scan in the current turn. Run shoten_privacy_preview first.')
    scope = _scope_path(args)
    profile = _profile_path(args, scope)
    mode = args.get('mode', 'free')
    if mode not in ('free', 'full'):
        raise ToolError('mode must be "free" or "full"')
    wait = args.get('wait', True)
    if not isinstance(wait, bool):
        raise ToolError('wait must be a boolean')
    scope_mode = _scope_mode(args)

    from . import cloud
    try:
        client = cloud.Client(out=sys.stderr)
        bundle = collect([str(scope)], profile=profile, progress=False, scope_mode=scope_mode)
        text = dumps(bundle)
        view = client.upload_scan(json.loads(text), mode, wait=wait)
        report_url = view.get('report_url') or cloud.scan_report_url(view.get('id'))
        result = {
            'uploaded': True,
            'scan_id': view.get('id'),
            'status': view.get('status'),
            'mode': mode,
            'report_url': report_url,
            'privacy': summarize(bundle, text),
        }
        if wait:
            folder = cloud.write_history(None, text, view)
            result['report_folder'] = str(folder)
            report = view.get('report') or ''
            result['report'] = report if len(report) <= 200_000 else report[:200_000]
            result['report_truncated'] = len(report) > 200_000
            if isinstance(view.get('findings'), list):
                result['finding_count'] = len(view['findings'])
        return result
    except BundleLimitError as exc:
        raise ToolError(str(exc)) from None
    except cloud.CloudError as exc:
        raise ToolError(f'upload failed: {exc.code}') from None
    except (BundleError, OSError, ValueError) as exc:
        raise ToolError(f'collection failed ({type(exc).__name__})') from None


def _write_profile_text(scope, target_dir, target, exclude, includes):
    def quote(value):
        return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'

    lines = ['# Written by Shoten. Edit freely.']
    for key, values in (('exclude_globs', exclude), ('include_scopes', includes)):
        if values:
            lines.append(f'{key}:')
            lines += [f'  - {quote(item)}' for item in values]
        else:
            lines.append(f'{key}: []')
    text = '\n'.join(lines) + '\n'
    if len(text.encode('utf-8')) > PROFILE_MAX_BYTES:
        raise ToolError('profile would exceed the 64 KB profile limit')
    parse_profile(text)  # fail fast on an accidental malformed file

    temp = target_dir / f'.profile.{os.getpid()}.tmp'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, 'w') as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp, target)
    except BaseException:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    # Verify the bytes actually landed where the caller said, inside the scope.
    written = target.read_text(encoding='utf-8')
    if written != text or parse_profile(written) != parse_profile(text):
        raise ToolError('profile write could not be verified')
    root = scope.resolve()
    if target.resolve().parent != target_dir.resolve() or root not in target.resolve().parents:
        raise ToolError('profile path escaped the scope')
    return text


def tool_write_profile(args):
    scope = _scope_path(args)
    exclude = _glob_list(args, 'exclude_globs')
    includes = []
    for item in _glob_list(args, 'include_scopes'):
        rel = item.replace('\\', '/')
        while rel.startswith('./'):
            rel = rel[2:]
        rel = rel.rstrip('/')
        if not rel or rel.startswith('/') or any(part in ('', '.', '..') for part in rel.split('/')):
            raise ToolError('include_scopes entries must be plain relative directories')
        candidate = scope / rel
        if candidate.is_symlink():
            raise ToolError(f'include_scopes entry is a symlink: {rel}')
        if not candidate.is_dir():
            raise ToolError(f'include_scopes entry is not a directory: {rel}')
        if scope.resolve() not in candidate.resolve().parents:
            raise ToolError(f'include_scopes entry escapes the scope: {rel}')
        includes.append(rel)

    target_dir = scope / '.shoten'
    if target_dir.is_symlink():
        raise ToolError('.shoten must not be a symlink')
    if target_dir.exists() and not target_dir.is_dir():
        raise ToolError('.shoten exists but is not a directory')
    os.makedirs(target_dir, mode=0o755, exist_ok=True)
    if target_dir.is_symlink():
        raise ToolError('.shoten became a symlink; refusing to write')
    if scope.resolve() not in target_dir.resolve().parents:
        raise ToolError('.shoten resolves outside the scope; refusing to write')

    target = target_dir / Path(PROFILE_NAME).name
    if target.is_symlink():
        raise ToolError(f'{PROFILE_NAME} is a symlink; refusing to write')
    if target.exists() and not stat.S_ISREG(target.lstat().st_mode):
        raise ToolError(f'{PROFILE_NAME} is not a regular file; refusing to write')

    _write_profile_text(scope, target_dir, target, exclude, includes)
    return {
        'written': True,
        'path': str(target),
        'exclude_globs': exclude,
        'include_scopes': includes,
        'note': 'Re-run shoten_privacy_preview to show the updated scope in plain English.',
    }


def tool_whoami(args):
    from . import cloud
    try:
        info = cloud.Client(out=sys.stderr).whoami()
    except cloud.CloudError as exc:
        raise ToolError(f'whoami failed: {exc.code}') from None
    allowed = ('email', 'account_id', 'plan', 'credits', 'free_scans_remaining', 'credential_source')
    return {key: info[key] for key in allowed if key in info}


# ---------------------------------------------------------------- registry

def _schema(properties, required=()):
    return {
        'type': 'object',
        'properties': properties,
        'required': list(required),
        'additionalProperties': False,
    }


TOOLS = [
    {
        'name': 'shoten_privacy_preview',
        'title': 'Shoten privacy preview (dry run)',
        'description': 'Collect locally with the deterministic collector and return a plain-English '
                       'privacy summary: secrets uploaded (always 0), secret files withheld (names '
                       'only), inline strings masked, folders included, bundle size and whether it '
                       'fits under 64 MB. Uploads nothing; returns no file content and no bundle text.',
        'inputSchema': _schema({
            'scope': {'type': 'string', 'description': 'Project directory to preview (e.g. "." or an absolute path).'},
            'profile': {'type': 'string', 'description': 'Optional .shoten/profile.yaml path (default: <scope>/.shoten/profile.yaml).'},
            'full_tree': {'type': 'boolean', 'default': False,
                          'description': 'Collect every readable file instead of the AI layer (default false).'},
        }, ('scope',)),
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'openWorldHint': False},
    },
    {
        'name': 'shoten_run_scan',
        'title': 'Shoten scan (uploads after confirmation)',
        'description': 'Collect, upload the already-masked bundle and return the report. Refuses '
                       'unless confirm_upload is true, which requires the user\'s explicit approval '
                       'in the current turn immediately before this call.',
        'inputSchema': _schema({
            'scope': {'type': 'string', 'description': 'Project directory to scan.'},
            'confirm_upload': {'type': 'boolean', 'default': False,
                               'description': 'Must be true after the user explicitly approved this upload.'},
            'mode': {'type': 'string', 'enum': ['free', 'full'], 'default': 'free'},
            'profile': {'type': 'string', 'description': 'Optional .shoten/profile.yaml path.'},
            'wait': {'type': 'boolean', 'default': True,
                     'description': 'Wait for the report (default true).'},
            'full_tree': {'type': 'boolean', 'default': False,
                          'description': 'Collect every readable file instead of the AI layer (default false).'},
        }, ('scope',)),
        'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'openWorldHint': True},
    },
    {
        'name': 'shoten_write_profile',
        'title': 'Write .shoten/profile.yaml',
        'description': 'Write only <scope>/.shoten/profile.yaml with exclude_globs and include_scopes. '
                       'Validates that the path stays inside the scope and refuses symlinks and '
                       'traversal. Never reads secret files.',
        'inputSchema': _schema({
            'scope': {'type': 'string', 'description': 'Project directory that owns the profile.'},
            'exclude_globs': {'type': 'array', 'items': {'type': 'string'},
                              'description': 'Relative glob patterns to exclude, e.g. "node_modules/**".'},
            'include_scopes': {'type': 'array', 'items': {'type': 'string'},
                               'description': 'Optional relative directories to restrict collection to.'},
        }, ('scope',)),
        'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'openWorldHint': False},
    },
    {
        'name': 'shoten_whoami',
        'title': 'Shoten account status',
        'description': 'Return the signed-in account, plan, credit balance and credential source. '
                       'Never returns API keys or tokens.',
        'inputSchema': _schema({}),
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'openWorldHint': True},
    },
]

HANDLERS = {
    'shoten_privacy_preview': tool_privacy_preview,
    'shoten_run_scan': tool_run_scan,
    'shoten_write_profile': tool_write_profile,
    'shoten_whoami': tool_whoami,
}


# ---------------------------------------------------------------- JSON-RPC

def _error(msg_id, code, message):
    return {'jsonrpc': '2.0', 'id': msg_id, 'error': {'code': code, 'message': message}}


def _result(msg_id, result):
    return {'jsonrpc': '2.0', 'id': msg_id, 'result': result}


def _tool_result(payload, is_error=False):
    return {'content': [{'type': 'text',
                         'text': json.dumps(payload, sort_keys=True, ensure_ascii=True)}],
            'isError': bool(is_error)}


def handle(message):
    """Return one response dict, a list for batches, or None for notifications."""
    if isinstance(message, list):
        responses = [r for r in (handle(item) for item in message) if r is not None]
        return responses or None
    if not isinstance(message, dict) or message.get('jsonrpc') != '2.0':
        return _error(None, -32600, 'invalid request')
    method = message.get('method')
    msg_id = message.get('id')
    if method is None:
        return None  # a response; nothing to answer
    if msg_id is None:
        return None  # notification (initialized/cancelled): no reply

    if method == 'initialize':
        params = message.get('params')
        params = params if isinstance(params, dict) else {}
        requested = params.get('protocolVersion')
        return _result(msg_id, {
            'protocolVersion': requested if requested in SUPPORTED_VERSIONS else PROTOCOL_VERSION,
            'capabilities': {'tools': {'listChanged': False}},
            'serverInfo': {'name': SERVER_NAME, 'version': __version__},
            'instructions': SERVER_INSTRUCTIONS,
        })
    if method == 'ping':
        return _result(msg_id, {})
    if method == 'tools/list':
        return _result(msg_id, {'tools': TOOLS})
    if method == 'tools/call':
        params = message.get('params') or {}
        if not isinstance(params, dict):
            return _error(msg_id, -32602, 'invalid params')
        name = params.get('name')
        arguments = params.get('arguments') or {}
        if not isinstance(name, str) or name not in HANDLERS:
            return _error(msg_id, -32602, 'unknown tool')
        if not isinstance(arguments, dict):
            return _error(msg_id, -32602, 'arguments must be an object')
        try:
            return _result(msg_id, _tool_result(HANDLERS[name](arguments)))
        except ToolError as exc:
            return _result(msg_id, _tool_result({'error': str(exc)}, is_error=True))
        except BundleLimitError as exc:
            return _result(msg_id, _tool_result({'error': str(exc)}, is_error=True))
        except (BundleError, OSError, ValueError) as exc:
            return _result(msg_id, _tool_result(
                {'error': f'collection failed ({type(exc).__name__})'}, is_error=True))
    return _error(msg_id, -32601, f'method not found: {method}')


def serve(stdin=None, stdout=None):
    """Line-delimited JSON-RPC loop. Returns when stdin closes."""
    source = stdin or sys.stdin
    sink = stdout or sys.stdout

    def emit(payload):
        sink.write(json.dumps(payload, ensure_ascii=True, sort_keys=True) + '\n')
        sink.flush()

    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            emit(_error(None, -32700, 'parse error'))
            continue
        try:
            outcome = handle(message)
        except Exception as exc:  # never crash the protocol loop, never echo content
            emit(_error(message.get('id') if isinstance(message, dict) else None,
                        -32603, f'internal error ({type(exc).__name__})'))
            continue
        if isinstance(outcome, list):
            for response in outcome:
                emit(response)
        elif outcome is not None:
            emit(outcome)
    return 0
