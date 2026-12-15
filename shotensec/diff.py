"""Offline bundle diff (`shoten diff <old> <new>`): AI-layer drift between two scans.

Compares two saved evidence bundles (bundle JSON files, or scan history folders
holding `bundle.json`) without any network access. Reports added / removed /
modified AI-layer paths, MCP server and hook-command changes, and coverage-gap
changes, so a team can wire it as a CI re-review trigger. Paths are compared
relative to each bundle's scope root, so two checkouts in different folders
still line up.
"""
import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath

from .bundle import MAX_BUNDLE_BYTES, loads
from .collect import ai_layer_path
from .lint import mcp_servers

SCHEMA = 'shoten_bundle_diff/1'
GAP_STATUSES = ('error', 'limit')


def read_bundle(path):
    p = Path(path).expanduser()
    if p.is_dir() and not p.is_symlink():
        p = p / 'bundle.json'
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ValueError('bundle must be a regular file')
        raw = fh.read(MAX_BUNDLE_BYTES + 1)
    return loads(raw)


def _mode(bundle):
    for note in bundle.get('collection') or []:
        if note.startswith('collection mode: '):
            return note[len('collection mode: '):].split(';', 1)[0]
    return 'unrecorded'


def _relative(path, roots):
    best = None
    for i, root in enumerate(roots):
        prefix = root.rstrip('/') + '/'
        if path == root.rstrip('/'):
            rel = '.' if len(roots) == 1 else f'[{i}]'
        elif path.startswith(prefix):
            rel = path[len(prefix):] if len(roots) == 1 else f'[{i}]/{path[len(prefix):]}'
        else:
            continue
        if best is None or len(rel) < len(best):
            best = rel
    return best if best is not None else path


def category(rel):
    parts = [p for p in rel.split('/') if p]
    name = parts[-1].lower() if parts else ''
    dirs = parts[:-1]
    if 'mcp' in name and name.endswith(('.json', '.jsonc', '.json5', '.toml', '.yaml', '.yml')):
        return 'mcp-config'
    if any(d in ('hooks', '.husky', '.githooks') for d in dirs) or name == 'hooks.json':
        return 'hook'
    if 'skills' in dirs or name == 'skill.md':
        return 'skill'
    if name.endswith(('.safetensors', '.gguf', '.pt', '.pth', '.ckpt', '.bin', '.onnx', '.pkl', '.pickle',
                      '.keras', '.h5', '.npy', '.joblib', '.mar', '.dill')) or name in (
            'modelfile', 'tokenizer_config.json', 'generation_config.json') or name.startswith('chat_template'):
        return 'model'
    if name in ('claude.md', 'agents.md', 'gemini.md', 'copilot-instructions.md', '.cursorrules',
                '.windsurfrules', '.clinerules') or (name.endswith(('.md', '.mdc')) and any(
                    d in ('.cursor', '.claude', '.agents', '.codex', '.kiro', '.windsurf', '.github') for d in dirs)):
        return 'instructions'
    if '.github' in dirs and 'workflows' in dirs:
        return 'workflow'
    if any(d.startswith('.') for d in dirs) or name.startswith('.'):
        return 'agent-config' if ai_layer_path(rel) else 'other'
    return 'ai-layer' if ai_layer_path(rel) else 'other'


def _fingerprint(f):
    model = json.dumps(f['model'], sort_keys=True) if f['model'] else ''
    return hashlib.sha256(json.dumps([f['kind'], f['status'], f['bytes'], f['text'], model]).encode()).hexdigest()


def _index(bundle):
    roots = [str(r) for r in bundle['scope']['roots']]
    return {_relative(f['path'], roots): f for f in bundle['files']}


def _hooks(text):
    """{(event, matcher, command)} from Claude/Codex style `hooks` objects."""
    out = set()
    try:
        data = json.loads(text)
    except ValueError:
        return out
    hooks = data.get('hooks') if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return out
    for event, entries in hooks.items():
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            matcher = str(entry.get('matcher', ''))
            inner = entry.get('hooks') if isinstance(entry.get('hooks'), list) else [entry]
            for h in inner:
                if isinstance(h, dict) and h.get('command'):
                    cmd = h['command']
                    out.add((str(event), matcher, ' '.join(cmd) if isinstance(cmd, list) else str(cmd)))
    return out


def _surfaces(index):
    servers, hooks = {}, {}
    for rel, f in index.items():
        if f['status'] != 'read' or not f['text']:
            continue
        for name, spec in mcp_servers(f['text'], rel).items():
            servers[(rel, name)] = spec
        name = PurePosixPath(rel).name.lower()
        if name.endswith('.json') and '"hooks"' in f['text']:
            for item in _hooks(f['text']):
                hooks[(rel,) + item] = True
    return servers, hooks


def diff_bundles(old, new):
    a, b = _index(old), _index(new)
    modes = [_mode(old), _mode(new)]
    ai_only = modes == ['ai-layer', 'ai-layer']
    paths = {'added': [], 'removed': [], 'modified': []}
    other = {'added': 0, 'removed': 0, 'modified': 0}
    for rel in sorted(set(a) | set(b)):
        fa, fb = a.get(rel), b.get(rel)
        if fa and fb and _fingerprint(fa) == _fingerprint(fb):
            continue
        if fa and fb and fa['kind'] == 'dir' and fb['kind'] == 'dir':
            continue
        change = 'added' if fa is None else 'removed' if fb is None else 'modified'
        f = fb or fa
        if f['kind'] == 'dir':
            continue
        cat = category(rel)
        if cat == 'other':
            if ai_only:
                cat = 'referenced-script'
            else:
                other[change] += 1
                continue
        item = {'path': rel, 'category': cat}
        if change == 'modified':
            item['status'] = [fa['status'], fb['status']] if fa['status'] != fb['status'] else fb['status']
            if fb['status'] == 'secret':
                item['note'] = 'withheld secret file changed size' if fa['bytes'] != fb['bytes'] else 'withheld secret file changed'
        paths[change].append(item)
    sa, ha = _surfaces(a)
    sb, hb = _surfaces(b)
    mcp = {'added': [], 'removed': [], 'changed': []}
    for key in sorted(set(sa) | set(sb)):
        rel, name = key
        if key not in sa:
            mcp['added'].append({'file': rel, 'server': name, **sb[key]})
        elif key not in sb:
            mcp['removed'].append({'file': rel, 'server': name, **sa[key]})
        elif sa[key] != sb[key]:
            mcp['changed'].append({'file': rel, 'server': name, 'old': sa[key], 'new': sb[key]})
    hooks = {'added': [], 'removed': []}
    for key in sorted(set(ha) ^ set(hb)):
        rel, event, matcher, command = key
        hooks['added' if key in hb else 'removed'].append(
            {'file': rel, 'event': event, 'matcher': matcher, 'command': command})
    gaps_a = {rel for rel, f in a.items() if f['status'] in GAP_STATUSES}
    gaps_b = {rel for rel, f in b.items() if f['status'] in GAP_STATUSES}
    coverage = {'new_gaps': sorted(gaps_b - gaps_a), 'resolved_gaps': sorted(gaps_a - gaps_b)}
    drift = bool(any(paths.values()) or any(mcp.values()) or any(hooks.values()) or coverage['new_gaps'])
    report = {
        'schema': SCHEMA, 'uploaded': False, 'drift': drift,
        'collection_modes': modes,
        'paths': paths, 'mcp_servers': mcp, 'hooks': hooks, 'coverage': coverage,
        'non_ai_layer_changes': other,
        'collector_versions': [old['collector']['version'], new['collector']['version']],
    }
    if modes[0] != modes[1]:
        report['warning'] = (f'bundles use different collection modes ({modes[0]} vs {modes[1]}); '
                             'path changes may reflect scope, not drift')
    return report


def render(report):
    out = []
    if report.get('warning'):
        out.append('WARNING: ' + report['warning'])
    p, m, h, c = report['paths'], report['mcp_servers'], report['hooks'], report['coverage']
    if not report['drift']:
        out.append('shoten diff: no AI-layer drift between the two bundles.')
    else:
        out.append('shoten diff: AI-layer drift detected.')
    for change, sign in (('added', '+'), ('removed', '-'), ('modified', '~')):
        for item in p[change]:
            extra = f" — {item['note']}" if item.get('note') else ''
            out.append(f"  {sign} {item['path']} [{item['category']}]{extra}")
    for item in m['added']:
        out.append(f"  + MCP server {item['server']} ({item['file']}): {_launch(item)}")
    for item in m['removed']:
        out.append(f"  - MCP server {item['server']} ({item['file']}): {_launch(item)}")
    for item in m['changed']:
        out.append(f"  ~ MCP server {item['server']} ({item['file']}): {_launch(item['old'])} -> {_launch(item['new'])}")
    for change, sign in (('added', '+'), ('removed', '-')):
        for item in h[change]:
            matcher = f"[{item['matcher']}] " if item['matcher'] else ''
            out.append(f"  {sign} hook {item['event']} {matcher}({item['file']}): {item['command']}")
    for rel in c['new_gaps']:
        out.append(f"  ! new coverage gap (unreadable/over limit): {rel}")
    for rel in c['resolved_gaps']:
        out.append(f"  ✓ resolved coverage gap: {rel}")
    n = report['non_ai_layer_changes']
    if any(n.values()):
        out.append(f"  ({n['added']} added, {n['removed']} removed, {n['modified']} modified non-AI-layer file(s) not listed)")
    counts = (f"{sum(len(v) for v in p.values())} path, {sum(len(v) for v in m.values())} MCP, "
              f"{sum(len(v) for v in h.values())} hook, {len(c['new_gaps'])} new-gap change(s)")
    out.append(f"Summary: {counts}. Offline; nothing uploaded.")
    return '\n'.join(out)


def _launch(spec):
    if spec.get('url'):
        return spec['url']
    return ' '.join([spec.get('command', '')] + list(spec.get('args', []))).strip()
