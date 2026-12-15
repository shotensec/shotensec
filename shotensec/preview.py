"""Plain-English privacy preview of an already-collected bundle.

This module never reads customer files and never returns bundle text. It only
summarises what the deterministic collector would send: withheld secret files
(names only), masked inline strings, the folders included, the bundle size and
whether it fits under the 64 MB scan limit. Shared by `shoten preview` and the
local MCP server so both speak the same wording.
"""
import re
from pathlib import Path

from .bundle import BUNDLE_LIMIT_BYTES, human_bytes
from .privacy import secret_file

SUMMARY_SCHEMA = 'shoten_privacy_preview/1'
MASK_MARKER = re.compile(r'\[MASK(?:ED)?(?::[a-z0-9-]+)?\]')
LITERAL_MARKER = re.compile(r'\[MASKED:literal\]|\[MASK\]')
PATH_MARKER = re.compile(r'\[MASKED:path-[a-f0-9]{64}\]')
MODE_NOTE = re.compile(r'collection mode: (ai-layer|full-tree)(?:; (\d+) non-AI-layer file\(s\) skipped; '
                       r'(\d+) referenced local file\(s\) included)?')
SECRET_NAME_CAP = 20
FOLDER_CAP = 8
MASK_FILE_CAP = 5
# 0.2.5: a few masks per file is normal; hundreds of literal masks spread over
# many files is the signature of an ordinary word being over-masked.
OVERMASK_FILES = 25
OVERMASK_PER_FILE = 20


def scope_facts(bundle):
    """Collection mode and skipped/referenced counts recorded in the bundle notes."""
    for note in bundle.get('collection') or []:
        m = MODE_NOTE.match(note)
        if m:
            return {'mode': m.group(1),
                    'skipped_non_ai_layer_files': int(m.group(2) or 0),
                    'referenced_local_files': int(m.group(3) or 0)}
    return {'mode': 'unrecorded', 'skipped_non_ai_layer_files': 0, 'referenced_local_files': 0}


def mask_summary(bundle, roots=None):
    """Counts of every mask by category, so over-masking is visible before upload."""
    roots = [str(r) for r in (roots if roots is not None else bundle['scope']['roots'])]
    files = bundle['files']
    by_rule = {}
    for f in files:
        for c in f['credentials']:
            by_rule[c['label']] = by_rule.get(c['label'], 0) + 1
    literal_total, literal_files, per_file = 0, 0, []
    for f in files:
        if f['status'] != 'read' or not f['text']:
            continue
        n = len(LITERAL_MARKER.findall(f['text']))
        if n:
            literal_total += n
            literal_files += 1
            per_file.append((n, _relative(f['path'], roots)))
    per_file.sort(key=lambda item: (-item[0], item[1]))
    masked_paths = sum(1 for f in files if PATH_MARKER.search(f['path']))
    withheld = sum(1 for f in files if f['status'] == 'secret')
    suspicious = literal_files >= OVERMASK_FILES and literal_total >= OVERMASK_FILES * 2 or any(
        n >= OVERMASK_PER_FILE for n, _ in per_file)
    return {
        'total_masks': literal_total + sum(len(PATH_MARKER.findall(f['path'])) for f in files),
        'credential_detections_by_rule': dict(sorted(by_rule.items())),
        'literal_masks': literal_total,
        'files_with_literal_masks': literal_files,
        'top_masked_files': [{'path': path, 'masks': n} for n, path in per_file[:MASK_FILE_CAP]],
        'masked_path_labels': masked_paths,
        'secret_files_withheld': withheld,
        'possible_over_masking': bool(suspicious),
    }


def _relative(path, roots):
    best = None
    for root in roots:
        try:
            rel = Path(path).relative_to(root).as_posix()
        except ValueError:
            continue
        if best is None or len(rel) < len(best):
            best = rel
    return best or Path(path).name


def _folder_of(rel):
    parts = rel.split('/')
    if len(parts) > 1:
        return parts[0] + '/'
    return '(scope root files)'


def summarize(bundle, text=None):
    """Structured privacy facts. Contains no file content and no bundle text."""
    if text is None:
        from .bundle import dumps
        text = dumps(bundle)
    if isinstance(text, str):
        text = text.encode('utf-8')
    roots = [str(r) for r in bundle['scope']['roots']]
    files = bundle['files']

    secret = sorted({_relative(f['path'], roots) for f in files if f['status'] == 'secret'})
    secret_names = [Path(name).name for name in secret]
    secret_names = sorted(set(secret_names))
    withheld = len(secret)

    secret_dirs = sorted({Path(f['path']).name for f in files
                          if f['kind'] == 'dir' and secret_file(Path(f['path']))})

    masked_inline = sum(len(MASK_MARKER.findall(f['text'])) for f in files if f['status'] == 'read')
    credential_labels = sum(len(f['credentials']) for f in files)

    folders = {}
    read_files = 0
    for f in files:
        if f['status'] != 'read':
            continue
        read_files += 1
        label = _folder_of(_relative(f['path'], roots))
        entry = folders.setdefault(label, {'folder': label, 'files': 0, 'bytes': 0})
        entry['files'] += 1
        entry['bytes'] += int(f['bytes'])
    ranked = sorted(folders.values(), key=lambda e: (-e['bytes'], e['folder']))[:FOLDER_CAP]

    size = len(text)
    masks = mask_summary(bundle, roots)
    scope = scope_facts(bundle)
    profile = bundle.get('profile') or None
    excluded_by_profile = int((profile or {}).get('excluded_records') or 0)
    summary = {
        'schema': SUMMARY_SCHEMA,
        'uploaded': False,
        'scope': {
            'roots': roots,
            'home': bool(bundle['scope']['home']),
            'system': bool(bundle['scope']['system']),
            'mode': scope['mode'],
            'skipped_non_ai_layer_files': scope['skipped_non_ai_layer_files'],
            'referenced_local_files': scope['referenced_local_files'],
        },
        'mask_summary': masks,
        'totals': {
            'records': len(files),
            'files_read': read_files,
            'secret_files_withheld': withheld,
            'secret_directories_not_traversed': len(secret_dirs),
            'inline_strings_masked': masked_inline,
            'credential_labels': credential_labels,
            'unreadable_or_limited': sum(1 for f in files if f['status'] in ('limit', 'error')),
            'symlinks_not_followed': sum(1 for f in files if f['status'] == 'symlink'),
            'collection_notes': len(bundle['collection']),
            'files_excluded_by_profile': excluded_by_profile,
        },
        'secret_files': secret_names[:SECRET_NAME_CAP],
        'secret_files_truncated': max(0, len(secret_names) - SECRET_NAME_CAP),
        'secret_directories': secret_dirs[:SECRET_NAME_CAP],
        'folders': ranked,
        'folders_truncated': max(0, len(folders) - FOLDER_CAP),
        'bundle_bytes': size,
        'bundle_human': human_bytes(size),
        'limit_bytes': BUNDLE_LIMIT_BYTES,
        'fits_under_limit': size <= BUNDLE_LIMIT_BYTES,
        # Honest privacy facts (P0-2): no raw secret value is uploaded, but the
        # count of withheld files and masked values is what the customer needs.
        'known_secret_files_withheld': withheld,
        'inline_values_masked_by_pattern': masked_inline,
        'profile': None if not profile else {
            'applied': True,
            'path': profile.get('path'),
            'sha256': profile.get('sha256'),
            'exclude_globs': list(profile.get('exclude_globs') or []),
            'include_scopes': list(profile.get('include_scopes') or []),
            'excluded_records': excluded_by_profile,
            'tier1_kept': list(profile.get('tier1_kept') or []),
        },
    }
    return summary


def plain_english(summary):
    """The exact wording the customer skill asks the agent to relay."""
    totals = summary['totals']
    lines = ['Privacy preview — nothing has been uploaded.']
    roots = summary['scope']['roots']
    where = ', '.join(roots) if roots else '(no scope)'
    lines.append(f"  Scope: {where}")
    mode = summary['scope'].get('mode')
    if mode == 'ai-layer':
        lines.append(f"  Collection mode: ai-layer (agent configs, MCP, skills, hooks, rules, model files and "
                     f"{summary['scope']['referenced_local_files']} referenced local file(s)); "
                     f"{summary['scope']['skipped_non_ai_layer_files']} non-AI-layer file(s) skipped — "
                     "add --full-tree to collect the whole scope.")
    elif mode == 'full-tree':
        lines.append("  Collection mode: full-tree (explicit --full-tree): every readable file under the scope.")
    lines.append(f"  No raw secret value is uploaded: {totals['secret_files_withheld']} known secret "
                 f"files withheld, {totals['inline_strings_masked']} inline values masked by pattern.")
    names = ', '.join(summary['secret_files']) if summary['secret_files'] else 'none'
    extra = ' (+ more)' if summary['secret_files_truncated'] else ''
    lines.append(f"  {totals['secret_files_withheld']} secret files withheld: {names}{extra}")
    if totals.get('files_excluded_by_profile'):
        lines.append(f"  {totals['files_excluded_by_profile']} files excluded by .shoten/profile.yaml.")
    prof = summary.get('profile') or {}
    if prof.get('applied'):
        # P0-3 (Run 6): always name the profile that shaped the bundle, even when it
        # only narrowed the scan with include_scopes and excluded no record.
        lines.append(f"  Profile applied: {prof.get('path') or '(unknown)'} "
                     f"({len(prof.get('exclude_globs') or [])} exclude_globs, "
                     f"{len(prof.get('include_scopes') or [])} include_scopes, "
                     f"{totals['files_excluded_by_profile']} files excluded)")
        lines.append("  Tier-1 agent surfaces are always collected, at any depth (.claude, .cursor, "
                     ".github/workflows, .mcp.json, CLAUDE.md/AGENTS.md, SKILL.md, compose, templates): "
                     "a committed profile cannot hide them, whether it excludes them or omits them from include_scopes.")
    if prof.get('tier1_kept'):
        kept = ', '.join(prof['tier1_kept'][:5])
        lines.append(f"  Profile tried to hide {len(prof['tier1_kept'])} Tier-1 agent surface(s); "
                     f"kept for the scan: {kept}")
    if totals['secret_directories_not_traversed']:
        dirs = ', '.join(summary['secret_directories'])
        lines.append(f"  {totals['secret_directories_not_traversed']} secret directories not "
                     f"traversed: {dirs}")
    lines.append(f"  {totals['inline_strings_masked']} inline strings masked "
                 f"({totals['credential_labels']} credential labels detected).")
    masks = summary.get('mask_summary')
    if masks:
        lines.append('  Mask summary:')
        rules = ', '.join(f'{k} {v}' for k, v in masks['credential_detections_by_rule'].items()) or 'none'
        lines.append(f"    detections by rule: {rules}")
        lines.append(f"    literal masks: {masks['literal_masks']} across {masks['files_with_literal_masks']} file(s); "
                     f"secret files withheld: {masks['secret_files_withheld']}; "
                     f"masked path labels: {masks['masked_path_labels']}")
        if masks['top_masked_files']:
            top = ', '.join(f"{t['path']} ({t['masks']})" for t in masks['top_masked_files'])
            lines.append(f"    most-masked files: {top}")
        if masks['possible_over_masking']:
            lines.append("    WARNING: literal masks are unusually dense — check the files above for an ordinary "
                         "word being masked before you upload.")
    files = f"{totals['files_read']} files read, {summary['bundle_human']} bundle"
    fits = 'fits under' if summary['fits_under_limit'] else 'EXCEEDS'
    lines.append(f"  Size: {files}; {fits} the 64 MB scan limit.")
    if summary['folders']:
        listed = ', '.join(f"{f['folder']} ({f['files']})" for f in summary['folders'])
        more = ', …' if summary['folders_truncated'] else ''
        lines.append(f"  Folders going up: {listed}{more}")
    gaps = totals['unreadable_or_limited']
    if gaps:
        lines.append(f"  {gaps} files were unreadable or over the text limit — collection gaps, not passes.")
    return '\n'.join(lines)
