"""Offline advisory matcher shared by `shoten lint` and the hosted scanner.

Data: `advisories.json`, a small snapshot imported at build/maintenance time by
`scripts/build_advisories.py` from OSV (GHSA, OpenSSF MAL, PyPA). Nothing here
touches the network. Results are one of:

  vulnerable              exact pin or installed/lock-resolved version is affected
  may_resolve_vulnerable  an unresolved range (^, ~, >=, partial) overlaps an affected range
  not_affected            the version/range does not overlap any known advisory
  not_checked             package outside the snapshot scope, or unparseable version

`not_checked` is never "safe": the snapshot covers only its listed packages.
"""
import json
import re
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).with_name('advisories.json')
VULNERABLE, MAY, NOT_AFFECTED, NOT_CHECKED = 'vulnerable', 'may_resolve_vulnerable', 'not_affected', 'not_checked'
_INF = (10 ** 9,)
_VERSION = re.compile(r'^v?(\d+(?:\.\d+)*)(?:[-.]?((?:a|b|rc|alpha|beta|pre|dev)[\w.]*))?$', re.I)


@lru_cache(maxsize=1)
def snapshot():
    try:
        return json.loads(DATA.read_text())
    except (OSError, ValueError):
        return None


SCOPE_NOTE = 'Only the packages listed in the offline snapshot were checked. Any other package is NOT CHECKED, not safe.'


def metadata():
    """Snapshot identity and scope. 2026-12-18 repair (R3): carries the scope note and per-ecosystem
    package counts so a consumer can say what was and was not checked."""
    snap = snapshot() or {}
    ecosystems = {}
    for p in snap.get('packages') or []:
        ecosystems[p['ecosystem']] = ecosystems.get(p['ecosystem'], 0) + 1
    return {k: snap.get(k) for k in ('schema', 'retrieved', 'data_version', 'source')} | {
        'packages': len(snap.get('packages') or []), 'ecosystems': ecosystems,
        'scope_note': snap.get('scope_note') or SCOPE_NOTE, 'available': bool(snap)}


def parse_version(text):
    """Comparable key; a pre-release sorts before its release. None if unparseable."""
    m = _VERSION.match(str(text or '').strip())
    if not m:
        return None
    nums = tuple(int(x) for x in m.group(1).split('.'))
    nums = nums + (0,) * (3 - len(nums)) if len(nums) < 3 else nums
    return nums + ((0, m.group(2).lower()) if m.group(2) else (1, ''))


def _bound(text):
    return (0, 0, 0, 0, '') if text in (None, '0') else parse_version(text)


def _intervals(advisory):
    """[(low, high_exclusive, high_inclusive_flag)] from OSV events; plus explicit versions."""
    out, explicit = [], set()
    for a in advisory['affected']:
        explicit.update(v for v in a.get('versions') or [])
        for r in a['ranges']:
            low = None
            for e in r['events']:
                if 'introduced' in e:
                    low = _bound(e['introduced'])
                elif 'fixed' in e and low is not None:
                    out.append((low, parse_version(e['fixed']), False))
                    low = None
                elif 'last_affected' in e and low is not None:
                    out.append((low, parse_version(e['last_affected']), True))
                    low = None
            if low is not None:
                out.append((low, None, False))
    return out, explicit


def _contains(interval, key):
    low, high, inclusive = interval
    if low is None or key < low:
        return False
    return high is None or (key <= high if inclusive else key < high)


def _overlaps(interval, lo, hi):
    """Spec range [lo, hi) overlaps the affected interval."""
    low, high, inclusive = interval
    if low is None:
        return False
    if hi is not None and low >= hi:
        return False
    if high is None:
        return True
    return lo <= high if inclusive else lo < high


def spec_range(spec):
    """(exact_key, None) for an exact version; (None, (lo, hi)) for a resolvable npm/PEP 440 range."""
    spec = str(spec or '').strip()
    if not spec or spec in ('latest', '*', 'x'):
        return None, None
    m = re.fullmatch(r'(?:==|=)?\s*v?(\d+\.\d+\.\d+(?:[-.]?[\w.]+)?)', spec)
    if m:
        return parse_version(m.group(1)), None
    m = re.fullmatch(r'([\^~]|>=|~=)\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?', spec)
    if m:
        op, a, b, c = m.group(1), int(m.group(2)), int(m.group(3) or 0), int(m.group(4) or 0)
        lo = (a, b, c, 1, '')
        if op == '>=':
            hi = None
        elif op == '^':
            hi = (a + 1, 0, 0, 0, '') if a else ((0, b + 1, 0, 0, '') if b else (0, 0, c + 1, 0, ''))
        elif op == '~=':
            hi = (a + 1, 0, 0, 0, '') if m.group(4) is None else (a, b + 1, 0, 0, '')
        else:   # ~
            hi = (a, b + 1, 0, 0, '') if m.group(3) is not None else (a + 1, 0, 0, 0, '')
        return None, (lo, hi)
    m = re.fullmatch(r'v?(\d+)(?:\.(\d+))?(?:\.x)?', spec)
    if m:   # partial version: 1 / 1.2 / 1.2.x
        a, b = int(m.group(1)), m.group(2)
        if b is None:
            return None, ((a, 0, 0, 1, ''), (a + 1, 0, 0, 0, ''))
        return None, ((a, int(b), 0, 1, ''), (a, int(b) + 1, 0, 0, ''))
    return None, None


def _package(ecosystem, name):
    snap = snapshot()
    if not snap:
        return None
    eco = {'pypi': 'PyPI', 'npm': 'npm'}.get(str(ecosystem).lower(), ecosystem)
    return next((p for p in snap['packages'] if p['ecosystem'] == eco and p['name'] == name), None)


def check(ecosystem, name, spec, resolved=False):
    """Classify one package/version spec. `resolved` marks an installed or lockfile version."""
    pkg = _package(ecosystem, name)
    if pkg is None:
        return {'status': NOT_CHECKED, 'reason': 'package outside the offline advisory scope', 'advisories': []}
    exact, rng = spec_range(spec)
    if exact is None and rng is None:
        return {'status': NOT_CHECKED, 'reason': 'version unresolved or unparseable', 'advisories': []}
    hits, seen_groups = [], set()
    for adv in pkg['advisories']:
        intervals, explicit = _intervals(adv)
        if exact is not None:
            hit = any(_contains(i, exact) for i in intervals) or str(spec).lstrip('=v') in explicit
        else:
            hit = any(_overlaps(i, rng[0], rng[1]) for i in intervals)
        if not hit:
            continue
        group = frozenset([adv['id'], *adv['aliases']])
        if any(group & g for g in seen_groups):
            continue   # GHSA/PYSEC/CVE aliases are one advisory
        seen_groups.add(group)
        fixed = sorted({e['fixed'] for a in adv['affected'] for r in a['ranges'] for e in r['events'] if 'fixed' in e},
                       key=lambda v: parse_version(v) or (0,))
        hits.append({'id': adv['id'], 'aliases': adv['aliases'][:4], 'summary': adv['summary'],
                     'malicious': adv['malicious'], 'fixed': fixed[-1] if fixed else None, 'url': adv['url']})
    if not hits:
        return {'status': NOT_AFFECTED, 'reason': 'no overlapping advisory in the snapshot', 'advisories': []}
    if exact is not None:
        return {'status': VULNERABLE, 'resolved': bool(resolved), 'reason': 'exact version is affected', 'advisories': hits}
    return {'status': MAY, 'reason': 'unresolved range overlaps an affected range; the installed version decides',
            'advisories': hits}


_LAUNCH = re.compile(r'^(@[\w.-]+/[\w.-]+|[\w.-]+)(?:(@|==|~=|>=)(.+))?$')


def split_launch(pkg):
    """'mcp-remote@0.1.15' -> ('mcp-remote', '0.1.15'); 'x==1.2' -> ('x', '1.2'); '@s/p' -> ('@s/p', '')."""
    m = _LAUNCH.match(str(pkg or '').strip())
    if not m:
        return None, None
    op, ver = m.group(2), m.group(3) or ''
    if op in ('~=', '>='):
        ver = op + ver
    return m.group(1), ver


def describe(result):
    first = result['advisories'][0]
    def label(a):
        cve = next((x for x in a['aliases'] if x.startswith('CVE-')), None)
        return f"{a['id']} ({cve})" if cve else a['id']
    ids = ', '.join(label(a) for a in result['advisories'][:3]) + (' …' if len(result['advisories']) > 3 else '')
    fix = f"; first fixed {first['fixed']}" if first.get('fixed') else '; no fixed version published'
    return f"{ids}: {first['summary'] or 'published advisory'}{fix}"
