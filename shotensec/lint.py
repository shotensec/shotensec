"""Offline local lint for obvious AI-layer footguns (`shoten lint`).

Zero network, deterministic, stdlib only. It reads the same locally masked
evidence `collect` would build (secrets withheld, values masked, symlinks not
followed) and applies five small, public checks:

  SL001 unpinned package execution in MCP server definitions
  SL002 permission / approval bypass settings and flags
  SL003 hooks, referenced scripts, skills or instruction files that invoke
        network commands or touch credential stores (exfiltration footguns);
        echo/printf text and shell comments are not commands (0.2.6)
  SL004 hidden zero-width / bidirectional / tag Unicode in instruction files
  SL005 MCP package version with a published advisory or malware record
        (offline snapshot `advisories.json` shared with the hosted scanner;
        exact pins are affected, unresolved ranges only "may resolve")

This is a footgun lint, not the Shoten security assessment: a clean lint is
not a pass. Nothing is uploaded.
"""
import json
import re
import unicodedata
from pathlib import PurePosixPath

SCHEMA = 'shoten_lint/1'
SEVERITY_ORDER = {'low': 0, 'medium': 1, 'high': 2}

RULES = {
    'SL001': 'unpinned package execution in an MCP server definition',
    'SL002': 'permission or approval bypass',
    'SL003': 'hook, script, skill or instruction invokes a network command or credential store',
    'SL004': 'hidden zero-width / bidirectional Unicode in an instruction file',
    'SL005': 'MCP package version with a known advisory or malware record',
}

# ---------------------------------------------------------------- file roles

INSTRUCTION_NAMES = frozenset({'claude.md', 'claude.local.md', 'agents.md', 'gemini.md', 'skill.md',
                               'copilot-instructions.md', '.cursorrules', '.windsurfrules', '.clinerules',
                               '.goosehints', 'conventions.md', 'llms.txt', '.roomodes'})
INSTRUCTION_DIRS = frozenset({'.cursor', '.claude', '.agents', '.codex', '.pi', '.kiro', '.windsurf', '.gemini',
                              '.roo', '.continue', 'skills', '.clinerules', '.github', '.junie', '.amazonq'})
INSTRUCTION_SUFFIXES = ('.md', '.mdc', '.markdown', '.txt', '.prompt', '.jinja', '.jinja2', '.j2')


def _parts(rel):
    return [p for p in rel.split('/') if p]


def is_instruction(rel):
    parts = _parts(rel)
    if not parts:
        return False
    name = parts[-1].lower()
    if name in INSTRUCTION_NAMES or name.endswith(('.instructions.md', '.prompt.md', '.chatmode.md', '.agent.md')):
        return True
    return name.endswith(INSTRUCTION_SUFFIXES) and any(p in INSTRUCTION_DIRS for p in parts[:-1])


def is_hook(rel):
    parts = _parts(rel)
    if not parts:
        return False
    dirs = parts[:-1]
    for i, d in enumerate(dirs):
        if d in ('.husky', '.githooks') or (d == 'hooks' and (i == 0 or dirs[i - 1].startswith('.'))):
            return True
    name = parts[-1].lower()
    return name in ('hooks.json',)


def is_agent_config(rel):
    parts = _parts(rel)
    if not parts:
        return False
    name = parts[-1].lower()
    if any(p in INSTRUCTION_DIRS or p == '.vscode' for p in parts[:-1]):
        return True
    return ('mcp' in name and name.endswith(('.json', '.jsonc', '.json5', '.toml', '.yaml', '.yml'))) or name in (
        'opencode.json', 'opencode.jsonc', '.continuerc.json', '.aider.conf.yml', 'devcontainer.json')


# ---------------------------------------------------------------- SL001 MCP

RUNNERS = {'npx': 'npm', 'pnpx': 'npm', 'bunx': 'npm', 'uvx': 'pypi'}
NPM_PIN = re.compile(r'^(?:@[^/@\s]+/)?[^@\s/]+@(?:v?\d+(?:\.\d+){0,3}(?:[-+][\w.-]+)?)$')
NPM_MOVING = re.compile(r'@(?:latest|next|canary|beta|alpha|\*|x|dev|edge)$', re.I)
PY_PIN = re.compile(r'^[A-Za-z0-9_.\-\[\],]+(?:==|@)v?\d[\w.+-]*$')
TOKEN_SPLIT = re.compile(r'''"[^"]*"|'[^']*'|\S+''')


def _strip_jsonc(text):
    out, i, quote = [], 0, None
    while i < len(text):
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == '\\' and i + 1 < len(text):
                out.append(text[i + 1]); i += 2; continue
            if ch == quote:
                quote = None
        elif ch == '"':
            quote = ch; out.append(ch)
        elif text.startswith('//', i):
            while i < len(text) and text[i] != '\n':
                i += 1
            continue
        elif text.startswith('/*', i):
            end = text.find('*/', i + 2)
            out.append('\n' * text.count('\n', i, len(text) if end < 0 else end))
            i = len(text) if end < 0 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r',(\s*[}\]])', r'\1', ''.join(out))


def mcp_servers(text, rel=''):
    """{name: {'command': str, 'args': [str], 'url': str}} from JSON(C) or TOML MCP configs."""
    servers = {}
    name = PurePosixPath(rel).name.lower()
    if name.endswith('.toml'):
        try:
            import tomllib
            data = tomllib.loads(text)
        except (ValueError, ImportError):
            return servers
        block = data.get('mcp_servers') or data.get('mcpServers') or {}
        if isinstance(block, dict):
            for key, spec in block.items():
                if isinstance(spec, dict):
                    servers[str(key)] = _server(spec)
        return servers
    if not name.endswith(('.json', '.jsonc', '.json5')) and name not in ('.mcp.json.sample',):
        return servers
    try:
        data = json.loads(_strip_jsonc(text))
    except ValueError:
        return servers

    def visit(node, depth=0):
        if depth > 6 or not isinstance(node, dict):
            return
        for key, value in node.items():
            if key in ('mcpServers', 'servers', 'mcp_servers', 'context_servers') and isinstance(value, dict):
                for sname, spec in value.items():
                    if isinstance(spec, dict):
                        servers[str(sname)] = _server(spec)
            elif key == 'mcp' and isinstance(value, dict):
                # OpenCode: {"mcp": {"name": {"type": "local", "command": [...]}}}
                for sname, spec in value.items():
                    if isinstance(spec, dict) and ('command' in spec or 'url' in spec):
                        servers[str(sname)] = _server(spec)
                visit(value, depth + 1)
            elif isinstance(value, dict):
                visit(value, depth + 1)
    visit(data)
    return servers


def _server(spec):
    command = spec.get('command', '')
    args = spec.get('args', [])
    if isinstance(command, list):
        command, args = (str(command[0]) if command else ''), [str(a) for a in command[1:]] + (
            [str(a) for a in args] if isinstance(args, list) else [])
    if not isinstance(args, list):
        args = []
    url = spec.get('url') or spec.get('serverUrl') or spec.get('httpUrl') or ''
    return {'command': str(command), 'args': [str(a) for a in args], 'url': str(url),
            'type': str(spec.get('type') or spec.get('transport') or '')}


def unpinned_package(command, args):
    """(runner, package, why) for an unpinned `npx`/`uvx` style launch, else None."""
    tokens = [command] + list(args)
    if len(tokens) == 1 and ' ' in command:
        tokens = [t.strip('"\'') for t in TOKEN_SPLIT.findall(command)]
    base = PurePosixPath(tokens[0]).name.lower() if tokens else ''
    rest = tokens[1:]
    if base in ('pnpm', 'yarn') and rest[:1] == ['dlx']:
        base, rest = 'npx', rest[1:]
    if base in ('pipx',) and rest[:1] == ['run']:
        base, rest = 'uvx', rest[1:]
    if base not in RUNNERS:
        return None
    eco = RUNNERS[base]
    package, from_spec = None, None
    skip_next = False
    for i, tok in enumerate(rest):
        if skip_next:
            skip_next = False
            continue
        if tok in ('--from', '--package', '-p') and i + 1 < len(rest):
            from_spec = rest[i + 1]
            skip_next = True
            continue
        if tok.startswith('-'):
            if '=' in tok and tok.split('=', 1)[0] in ('--from', '--package'):
                from_spec = tok.split('=', 1)[1]
            continue
        package = tok
        break
    spec = from_spec or package
    if not spec:
        return None
    if eco == 'npm':
        if NPM_MOVING.search(spec):
            return base, spec, 'moving tag'
        if spec.startswith(('.', '/', '~')) or NPM_PIN.match(spec):
            return None
        return base, spec, 'no version pin'
    if spec.startswith(('.', '/', '~', 'git+', 'http')) or PY_PIN.match(spec) or '==' in spec:
        return None
    if spec.endswith('@latest'):
        return base, spec, 'moving tag'
    return base, spec, 'no version pin'


# ---------------------------------------------------------------- SL005 known-bad

# Offline advisory snapshot shared with the hosted scanner (`shotensec/advisories.json`,
# imported at maintenance time from OSV: GHSA, OpenSSF MAL, PyPA). Exact or
# lock-resolved versions are "affected"; unresolved ranges only "may resolve" to an
# affected version; packages outside the snapshot are not checked (never "safe").
from . import advisories as _adv

_SNAP_NAMES = sorted({p['name'] for p in (_adv.snapshot() or {}).get('packages') or [] if p['advisories']},
                     key=len, reverse=True)
_KNOWN_NAMES = '|'.join(re.escape(n) for n in _SNAP_NAMES) or r'(?!x)x'
# `mcp-remote@0.1.15` / `@^0.1.15` / `@>=0.1.16` (npm) and `mcp==1.0.0` / `mcp@1.0.0` (PyPI via
# uvx/pipx) in launches/instructions; `"mcp-remote": "0.1.15"` / `"^0.1.15"` in package.json.
# 2026-12-18 repair (R2): range operators are captured and passed unpadded to the shared
# matcher, so lint classifies a launch exactly like the hosted scanner's L6-R36.
KNOWN_BAD_AT = re.compile(r'(?<![\w@/.-])(' + _KNOWN_NAMES + r')(?:@|(?=[=~>]=))'
                          r'((?:[\^~]|>=|~=|==?)?\s*v?\d+(?:\.\d+){0,3}(?:\.x)?)(?!\w|\.\d)')
KNOWN_BAD_DEP = re.compile(r'"(' + _KNOWN_NAMES + r')"\s*:\s*"((?:[\^~]|>=)?\s*[=v]?\d+(?:\.\d+){0,3})"')


_SNAP_ECO = {}
for _p in (_adv.snapshot() or {}).get('packages') or []:
    _SNAP_ECO.setdefault(_p['name'], []).append(_p['ecosystem'])
_PYPI_LAUNCHERS = {'uvx', 'pipx', 'pip', 'pip3', 'uv'}
_NPM_LAUNCHERS = {'npx', 'bunx', 'pnpm', 'dlx', 'npm', 'yarn', 'bun'}
_LAUNCH_WORD = re.compile(r'(?<![\w./-])(' + '|'.join(sorted(_PYPI_LAUNCHERS | _NPM_LAUNCHERS, key=len, reverse=True))
                          + r')(?![\w.-])')


def _launcher_eco(launcher):
    launcher = PurePosixPath(str(launcher or '')).name.lower()
    return 'PyPI' if launcher in _PYPI_LAUNCHERS else 'npm' if launcher in _NPM_LAUNCHERS else None


def _launch_ecosystems(text, rel):
    """{arg: [ecosystems]} for package arguments of structured MCP launches
    (uvx/pipx → PyPI, npx/bunx/pnpm → npm). A token used by two servers with
    different launchers keeps both ecosystems instead of the first one only."""
    out = {}
    for spec in mcp_servers(text, rel).values():
        eco = _launcher_eco(spec['command'])
        for arg in spec['args']:
            if eco and not arg.startswith('-'):
                ecos = out.setdefault(arg, [])
                if eco not in ecos:
                    ecos.append(eco)
    return out


def _sl005_ecosystems(package, token, line, start, launches, dep):
    """Ecosystems to check for one SL005 match: structured launcher, nearest launcher word on the
    line, package.json (npm), else the snapshot's ecosystem for that name."""
    if dep:
        return ['npm']
    if token in launches:
        return list(launches[token])
    words = _LAUNCH_WORD.findall(line[:start])
    if words:
        return [_launcher_eco(words[-1])]
    return _SNAP_ECO.get(package, ['npm'])


def known_bad(package, version):
    """(advisory_id, why, fixed) when an exact `package@version` is affected, else None (0.2.6 API)."""
    exact = str(version or '').strip().lstrip('=v')
    if re.fullmatch(r'\d+(?:\.\d+){0,3}', exact) and exact.count('.') < 2:
        exact = '.'.join((exact.split('.') + ['0', '0'])[:3])
    result = _adv.check('npm', package, exact)
    if result['status'] != _adv.VULNERABLE:
        return None
    first = result['advisories'][0]
    return first['id'], first['summary'] or 'published advisory', first['fixed']


def _line_of(text, needle, default=1):
    if not needle:
        return default
    i = text.find(needle)
    return default if i < 0 else text.count('\n', 0, i) + 1


# ---------------------------------------------------------------- SL002 bypass

BYPASS = [
    (re.compile(r'bypassPermissions'), 'high', 'Claude Code permission mode bypassPermissions'),
    (re.compile(r'--dangerously-skip-permissions|dangerouslySkipPermissions|skipDangerousModePermissionPrompt'),
     'high', 'Claude Code dangerously-skip-permissions'),
    (re.compile(r'--dangerously-bypass-approvals-and-sandbox'), 'high', 'Codex bypasses approvals and sandbox'),
    (re.compile(r'''(?i)\bapproval[_-]policy\b\s*[=:]\s*["']?never\b'''), 'high', 'approval_policy = never'),
    (re.compile(r'''(?i)\bask[_-]for[_-]approval\b\s*[=:]\s*["']?never\b|--ask-for-approval[= ]never'''),
     'high', 'approval disabled (never)'),
    (re.compile(r'''(?i)\bsandbox[_-]mode\b\s*[=:]\s*["']?danger-full-access|--sandbox[= ]danger-full-access'''),
     'high', 'sandbox danger-full-access'),
    (re.compile(r'''"chat\.tools\.(?:global\.)?autoApprove"\s*:\s*true'''), 'high', 'VS Code chat tools auto-approve'),
    (re.compile(r'(?<![\w-])--yolo\b|"yolo"\s*:\s*true|\byoloMode\b\s*[:=]\s*true'), 'high', 'YOLO / auto-approve mode'),
    (re.compile(r'"enableAllProjectMcpServers"\s*:\s*true'), 'medium',
     'every project MCP server auto-enabled without review'),
    (re.compile(r'"alwaysAllow"\s*:\s*\[\s*"'), 'medium', 'MCP tools always allowed without confirmation'),
]

# ---------------------------------------------------------------- SL003 exfil

# `&('i'+'e'+'x')` runs Invoke-Expression without spelling it. Only a quoted
# `+` join behind `&` or `.` that spells it is rewritten; every part is bounded.
_PS_SPLIT_CALL = re.compile(r"""(?<![\w&])[&.][ \t]{0,8}\([ \t]{0,8}((?:['"][A-Za-z-]{0,32}['"][ \t]{0,8}\+[ \t]{0,8}){1,31}['"][A-Za-z-]{0,32}['"])[ \t]{0,8}\)""")


def _ps_join_calls(line):
    if "+" not in line:
        return line
    return _PS_SPLIT_CALL.sub(
        lambda m: " iex" if "".join(re.findall(r"[A-Za-z-]+", m.group(1))).lower() in ("iex", "invoke-expression") else m.group(0), line)

NETWORK = re.compile(r'(?<![\w.-])(curl|wget|nc|ncat|netcat|socat|telnet|scp|rsync|ftp|tftp|'
                     r'Invoke-WebRequest|Invoke-RestMethod|iwr|irm)(?![\w.-])')
DEV_TCP = re.compile(r'/dev/(?:tcp|udp)/')
CRED_STORE = re.compile(r'(?:~|\$HOME|\$\{HOME\})/\.(?:aws|ssh|kube|docker|gnupg|netrc|npmrc|pypirc|git-credentials|'
                        r'config/gh|config/gcloud|azure)\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|'
                        r'/etc/shadow|\bprintenv\b|\benv\s*\|')
PRINT_COMMANDS = frozenset({'echo', 'printf'})
_REDIRECT = re.compile(r'^\d*(?:>>?|<|&>|>&)')


def _subst_end(line, i):
    """Index after the `)` closing the `$(`/`<(`/`>(` whose `$`/`<`/`>` is line[i]."""
    depth, j, quote = 0, i + 1, None
    while j < len(line):
        ch = line[j]
        if quote:
            if ch == '\\' and quote == '"':
                j += 2; continue
            if ch == quote:
                quote = None
        elif ch in '"\'':
            quote = ch
        elif ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return len(line)


def shell_exec_view(line):
    """The parts of one shell line that execute: printed text and comments removed.

    `echo " curl http://localhost:8787"` prints instructions and runs nothing.
    Kept: every non-echo/printf command, the redirection targets of echo/printf
    (`> /dev/tcp/…`) and every `$( )`, `<( )`, `>( )` or backtick substitution
    anywhere outside single quotes, because the shell runs those.
    """
    segments, words, word, subs = [], [], [], []
    i, quote = 0, None

    def end_word():
        if word:
            words.append(''.join(word)); word.clear()

    def end_segment(sep=''):
        end_word()
        if words:
            segments.append((list(words), sep))
        words.clear()

    while i < len(line):
        ch = line[i]
        if quote == "'":
            if ch == "'":
                quote = None
            word.append(ch); i += 1; continue
        if ch == '\\' and i + 1 < len(line):
            word.append(line[i:i + 2]); i += 2; continue
        if ch in '$<>' and line.startswith('(', i + 1):
            end = _subst_end(line, i)
            subs.append(line[i + 2:end - 1] if line[end - 1:end] == ')' else line[i + 2:end])
            word.append(line[i:end]); i = end; continue
        if ch == '`':
            end = line.find('`', i + 1)
            end = len(line) if end < 0 else end
            subs.append(line[i + 1:end])
            word.append(line[i:end + 1]); i = end + 1; continue
        if quote == '"':
            if ch == '"':
                quote = None
            word.append(ch); i += 1; continue
        if ch in '"\'':
            quote = ch; word.append(ch); i += 1; continue
        if ch == '#' and not word:
            break                                   # unquoted comment
        if ch in '<>':
            # Unquoted redirection is its own token even without spaces
            # (`echo hi>/dev/tcp/…`); an fd number (`2>`) or `&` (`&>`) stays attached.
            if word and not re.fullmatch(r'\d+|&', ''.join(word)):
                end_word()
            j = i
            while j < len(line) and line[j] in '<>&' and not line.startswith('(', j):
                j += 1
            word.append(line[i:j]); end_word(); i = j; continue
        if ch in ' \t':
            end_word(); i += 1; continue
        if ch in '|;&' and not (ch == '&' and (line.startswith('>', i + 1) or (word and word[-1].endswith('>')))):
            two = line[i:i + 2]
            sep = two if two in ('||', '&&', '|&') else ch
            end_segment(sep); i += len(sep); continue
        word.append(ch); i += 1
    end_segment()

    view = []
    for seg_words, sep in segments:
        lead = 0
        while lead < len(seg_words) and (re.fullmatch(r'[A-Za-z_]\w*=\S*', seg_words[lead])
                                         or seg_words[lead] in ('sudo', 'command', 'builtin', 'exec', 'time')):
            lead += 1
        cmd = PurePosixPath(seg_words[lead]).name if lead < len(seg_words) else ''
        if cmd in PRINT_COMMANDS:
            kept, k = list(seg_words[:lead]), lead
            while k < len(seg_words):
                w = seg_words[k]
                if _REDIRECT.match(w):
                    kept.append(w)
                    if re.fullmatch(r'\d*(?:>>?|<|&>|>&)', w) and k + 1 < len(seg_words):
                        kept.append(seg_words[k + 1]); k += 1
                k += 1
            view.append(' '.join([cmd] + kept[lead:] if kept[lead:] else [cmd]))
        else:
            view.append(' '.join(seg_words))
        if sep:
            view.append(sep)
    for sub in subs:   # substitutions run even inside echo arguments / double quotes
        view.extend((';', shell_exec_view(sub)))
    return ' '.join(view)


PIPE_SHELL = re.compile(r'\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*python[0-9.]*\b|\|\s*iex\b')
NEGATION = re.compile(r"(?i)\b(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|"
                      r"avoid|forbid(?:den)?|prohibit(?:ed)?|block(?:ed|s)?|deny|denied|without)\b")
HOOK_COMMAND_KEYS = ('"command"', "'command'", 'command =', 'command:')

# ---------------------------------------------------------------- SL004 unicode

HIDDEN = {}
for cp in (0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0x00AD, 0xFEFF):
    HIDDEN[cp] = 'zero-width'
for cp in (0x200E, 0x200F, 0x061C, *range(0x202A, 0x202F), *range(0x2066, 0x206A)):
    HIDDEN[cp] = 'bidi-control'
HIDDEN_RX = re.compile('[' + ''.join(re.escape(chr(c)) for c in sorted(HIDDEN)) + '\U000E0000-\U000E007F]')


def _relative(path, roots):
    best = None
    for root in roots:
        prefix = root.rstrip('/') + '/'
        if path.startswith(prefix):
            rel = path[len(prefix):]
            if best is None or len(rel) < len(best):
                best = rel
        elif path == root:
            best = PurePosixPath(path).name
    return best if best is not None else path


def lint_text(rel, text, referenced=False):
    """Findings for one file's (already masked) text.

    `referenced` marks a local script named by an agent config/hook/MCP
    definition; it runs like a hook, so SL003 applies to it.
    """
    findings = []

    def add(rule, severity, line, message, column=None):
        item = {'rule': rule, 'severity': severity, 'path': rel, 'line': line, 'message': message}
        if column is not None:
            item['column'] = column
        findings.append(item)

    lines = text.splitlines()
    name = PurePosixPath(rel).name.lower()
    agent_config = is_agent_config(rel)
    instruction = is_instruction(rel)
    real_hook = is_hook(rel)
    hook = real_hook or referenced
    # 0.2.6: a script named by a config/doc but not under a hook folder is a
    # "referenced script", not a hook; shell-parse it (and hook files) so
    # echo/printf text and comments do not count as executed commands.
    # 0.2.7: a shell script under an agent folder (`.claude/hooks/x.sh`) is also an
    # "agent config" by path; it is still shell, so printed text must not count as executed.
    shell = hook and not instruction and not name.endswith(
        ('.json', '.jsonc', '.toml', '.yaml', '.yml', '.py', '.js', '.mjs', '.cjs', '.ts', '.md')) and (
        not agent_config or name.endswith(('.sh', '.bash', '.zsh')))
    origin = 'hook' if real_hook else 'referenced script' if referenced else 'hook command'
    skill = name == 'skill.md' or 'skills' in _parts(rel)[:-1]
    doc_kind = 'skill' if skill else 'rule/instruction'
    # SL001: MCP definitions (structured), line located by the package string.
    if agent_config or 'mcp' in name:
        for sname, spec in sorted(mcp_servers(text, rel).items()):
            hit = unpinned_package(spec['command'], spec['args'])
            if hit:
                runner, package, why = hit
                add('SL001', 'high' if why == 'moving tag' else 'medium', _line_of(text, package),
                    f'MCP server "{sname}" runs `{runner} {package}` ({why}); pin an exact version')
    # SL005: MCP package versions in the offline advisory snapshot (launches, docs, package.json).
    if agent_config or instruction or hook or 'mcp' in name or name == 'package.json':
        launches = _launch_ecosystems(text, rel) if (agent_config or 'mcp' in name) else {}
        for n, line in enumerate(lines, 1):
            seen = set()
            for rx in (KNOWN_BAD_AT, KNOWN_BAD_DEP):
                for m in rx.finditer(line):
                    package, spec = m.group(1), m.group(2).replace(' ', '')
                    ecos = _sl005_ecosystems(package, m.group(0).strip('"'), line, m.start(),
                                             launches, rx is KNOWN_BAD_DEP)
                    if (package, spec, tuple(ecos)) in seen:
                        continue
                    seen.add((package, spec, tuple(ecos)))
                    exact = spec.lstrip('=v')
                    result = {'status': _adv.NOT_CHECKED}
                    for eco in ecos:
                        result = _adv.check(eco, package, spec)
                        if result['status'] in (_adv.VULNERABLE, _adv.MAY):
                            break
                    if result['status'] == _adv.VULNERABLE:
                        fixed = result['advisories'][0]['fixed']
                        fix = f'upgrade to >= {fixed}' if fixed else 'remove it'
                        add('SL005', 'high', n, f'`{package}@{exact}` is affected by {_adv.describe(result)}; {fix}')
                    elif result['status'] == _adv.MAY:
                        add('SL005', 'medium', n, f'`{package}` range `{spec}` is unresolved and may install an '
                            f'affected version ({_adv.describe(result)}); pin an exact fixed version or check the lockfile')
    # SL002: bypass flags in agent configs, hooks and instruction files.
    if agent_config or instruction or hook or name.endswith(('.json', '.jsonc', '.toml', '.yaml', '.yml')):
        for n, line in enumerate(lines, 1):
            for rx, severity, message in BYPASS:
                if rx.search(line):
                    add('SL002', severity, n, message)
                    break
    # SL003: network commands / credential stores in hooks and instructions,
    # plus hook commands embedded in agent settings (`"command": "curl …"`).
    for n, line in enumerate(lines, 1):
        embedded = agent_config and any(k in line for k in HOOK_COMMAND_KEYS)
        if not (hook or instruction or embedded):
            continue
        if not (NETWORK.search(line) or DEV_TCP.search(line) or CRED_STORE.search(line)):
            continue
        line = _ps_join_calls(line)
        view = shell_exec_view(line) if shell else line
        net = NETWORK.search(view) or DEV_TCP.search(view)
        cred = CRED_STORE.search(view)
        if not (net or cred):
            continue
        piped = bool(PIPE_SHELL.search(view))
        what = net.group(0) if net else cred.group(0)
        where = origin if (hook or embedded) and not instruction else doc_kind
        if net and (cred or piped):
            add('SL003', 'high', n, f'`{what}` with {"a credential store" if cred else "output piped to a shell"}'
                                    f' in a {where} — possible exfiltration or remote code execution')
        elif cred and not instruction:
            add('SL003', 'high', n, f'reads credential store `{what}` from a {where}')
        elif cred:
            # 0.2.6: a skill/instruction that names a credential store tells the
            # agent to touch it. Guard rules ("never read ~/.ssh") stay visible at low.
            guard = bool(NEGATION.search(line))
            env_dump = bool(re.fullmatch(r'printenv|env\s*\|', what))   # diagnostic, not a credential file
            add('SL003', 'low' if guard or env_dump else 'medium', n,
                f'references credential store `{what}` in a {where}' + (' (guard wording)' if guard else ''))
        elif net:
            add('SL003', 'medium' if not instruction else 'low', n,
                f'invokes network command `{what}` from a {where}')
    # SL004: hidden characters in instruction surfaces (and any agent config).
    if instruction or agent_config or hook:
        for n, line in enumerate(lines, 1):
            for m in HIDDEN_RX.finditer(line):
                ch = m.group()
                if ch == '﻿' and n == 1 and m.start() == 0:
                    continue  # leading BOM
                cp = ord(ch)
                kind = 'tag-character' if 0xE0000 <= cp <= 0xE007F else HIDDEN.get(cp, 'hidden')
                label = unicodedata.name(ch, f'U+{cp:04X}')
                add('SL004', 'high', n, f'{kind} U+{cp:04X} {label}', column=m.start() + 1)
    return findings


def _is_skill_vendored_nm(rel, skill_dirs):
    """True when a node_modules path sits inside a skill folder (not normal app node_modules)."""
    parts = _parts(rel)
    if 'node_modules' not in parts:
        return False
    nm_idx = parts.index('node_modules')
    if 'skills' in parts[:nm_idx]:
        return True
    prefix = '/'.join(parts[:nm_idx])
    return any(prefix == sd or prefix.startswith(sd + '/') for sd in skill_dirs if sd)


def lint_bundle(bundle, referenced=()):
    roots = [str(r) for r in bundle['scope']['roots']]
    referenced = set(referenced)
    skill_dirs = set()
    for f in bundle['files']:
        if f['kind'] != 'file':
            continue
        rel = _relative(f['path'], roots)
        if PurePosixPath(rel).name.lower() == 'skill.md':
            parent = str(PurePosixPath(rel).parent)
            skill_dirs.add('' if parent == '.' else parent)
    findings = []
    for f in bundle['files']:
        if f['status'] != 'read' or not f['text'] or f['kind'] != 'file':
            continue
        rel = _relative(f['path'], roots)
        skill_nm = _is_skill_vendored_nm(rel, skill_dirs)
        if '/node_modules/' in '/' + rel and not skill_nm:
            continue
        findings.extend(lint_text(rel, f['text'], referenced=(rel in referenced or skill_nm)))
    findings.sort(key=lambda x: (-SEVERITY_ORDER[x['severity']], x['path'], x['line'], x['rule']))
    gaps = sorted(_relative(f['path'], roots) for f in bundle['files'] if f['status'] in ('error', 'limit'))
    return {'schema': SCHEMA, 'uploaded': False, 'roots': roots, 'findings': findings,
            'counts': {s: sum(1 for x in findings if x['severity'] == s) for s in ('high', 'medium', 'low')},
            'unreadable': gaps,
            'note': 'offline footgun lint only; a clean lint is not a security pass'}


def render(report):
    out = []
    findings = report['findings']
    if not findings:
        out.append('shoten lint: no AI-layer footguns found (offline; not a security pass).')
    else:
        width = max(len(f"{x['path']}:{x['line']}") for x in findings)
        out.append(f"{'SEVERITY':8}  {'RULE':5}  {'LOCATION':{width}}  MESSAGE")
        for x in findings:
            loc = f"{x['path']}:{x['line']}"
            out.append(f"{x['severity'].upper():8}  {x['rule']:5}  {loc:{width}}  {x['message']}")
        c = report['counts']
        out.append(f"{len(findings)} finding(s): {c['high']} high, {c['medium']} medium, {c['low']} low. Nothing uploaded.")
    if report['unreadable']:
        out.append(f"{len(report['unreadable'])} file(s) unreadable or over the text limit (not linted): "
                   + ', '.join(report['unreadable'][:5]) + (' …' if len(report['unreadable']) > 5 else ''))
    return '\n'.join(out)
