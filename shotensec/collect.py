"""Read local evidence without evaluating security rules. Offline and stdlib only."""
import collections
import fnmatch
import hashlib
import importlib.metadata as metadata
import json
import os
import re
import shutil
import stat
import subprocess
import sys as _sys
import time
from pathlib import Path

from . import __version__
from . import bundle as bundle_module
from .bundle import MAX_RECORDS, MAX_TEXT_BYTES, ByteBudget, human_bytes
from .formats import sniff, pickle_walk, gguf_chat_templates, gguf_data_end
from .privacy import Redactor, is_sample, mask_env_sample, secret_file

# Public discovery data, independent of the private rulepack.
CATALOG = {
    'version': '4',
    # `.shoten` holds this tool's own history/bundles: never re-collect it.
    'skip_dirs': ['.git', '__pycache__', '.venv', 'venv', '.mypy_cache', '.pytest_cache', '.tox', 'dist', 'build', '.next', '.cache', '.shoten'],
    'text_suffixes': ['.json', '.toml', '.yaml', '.yml', '.py', '.ipynb', '.md', '.markdown', '.txt', '.sh', '.bash', '.ps1', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.tf', '.hcl', '.pth',
                      # 2026-12-08 coverage audit: Cursor rules, JSONC/JSON5 harness configs, shells, ini-style configs
                      '.mdc', '.jsonc', '.json5', '.zsh', '.fish', '.cfg', '.ini', '.conf',
                      # 2026-12-09 A3: chat templates and agent prompt files are instruction surface
                      '.jinja', '.jinja2', '.j2', '.prompt', '.tsx', '.jsx', '.rs', '.go', '.rb', '.java', '.c', '.cpp', '.h', '.cs', '.php'],
    'text_names': ['.cursorrules', '.windsurfrules', '.gitattributes', 'CODEOWNERS', 'Makefile', 'justfile', 'config', 'attributes', 'Dockerfile',
                   # agent rule/mode files without a suffix, agent ignore files (they decide what the agent may read),
                   # Ollama Modelfile (TEMPLATE/SYSTEM = chat-template surface), Containerfile
                   '.clinerules', '.roomodes', '.goosehints', '.aiderignore', '.cursorignore', '.codeiumignore',
                   '.geminiignore', '.clineignore', '.rooignore', '.copilotignore', 'Modelfile', 'Containerfile',
                   # agent ignore files that decide what the agent may read
                   '.gitignore'],
    'model_suffixes': ['.bin', '.pt', '.pth', '.ckpt', '.pkl', '.pickle', '.safetensors', '.gguf', '.onnx', '.joblib', '.dill', '.mar', '.npy', '.h5', '.keras', '.tar'],
    'process_names': ['ollama', 'vllm', 'sglang', 'llama-server', 'litellm', 'lmdeploy', 'lms'],
}
MAX_MODEL_READ = 64_000_000
# Executable hook scripts usually have no suffix; their parent folder says what they are.
HOOK_DIRS = ('hooks', '.husky', '.githooks')

# --home: per-user harness configuration (public discovery data). Files are read
# as text; directories are walked with the normal skip/secret/symlink rules.
# Conversation transcripts/session logs (~/.claude/projects, ~/.codex/sessions …)
# are deliberately NOT listed: they are private content, not configuration.
HOME_FILES = (
    # Claude Code / Claude Desktop
    '.claude/settings.json', '.claude/settings.local.json', '.claude.json', '.claude/CLAUDE.md',
    '.claude/plugins/known_marketplaces.json', '.claude/plugins/installed_plugins.json',
    '.config/Claude/claude_desktop_config.json',
    'Library/Application Support/Claude/claude_desktop_config.json',
    'AppData/Roaming/Claude/claude_desktop_config.json',
    # Codex
    '.codex/config.toml', '.codex/AGENTS.md', '.codex/hooks.json',
    # Gemini CLI / Antigravity
    '.gemini/settings.json', '.gemini/GEMINI.md', '.gemini/config/mcp_config.json', '.gemini/antigravity/mcp_config.json',
    # Cursor / Windsurf / Kiro / Amp / Zed / Continue / Goose / Aider / OpenCode / Pi
    '.cursor/mcp.json', '.codeium/windsurf/mcp_config.json', '.codeium/windsurf/memories/global_rules.md',
    '.kiro/settings/mcp.json', '.config/amp/settings.json', '.config/zed/settings.json',
    '.continue/config.json', '.continue/config.yaml', '.config/goose/config.yaml', '.aider.conf.yml',
    '.config/opencode/opencode.json', '.config/opencode/opencode.jsonc', '.config/opencode/AGENTS.md',
    '.pi/settings.json', '.pi/agent/settings.json', '.pi/agent/mcp.json', '.pi/agent/AGENTS.md',
    # VS Code (Copilot agent mode MCP + settings), Linux / macOS / Windows
    '.config/Code/User/settings.json', '.config/Code/User/mcp.json',
    'Library/Application Support/Code/User/settings.json', 'Library/Application Support/Code/User/mcp.json',
    'AppData/Roaming/Code/User/settings.json', 'AppData/Roaming/Code/User/mcp.json',
    # Cline / Roo Code MCP settings (VS Code global storage)
    '.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json',
    '.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json',
    'Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json',
    # Git executable config (hooksPath, fsmonitor, credential helpers) and shell startup
    '.gitconfig', '.config/git/config',
    '.bashrc', '.bash_profile', '.zshrc', '.zshenv', '.zprofile', '.profile', '.config/fish/config.fish',
)
HOME_DIRS = (
    '.claude/skills', '.claude/agents', '.claude/commands', '.claude/hooks', '.claude/plugins',
    '.agents/skills', '.codex/skills', '.codex/prompts',
    '.gemini/extensions', '.gemini/commands', '.cursor/rules', '.kiro/steering',
    '.config/opencode/agent', '.config/opencode/command', '.config/opencode/plugin',
    '.pi/skills', '.pi/agent/skills', '.continue/assistants', 'Documents/Cline/Rules',
)


def command(args, timeout=8):
    if not shutil.which(args[0]):
        return None
    try:
        # Version probes need no customer credentials. Force Docker to the local
        # Unix socket, ignoring remote contexts; prevent Ollama's version probe
        # from reaching a configured remote model service.
        env = {k: v for k, v in os.environ.items() if k in ('PATH','LANG','LC_ALL','SYSTEMROOT','WINDIR')}
        env.update(HOME='/dev/null', DOCKER_CONFIG='/dev/null', DOCKER_HOST='unix:///var/run/docker.sock', OLLAMA_HOST='127.0.0.1:0')
        import selectors
        import signal
        import time
        p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, start_new_session=os.name == 'posix')
        sel = selectors.DefaultSelector()
        output = bytearray()
        try:
            sel.register(p.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not sel.select(remaining):
                    return None
                chunk = os.read(p.stdout.fileno(), min(65_536, MAX_TEXT_BYTES + 1 - len(output)))
                if not chunk:
                    p.wait(timeout=max(0.01, deadline - time.monotonic()))
                    return output.decode('utf-8', 'replace')
                output.extend(chunk)
                if len(output) > MAX_TEXT_BYTES:
                    return None
        finally:
            sel.close()
            if os.name == 'posix':
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            elif p.poll() is None:
                p.kill()
            p.stdout.close()
            p.wait(timeout=2)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None



def git_code(root, args):
    # These plumbing queries must never invoke repo-local hooks or helper programs.
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0', GIT_OPTIONAL_LOCKS='0', GIT_PAGER='cat')
    try:
        code = subprocess.run(['git', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', '-C', str(root), *args], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8).returncode
        return code if code in (0, 1, 128) else -1
    except (OSError, subprocess.SubprocessError):
        return -1


# ---------------------------------------------------------------- .shoten/profile.yaml
#
# A deliberately tiny, stdlib-only YAML subset: the two documented list fields
# (`exclude_globs`, `include_scopes`). Unknown keys are ignored so a richer
# hand-written profile still works; malformed input becomes a note, never a
# failed scan.
PROFILE_NAME = '.shoten/profile.yaml'
PROFILE_MAX_BYTES = 64 * 1024
PROFILE_KEYS = ('exclude_globs', 'include_scopes')
# Tier-1 agent surfaces a committed profile may never exclude or scope out (P0-3).
# They decide what the AI system can do, so hiding them would blind the scan.
# P0-3 (Run 6): the patterns are depth-agnostic, so a nested `packages/app/.claude/`
# or `skills/evil/SKILL.md` is protected exactly like a root-level one.
DEFAULT_EXCLUDES = ('vendor', '.ruff_cache', '.idea',
                    'coverage', '.coverage', 'htmlcov', '.nuxt', '.output')

TIER1_GLOBS = (
    '**/.agents/**', '**/.codex/**', '**/.gemini/**', '**/.pi/**', '**/.roo/**',
    '**/.kiro/**', '**/.continue/**', '**/.windsurf/**', '**/skills/**',
    '**/*mcp*.json', '**/*mcp*.yaml', '**/*mcp*.yml', '**/GEMINI.md',
    '**/.cursorrules', '**/.windsurfrules', '**/.clinerules', '**/.roomodes',
    '**/.goosehints', '**/.aiderignore', '**/.cursorignore', '**/.codeiumignore',
    '**/.geminiignore', '**/.clineignore', '**/.rooignore', '**/.copilotignore',
    '**/*mcp*.toml', '**/*mcp*.jsonc', '**/*mcp*.json5',
    *(f'**/{name}' for name in HOME_FILES),
    *(f'**/{name}/**' for name in HOME_DIRS),
    '**/.claude/**', '**/.cursor/**', '**/.github/workflows/**', '**/.mcp.json',
    '**/CLAUDE.md', '**/AGENTS.md', '**/SKILL.md',
    '**/docker-compose*.yml', '**/docker-compose*.yaml', '**/compose*.yml',
    '**/compose*.yaml', '**/hooks/**', '**/.husky/**', '**/.githooks/**',
    '**/*.sh', '**/*director*.py', '**/*agent*.py', '**/*ceo*.py',
    '**/*.prompt', '**/*.jinja', '**/*.jinja2', '**/*.j2', '**/templates/*.jinja', '**/templates/*.jinja2', '**/templates/*.j2',
)
# Path components that name a Tier-1 surface or an ancestor of one. A directory
# carrying one of these may not be pruned. `..` never matches: the variants are
# compared as whole path segments.
TIER1_COMPONENTS = ('.agents', '.codex', '.gemini', '.pi', '.roo', '.kiro',
                    '.continue', '.windsurf', 'skills', '.claude', '.cursor', '.github', '.mcp.json', 'CLAUDE.md', 'AGENTS.md',
                    'SKILL.md', 'templates')
TIER1_PREFIXES = ('docker-compose', 'compose')
# P0-3 (Run 6): walking a restricted directory to rescue a nested Tier-1 surface is
# bounded so a huge excluded tree cannot turn a preview into a full filesystem walk.
TIER1_RESCUE_MAX_ENTRIES = 50_000
_TIER1_MARKERS = frozenset(TIER1_COMPONENTS) | frozenset(
    name.split('/')[0] for name in (*HOME_FILES, *HOME_DIRS)) | frozenset({
    '.cursorrules', '.windsurfrules', '.clinerules', '.roomodes', '.goosehints',
    '.aiderignore', '.cursorignore', '.codeiumignore', '.geminiignore',
    '.clineignore', '.rooignore', '.copilotignore', 'GEMINI.md'})


# These are trusted, shipped discovery patterns, not user-supplied profile
# globs. Match their suffixes once with a compiled union instead of allocating
# a segment-DP matrix for every pattern on every file. Profile globs retain the
# bounded DP matcher below (including its adversarial-pattern protections).
def _tier1_pattern(pattern):
    segments = pattern.split('/')
    chunks = []
    for i, segment in enumerate(segments):
        if segment == '**':
            chunks.append('.*' if i == len(segments) - 1 else '(?:[^/]+/)*')
        else:
            # fnmatch's wrapper is (?s:...)\Z; stars within a segment cannot
            # cross a slash. Shipped patterns contain no question marks.
            chunks.append(fnmatch.translate(segment)[4:-3].replace('.*', '[^/]*'))
            if i < len(segments) - 1:
                chunks.append('/')
    return ''.join(chunks)


_TIER1_PATTERN = re.compile('(?:' + '|'.join(_tier1_pattern(p) for p in TIER1_GLOBS) + r')\Z')


def tier1_kind(rel):
    """'surface' for a Tier-1 agent surface, 'ancestor' for a folder that may hold one."""
    p = rel if isinstance(rel, Path) else Path(str(rel or ''))
    rel = p.as_posix().strip('/')
    if not rel or rel == '.':
        return ''
    parts = p.parts
    if (secret_file(p) or any('secrets' in part.lower() for part in parts)
            or any(part in HOOK_DIRS for part in parts)
            or p.name.lower().startswith('.env') or p.name.lower() == 'git-credentials'
            or p.suffix.lower() in ('.sh', '.pem', '.prompt', '.jinja', '.jinja2', '.j2')
            or (p.suffix.lower() == '.py' and any(x in p.name.lower() for x in ('director', 'agent', 'ceo')))):
        return 'surface'
    if not any(part in _TIER1_MARKERS or part.startswith(TIER1_PREFIXES)
               or 'mcp' in part for part in parts):
        return ''
    if _TIER1_PATTERN.fullmatch(rel):
        return 'surface'
    for part in rel.split('/'):
        if part in TIER1_COMPONENTS or part.startswith(TIER1_PREFIXES):
            return 'ancestor'
    return ''


SECRET_DIR_MAX_ENTRIES = 50
GIT_MODULES_MAX_DEPTH = 8
GIT_MODULES_MAX_FILES = 256
GIT_MODULES_MAX_DIRS = 512
# Bounded inspection of vendored node_modules/ inside skill folders (L6-T4):
# normal app node_modules/ stays skipped (package.json only), while a skill
# shipping its own node_modules/ is abnormal and can hide staged loaders.
SKILL_NM_MAX_DEPTH = 4
SKILL_NM_MAX_FILES = 128
SKILL_NM_MAX_DIRS = 256
SKILL_NM_MAX_SCAN_ENTRIES = 4096
SKILL_NM_CODE_SUFFIXES = frozenset({'.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.py', '.sh', '.bash', '.ps1'})
# Native programs and libraries inside a skill folder (TrojanPony, 2026-11-26): recorded by path,
# size and SHA-256 only. Their bytes are hashed, never decoded or exported.
SKILL_NATIVE = re.compile(r'\.(?:exe|scr|msi|com|dll|ocx|dylib|so(?:\.\d+)*)$', re.I)
SKILL_NATIVE_MAGIC = (b'MZ', b'\x7fELF', b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xfe\xed\xfa\xce')
SKILL_NATIVE_MAX_FILES = 64
SKILL_NATIVE_HASH_BYTES = 64_000_000   # per file; TrojanPony padded its library to 8-16 MB
SKILL_NATIVE_HASH_TOTAL = 256_000_000
SKILL_SNIFF_BYTES = 256
SKILL_NM_PRIORITY_STEMS = frozenset({'index', 'main', 'cli', 'init', 'setup', 'install', 'postinstall', 'preinstall', 'loader', 'bootstrap', 'entry'})

# ---------------------------------------------------------------- AI-layer scope (0.2.5)
#
# Default scope: the local AI layer, not the whole repository (Akai Tek Labs /
# OWASP BLT audit: 1,161 source files were collected when ~16 paths were agent
# configuration). `--full-tree` restores the legacy full walk explicitly.
SCOPE_AI_LAYER = 'ai-layer'
SCOPE_FULL_TREE = 'full-tree'
SCOPE_MODES = (SCOPE_AI_LAYER, SCOPE_FULL_TREE)
# Agent/harness directories: everything below them is AI-layer evidence.
AI_DIRS = frozenset({'.claude', '.cursor', '.codex', '.agents', '.pi', '.kiro', '.windsurf', '.gemini',
                     '.roo', '.continue', 'skills', '.clinerules', '.junie', '.amazonq', '.trae',
                     '.augment', '.opencode', '.goose', '.aider', '.devcontainer', '.zed', '.cline'})
AI_GITHUB_DIRS = frozenset({'workflows', 'instructions', 'prompts', 'chatmodes', 'agents'})
AI_NAMES = frozenset({
    'claude.md', 'claude.local.md', 'agents.md', 'gemini.md', 'skill.md', '.mcp.json', 'copilot-instructions.md',
    '.cursorrules', '.windsurfrules', '.clinerules', '.roomodes', '.goosehints', '.aiderignore', '.cursorignore',
    '.codeiumignore', '.geminiignore', '.clineignore', '.rooignore', '.copilotignore', '.aider.conf.yml',
    'opencode.json', 'opencode.jsonc', '.continuerc.json', 'llms.txt', 'conventions.md', '.mcp.json.sample',
    '.gitignore',  # agent ignore surface: Claude Code / Cursor honour it when deciding what to read
    '.git',  # submodule/worktree gitdir pointer file (regular file; L6-R29)
    # model / inference configuration
    'modelfile', 'tokenizer_config.json', 'generation_config.json', 'special_tokens_map.json', 'devcontainer.json',
    # dependency manifests (MCP / AI packages; small, not source code)
    'package.json', 'pyproject.toml', 'requirements.txt', 'pipfile',
})
AI_NAME_GLOBS = ('*mcp*.json', '*mcp*.jsonc', '*mcp*.json5', '*mcp*.toml', '*mcp*.yaml', '*mcp*.yml',
                 'requirements*.txt', 'docker-compose*.yml', 'docker-compose*.yaml', 'compose*.yml', 'compose*.yaml',
                 '*.instructions.md', '*.prompt.md', '*.chatmode.md', '*.agent.md', 'chat_template*',
                 '*director*.py', '*agent*.py', '*ceo*.py')
AI_SUFFIXES = frozenset({'.jinja', '.jinja2', '.j2', '.prompt'})
# Files whose text may name a local script the agent runs (hooks, MCP servers).
REFERENCE_SOURCE_SUFFIXES = frozenset({'.json', '.jsonc', '.json5', '.toml', '.yaml', '.yml', '.md', '.mdc',
                                       '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', ''})
REFERENCE = re.compile(r'(?<![\w@:/.$-])((?:\$\{?[A-Za-z_]+\}?/|~/|\.{1,2}/|/)?(?:[\w@.+-]+/)*[\w@+-][\w@.+-]*'
                       r'\.(?:sh|bash|zsh|fish|py|js|mjs|cjs|ts|ps1|rb|pl|lua|php))(?![\w-])')
PROJECT_VARS = ('CLAUDE_PROJECT_DIR', 'workspaceFolder', 'workspaceRoot', 'PWD', 'PROJECT_ROOT', 'GITHUB_WORKSPACE')
PROJECT_VAR_TAIL = re.compile(r'\$\{?(?:' + '|'.join(PROJECT_VARS) + r')\}?\\*["\']?$')
MAX_REFERENCED_FILES = 256
REFERENCE_DEPTH = 2


def _hook_dir(dirs):
    """Agent/Git hook folders, not application code that happens to say `hooks` (React)."""
    for i, d in enumerate(dirs):
        if d in ('.husky', '.githooks'):
            return True
        if d == 'hooks' and (i == 0 or dirs[i - 1].startswith('.')):
            return True
    return False


def ai_layer_path(rel, model_suffixes=None):
    """True when a scope-relative file path belongs to the local AI layer."""
    parts = [x for x in str(rel).replace('\\', '/').split('/') if x and x != '.']
    if not parts:
        return False
    dirs, name = parts[:-1], parts[-1]
    lname = name.lower()
    suffix = os.path.splitext(lname)[1]
    # Secrets an agent could read: presence only, contents are never collected.
    if (secret_file(Path(*parts)) or lname.startswith('.env') or lname == 'git-credentials'
            or any(secret_directory(d) for d in dirs)):
        return True
    if _hook_dir(dirs):
        return True
    models = CATALOG['model_suffixes'] if model_suffixes is None else model_suffixes
    if suffix in models and not any(d in ('site-packages', 'dist-packages', 'node_modules') for d in dirs):
        return True
    if suffix in AI_SUFFIXES or lname in AI_NAMES or any(fnmatch.fnmatchcase(lname, g) for g in AI_NAME_GLOBS):
        return True
    # Treat case variants as the same discovery surface for portability; do not
    # normalize record paths or merge case-distinct files on Linux.
    if any(d.lower() in AI_DIRS for d in dirs):
        return True
    for i, d in enumerate(dirs):
        if d == '.github' and (i + 1 < len(dirs) and dirs[i + 1] in AI_GITHUB_DIRS):
            return True
        if d == '.vscode' and suffix in ('.json', '.jsonc'):
            return True
    return False


def ai_layer_dir(rel):
    return ai_layer_path(str(rel).rstrip('/') + '/_')


def secret_directory(part):
    return re.fullmatch(r'\.?[\w-]*secrets?', part, re.I) is not None


def secret_container(path):
    return any(secret_directory(part) for part in Path(path).parent.parts)


def secret_metadata(path):
    path = Path(path)
    name = path.name.lower()
    if secret_container(path):
        # Public/documentation children remain withheld metadata, not secrets.
        if name.startswith('readme') or path.suffix.lower() in ('.md', '.pub') or name == 'known_hosts':
            return False
        if (name in ('env', 'git-credentials', 'architect_vps')
                or name.startswith('.env')
                or fnmatch.fnmatch(name, '*secret*.json')
                or fnmatch.fnmatch(name, 'token*.json')):
            return True
        return secret_file(Path(path.name))
    return secret_file(path)


def collection_tier(path):
    """Protect executable/agent/secret surfaces even inside bulk folders."""
    p = Path(path)
    name = p.name.lower()
    if tier1_kind(p):
        return 1
    if (p.suffix.lower() in ('.md', '.markdown', '.txt', '.log')
            or any(part.lower() in ('context', 'backups', 'reports', 'vendor', 'vendored',
                                     'node_modules', 'templates') for part in p.parts)):
        return 3
    return 2


def git_names(root, args):
    """Local filename plumbing only. Never inspect remote URLs or contact a remote."""
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT='0', GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1')
    try:
        result = subprocess.run(
            ['git', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null',
             '-C', str(root), *args], env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8)
        if result.returncode or len(result.stdout) > 16_000_000:
            return None
        return set(os.fsdecode(x) for x in result.stdout.split(b'\0') if x)
    except (OSError, subprocess.SubprocessError):
        return None


def _unquote_scalar(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        body = value[1:-1]
        if value[0] == '"':
            body = body.replace('\\"', '"').replace('\\\\', '\\')
        return body
    return value


def _split_inline_list(value):
    body = value.strip()
    if not (body.startswith('[') and body.endswith(']')):
        return None
    items, current, quote = [], [], None
    for ch in body[1:-1]:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
            current.append(ch)
        elif ch == ',':
            items.append(''.join(current))
            current = []
        else:
            current.append(ch)
    items.append(''.join(current))
    return [x for x in (_unquote_scalar(item) for item in items) if x]


def _strip_yaml_comment(line):
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote and (i == 0 or line[i - 1] != '\\'):
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == '#':
            return line[:i]
    return line


def parse_profile(text):
    """Parse the minimal profile subset; never raises on ordinary YAML noise."""
    data = {key: [] for key in PROFILE_KEYS}
    section = None
    for raw in text.splitlines():
        line = _strip_yaml_comment(raw).rstrip()
        if not line.strip():
            continue
        stripped = line.strip()
        if stripped.startswith('- '):
            if section:
                item = _unquote_scalar(stripped[2:].strip())
                if item:
                    data[section].append(item)
            continue
        if ':' not in stripped:
            section = None
            continue
        key, _, value = stripped.partition(':')
        key = key.strip().strip('"\'')
        value = value.strip()
        section = None
        if key not in data:
            continue
        if not value:
            section = key
            data[key] = []
            continue
        inline = _split_inline_list(value)
        if inline is not None:
            data[key] = inline
        elif value.startswith(('[', '{')):
            data[key] = []
        else:
            data[key] = [x for x in [_unquote_scalar(value)] if x]
    return data


def read_profile(path, notes):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        with os.fdopen(fd, 'rb') as fh:
            data = fh.read(PROFILE_MAX_BYTES + 1)
    except OSError as e:
        notes.append(f'profile ignored ({type(e).__name__}): {path}')
        return {}, {}
    if len(data) > PROFILE_MAX_BYTES:
        notes.append(f'profile ignored (too large): {path}')
        return {}, {}
    meta = {'path': str(path), 'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}
    try:
        parsed = parse_profile(data.decode('utf-8'))
    except UnicodeDecodeError:
        notes.append(f'profile ignored (not UTF-8): {path}')
        return {}, meta
    if parsed.get('exclude_globs') or parsed.get('include_scopes'):
        notes.append(f"profile applied: {path} (sha256 {meta['sha256'][:16]}…; "
                     f"{len(parsed['exclude_globs'])} exclude pattern(s), "
                     f"{len(parsed['include_scopes'])} include scope(s))")
    return parsed, meta


# P1-5 (Wave 3 audit): the profile glob compiler used a backtracking regex, so a
# ~40-byte committed pattern (`a/` + `**/`x7 + `zz`, `d/` + `*a`x12 + `*b`) hung
# collect/preview/MCP for seconds per path. Matching is now a linear segment DP
# with hard caps: repeated `**/` collapsed, <=8 wildcards per pattern, <=64
# patterns per profile.
MAX_GLOB_WILDCARDS = 8
MAX_PROFILE_PATTERNS = 64
_GLOB_CACHE = {}


def normalise_glob(pattern):
    p = str(pattern).strip().replace('\\', '/')
    while p.startswith('./'):
        p = p[2:]
    p = p.lstrip('/')
    if p.startswith('!'):
        p = p[1:]
    if p.endswith('/'):
        p += '**'
    return p


def _collapse_glob(pattern):
    """Normalise a pattern and collapse repeated `**/` runs (no regex)."""
    p = normalise_glob(pattern)
    while '**/**' in p:
        p = p.replace('**/**', '**')
    return p


def glob_segments(pattern):
    """Compiled segment list for the DP matcher, or None if the pattern is rejected."""
    cached = _GLOB_CACHE.get(pattern)
    if cached is not None:
        return cached
    p = _collapse_glob(pattern)
    wildcards = p.count('*') + p.count('?')
    result = None if wildcards > MAX_GLOB_WILDCARDS else p.split('/')
    _GLOB_CACHE[pattern] = result
    return result


def _match_segments(pattern_segments, path_segments):
    """Segment-by-segment glob match. `**` spans zero or more path segments."""
    n, m = len(pattern_segments), len(path_segments)
    reach = [[False] * (m + 1) for _ in range(n + 1)]
    reach[0][0] = True
    for i in range(n + 1):
        row = reach[i]
        for j in range(m + 1):
            if not row[j]:
                continue
            if i < n:
                seg = pattern_segments[i]
                if seg == '**':
                    reach[i + 1][j] = True
                    if j < m:
                        row[j + 1] = True
                elif j < m and fnmatch.fnmatchcase(path_segments[j], seg):
                    reach[i + 1][j + 1] = True
    return reach[n][m]


def matches_glob(rel, pattern):
    """Gitignore-style match: slash-free patterns hit any component."""
    rel = rel.replace(os.sep, '/')
    pattern = _collapse_glob(pattern)
    if not pattern:
        return False
    if '/' not in pattern:
        if pattern.count('*') + pattern.count('?') > MAX_GLOB_WILDCARDS:
            return False
        return any(fnmatch.fnmatchcase(part, pattern) for part in rel.split('/'))
    segments = glob_segments(pattern)
    if segments is None:
        return False
    return _match_segments(segments, rel.split('/'))


class LimitedReader:
    def __init__(self, fh):
        self.fh, self.remaining = fh, MAX_MODEL_READ
    def read(self, n=-1):
        if n < 0 or n > self.remaining:
            raise ValueError('model metadata read limit')
        data = self.fh.read(n)
        self.remaining -= len(data)
        return data
    def seek(self, *args):
        return self.fh.seek(*args)
    def tell(self):
        return self.fh.tell()


def model_facts(fh, suffix, size, redact, notes):
    head = fh.read(4096)
    kind = sniff(head)
    out = dict(kind=kind, zip_directory=False, zip_prefix=0, archive_error='', pickles=[], keras=[], templates=[], gguf_error='', tensor_error='', tensor_count=0, tensor_end=0, tensor_note='', trailing=dict(nonzero=False, prefix_hex='', mz=False, dos_message=False))
    if kind != 'zip' and size > 22:
        fh.seek(max(0, size - 65_557))
        out['zip_directory'] = b'PK\x05\x06' in fh.read(65_557)
    def pickle(data, member):
        w = pickle_walk(data)
        w['globals'] = [list(g) for g in w['globals']]
        w['error'] = w['error'] or ''
        w['member'] = member
        out['pickles'].append(w)
    if kind in ('pickle', 'pickle-proto0?'):
        if size <= MAX_MODEL_READ:
            fh.seek(0); pickle(fh.read(MAX_MODEL_READ), '')
        else:
            notes.append('pickle metadata omitted: read limit')
    elif kind == 'zip':
        import zipfile
        try:
            fh.seek(0)
            with zipfile.ZipFile(fh) as z:
                infos = z.infolist()
                if len(infos) > 5000:
                    raise ValueError('archive member limit')
                out['zip_prefix'] = infos[0].header_offset if infos else 0
                remaining = MAX_MODEL_READ
                for i in infos:
                    if i.file_size > remaining:
                        notes.append('archive member omitted: size limit'); continue
                    if i.filename.endswith(('.pkl', '/data', '.pickle')) or i.filename.rsplit('/', 1)[-1] in ('data.pkl', 'constants.pkl', 'attributes.pkl'):
                        remaining -= i.file_size
                        pickle(z.read(i), i.filename)
                    elif i.filename.endswith('config.json') and i.file_size < MAX_TEXT_BYTES and suffix == '.keras':
                        remaining -= i.file_size
                        out['keras'].append(dict(member=i.filename, text=z.read(i).decode('utf-8', 'replace')))
        except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError, RuntimeError) as e:
            out['archive_error'] = type(e).__name__
    elif kind == 'tar':
        import tarfile
        try:
            fh.seek(0)
            with tarfile.open(fileobj=fh) as tf:
                remaining = MAX_MODEL_READ
                for count, m in enumerate(tf):
                    if count >= 5000:
                        raise ValueError('archive member limit')
                    if m.isfile() and m.size <= remaining and m.name.rsplit('/', 1)[-1] in ('pickle', 'sys_info', 'storages'):
                        f = tf.extractfile(m)
                        if f:
                            remaining -= m.size; pickle(f.read(m.size), m.name)
        except (OSError, ValueError, tarfile.TarError) as e:
            out['archive_error'] = type(e).__name__
    if suffix == '.gguf' and kind == 'gguf':
        try:
            fh.seek(0)
            for k, t in gguf_chat_templates(LimitedReader(fh)):
                out['templates'].append(dict(key=k, text=t, sha256=hashlib.sha256(t.encode()).hexdigest()))
        except (OSError, ValueError, KeyError, __import__('struct').error) as e:
            out['gguf_error'] = type(e).__name__
        try:
            fh.seek(0)
            n, end, note = gguf_data_end(LimitedReader(fh))
            out.update(tensor_count=n, tensor_end=end, tensor_note=note or '')
            if n and not note and size > end:
                fh.seek(end)
                data = fh.read(min(size - end, 1 << 20))
                first = data.lstrip(b'\0')[:16]
                # Only format bytes; redact printable arbitrary content in the prefix.
                signatures = (b'MZ', b'\x7fELF', b'PK\x03\x04', b'\x1f\x8b', b'7z\xbc\xaf\x27\x1c', b'\xfd7zXZ', b'\x28\xb5\x2f\xfd', b'\xcf\xfa\xed\xfe', b'\x78\x9c', b'\x78\xda')
                prefix = next((s for s in signatures if first.startswith(s)), b'')
                out['trailing'] = dict(nonzero=bool(data.strip(b'\0')), prefix_hex=prefix.hex(), mz=b'MZ' in data[:4096], dos_message=b'This program cannot be run in DOS mode' in data)
        except (OSError, ValueError, KeyError, __import__('struct').error) as e:
            out['tensor_error'] = type(e).__name__
    # Every string, including globals and embedded config, passes the same privacy filter.
    def clean(v):
        if type(v) is str:
            return redact.text(v)[0]
        if type(v) is list:
            return [clean(x) for x in v]
        if type(v) is dict:
            return {k: clean(x) for k, x in v.items()}
        return v
    return clean(out)


class _TrimBulk(Exception):
    """Internal constant-cost Tier-3 rejection; no contributor ranking."""



def bundle_host_label():
    """0.2.7: uploaded bundles carry a generic host label, not the machine hostname.
    The field stays (schema compatibility); SHOTEN_HOST_LABEL sets it explicitly."""
    label = os.environ.get('SHOTEN_HOST_LABEL', '')
    label = ''.join(c for c in label if c.isascii() and (c.isalnum() or c in '.-_'))[:64]
    return label or 'local'

def collect(scopes=(), home=False, system=False, baseline=None, tools_export=None, *, catalog=None, version_fn=None, command_fn=None,
            profile=None, exclude=(), max_bundle_bytes=None, progress=True, progress_stream=None,
            progress_every=1000, progress_interval=2.0, scope_mode=SCOPE_FULL_TREE, scope_report=None):
    """Collect one masked evidence bundle.

    `scope_mode` is 'ai-layer' (agent configs, MCP, skills, hooks, rules,
    model/inference files, dependency manifests and local files those configs
    reference) or 'full-tree' (every readable file). Every user-facing entry
    point (CLI collect/preview/scan/lint, MCP server) defaults to 'ai-layer'
    since 0.2.5 and needs an explicit --full-tree; this library default stays
    'full-tree' so existing programmatic callers keep their contract.
    `scope_report`, when a dict, receives the scope facts for local display.
    """
    if scope_mode not in SCOPE_MODES:
        raise ValueError('scope_mode must be ai-layer or full-tree')
    layer_mode = scope_mode == SCOPE_AI_LAYER
    layer_skipped, referenced, outside_refs = set(), set(), set()
    policies = {}
    catalog = CATALOG if catalog is None else catalog
    # Catalogs add discovery only; no shell expressions, commands or rule values.
    if set(catalog) != set(CATALOG) or not isinstance(catalog['version'], str) or any(not isinstance(catalog[k], list) or not all(isinstance(v, str) and len(v) < 200 for v in catalog[k]) for k in CATALOG if k != 'version'):
        raise ValueError('invalid discovery catalog')
    roots = [Path(os.path.abspath(os.path.expanduser(str(p)))) for p in scopes]
    h = Path.home()
    redact = Redactor()
    files, notes = {}, []
    pending, trimmed, git_cache = {}, {}, {}
    repo_cache, safe_parents, permitted_parents = {}, {}, {}
    tiers = {}
    bulk_exhausted = False
    git_directories = {}
    text_cache = {}
    discovering = True
    sys = dict(packages=[], commands={}, environment={}, processes=[], git=[], extensions=[], startup_files=[])
    # Read the module attribute so a test or operator can patch the limit.
    limit = bundle_module.MAX_BUNDLE_BYTES if max_bundle_bytes is None else int(max_bundle_bytes)
    if limit <= 0:
        raise ValueError('max_bundle_bytes must be positive')
    tier3_limit = limit - 1_000_000 if limit >= 4_000_000 else limit
    budget = ByteBudget(limit)
    stream = (_sys.stderr if progress_stream is None else progress_stream) if progress else None
    progress_state = {'count': 0, 'last': time.monotonic()}
    profiles = {}
    if profile:
        data, meta = read_profile(Path(os.path.abspath(os.path.expanduser(str(profile)))), notes)
        profiles = {r: (data, meta) for r in roots}
    else:
        for r in roots:
            candidate = r / PROFILE_NAME
            if candidate.is_file():
                data, meta = read_profile(candidate, notes)
                profiles[r] = (data, meta)
    # A profile may shape a scan but may never switch off the agent surfaces that
    # decide what an AI system can do (P0-3, Wave 3 audit). Anything it tries to
    # hide here is kept and reported instead.
    profile_state = {'excluded': 0, 'tier1_kept': set()}
    root_prefixes = [str(r).rstrip(os.sep) + os.sep
                     for r in sorted(roots, key=lambda r: -len(str(r)))]

    def folder_label(path):
        for prefix in root_prefixes:
            if path == prefix.rstrip(os.sep):
                return '(scope root)'
            if path.startswith(prefix):
                rel = path[len(prefix):]
                return rel.split(os.sep, 1)[0] + '/' if os.sep in rel else '(scope root files)'
        return '(external)'

    def account(record):
        encoded = json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode('utf-8')
        budget.add(record['path'], len(encoded), folder_label(record['path']))
        progress_state['count'] += 1
        now = time.monotonic()
        every = int(progress_every or 0)
        if stream is not None and (now - progress_state['last'] >= progress_interval or (every and progress_state['count'] % every == 0)):
            print(f"collecting: {progress_state['count']} records, {human_bytes(budget.total)}", file=stream)
            progress_state['last'] = now
        if budget.exceeded():
            if tiers.get(record['path']) == 3:
                raise _TrimBulk
            raise budget.error(roots)
    allowed = roots.copy()
    if home:
        allowed.append(h)
    resolved_allowed = {}
    def permitted(p):
        resolved = p.resolve()
        for r in allowed:
            if r not in resolved_allowed:
                resolved_allowed[r] = r.resolve()
            boundary = resolved_allowed[r]
            if resolved == boundary or boundary in resolved.parents:
                return True
        return False
    def safe_parent(p):
        key = str(p)
        if key not in safe_parents:
            safe_parents[key] = not p.is_symlink() and (p.parent == p or safe_parent(p.parent))
        return safe_parents[key]

    def repository(p):
        key = str(p)
        if key not in repo_cache:
            marker = p / '.git'
            if marker.exists() or marker.is_symlink():
                repo_cache[key] = p
            else:
                repo_cache[key] = None if p.parent == p else repository(p.parent)
        return repo_cache[key]

    def permitted_file(p):
        # Resolve each parent once; the leaf is opened with O_NOFOLLOW and its
        # lstat must be regular before this check. Direct input files may be
        # allowed separately from their containing directory.
        if p in allowed:
            return permitted(p)
        parent = p.parent
        if parent not in permitted_parents:
            permitted_parents[parent] = permitted(parent)
        return permitted_parents[parent]

    skill_folders = {}
    native_state = {'files': 0, 'bytes': 0, 'more': False}

    def skill_folder(folder):
        """A folder on a `skills/` path, or one with a SKILL.md at most three levels up."""
        key = str(folder)
        if key not in skill_folders:
            found = 'skills' in [x.lower() for x in Path(scope_path(folder)).parts]
            probe = folder
            for _ in range(4):
                if found:
                    break
                found = any((probe / n).is_file() for n in ('SKILL.md', 'skill.md', 'Skill.md'))
                if probe in allowed or probe.parent == probe:
                    break
                probe = probe.parent
            skill_folders[key] = found
        return skill_folders[key]

    def skill_unknown_file(p, st):
        """'text' for a `#!` script, 'native' for a program or library (noted here), else None.

        Only called for a regular file in a skill folder whose name says nothing about its type."""
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            head = fh.read(SKILL_SNIFF_BYTES)
            if not SKILL_NATIVE.search(p.name) and not head.startswith(SKILL_NATIVE_MAGIC):
                script = head.removeprefix(b'\xef\xbb\xbf').startswith(b'#!')
                return 'text' if script and st.st_size <= MAX_TEXT_BYTES else None
            if native_state['files'] >= SKILL_NATIVE_MAX_FILES:
                if not native_state['more']:
                    native_state['more'] = True
                    notes.append(f'skill native binaries: only the first {SKILL_NATIVE_MAX_FILES} were hashed; more are present')
                return 'native'
            native_state['files'] += 1
            digest = 'not computed: large file'
            if st.st_size <= SKILL_NATIVE_HASH_BYTES and native_state['bytes'] + st.st_size <= SKILL_NATIVE_HASH_TOTAL:
                native_state['bytes'] += st.st_size
                h_, left = hashlib.sha256(head), st.st_size - len(head)
                while left > 0 and (chunk := fh.read(min(1 << 20, left))):
                    h_.update(chunk)
                    left -= len(chunk)
                digest = h_.hexdigest()
            notes.append(f'skill_native_binary: {p} (bytes={st.st_size}; sha256={digest})')
            return 'native'

    def classify(p, st, explicit=False):
        suffix = p.suffix.lower()
        is_model = suffix in catalog['model_suffixes'] and not any(x in ('site-packages', 'dist-packages') for x in p.parts)
        hook_script = p.parent.name in HOOK_DIRS and not p.name.endswith('.sample') and st.st_size <= MAX_TEXT_BYTES
        gitlink = p.name == '.git' and st.st_size <= 4096
        is_text = (explicit or hook_script or gitlink or is_sample(p) or suffix in catalog['text_suffixes']
                   or p.name in catalog['text_names'] or p.name.startswith('Dockerfile.')
                   or fnmatch.fnmatch(p.name.lower(), '*mcp*.json'))
        return is_model, is_text

    def scope_path(p):
        for root in sorted(allowed, key=lambda r: -len(str(r))):
            if p.is_relative_to(root):
                if p == root:
                    return Path(p.name) if root in roots else p
                relative = p.relative_to(root)
                if secret_directory(root.name) or secret_file(Path(root.name) / '_child'):
                    return Path(root.name) / relative
                return relative
        return p

    def secret_dir(p):
        return secret_directory(p.name) or secret_container(scope_path(p) / '_child') or secret_file(scope_path(p) / '_child')

    def _add_record(p, explicit=False, proc_alias=False):
        p = Path(p)
        key = str(p)
        if key in files:
            return
        if len(files) >= MAX_RECORDS:
            if 'file limit reached; collection truncated' not in notes:
                notes.append('file limit reached; collection truncated')
            return
        f = dict(id=hashlib.sha256(key.encode()).hexdigest(), path=key, kind='file', bytes=0, status='metadata', text='', invalid_utf8=False, credentials=[], model={})
        files[key] = f
        try:
            st = p.lstat()
            f['bytes'] = st.st_size
            if stat.S_ISLNK(st.st_mode) or not proc_alias and not safe_parent(p.parent):
                f.update(kind='symlink', status='symlink'); notes.append(f'symlink not followed: {p}'); return
            if stat.S_ISDIR(st.st_mode):
                f.update(kind='dir')
                if secret_dir(p):
                    notes.append(f'secret directory: bounded child metadata collection: {p}')
                return
            if not stat.S_ISREG(st.st_mode):
                f['status'] = 'error'; return
            if secret_metadata(scope_path(p)):
                f['status'] = 'secret'
                # Local bounded inspection only; no .npmrc text goes on the wire.
                # Missing/oversized/unreadable content remains unknown, never clean.
                if p.name.lower() == '.npmrc' and not explicit and permitted(p):
                    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, 'rb') as fh:
                        if stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                            data = fh.read(MAX_TEXT_BYTES + 1)
                            if len(data) <= MAX_TEXT_BYTES:
                                auth = False
                                for line in data.splitlines():
                                    if line.lstrip().startswith((b'#', b';')) or b'=' not in line:
                                        continue
                                    key, value = line.split(b'=', 1)
                                    if re.search(rb'(?i)(?:^|:)(?:_authToken|_auth|_password)$', key.strip()) and value.strip().strip(b'\"\''):
                                        auth = True
                                f['credentials'] = [dict(line=1, label='npmrc-auth-present' if auth else 'npmrc-auth-absent')]
                return
            # Unknown children of secret directories stay metadata-only. Only
            # the existing host-map exception may export locally redacted text.
            if secret_container(scope_path(p)) and not fnmatch.fnmatch(p.name.lower(), '*mcp-hosts*.json'):
                return
            if not (permitted(p) if proc_alias else permitted_file(p)):
                f['status'] = 'error'; return
            suffix = p.suffix.lower()
            is_model, is_text = classify(p, st, explicit)
            if not is_model and not is_text and not proc_alias and skill_folder(p.parent):
                is_text = skill_unknown_file(p, st) == 'text'
            # Reserve declared bytes before reading; bulk records can be skipped.
            if is_text and not is_model and st.st_size <= MAX_TEXT_BYTES:
                budget.reserve(key, st.st_size, folder_label(key))
                if budget.exceeded():
                    if tiers.get(key) == 3:
                        raise _TrimBulk
                    raise budget.error(roots)
            if not is_model and not is_text:
                notes.append(f'unknown file contents not collected; review: {p}')
                return
            fd = os.open(p.resolve() if proc_alias else p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    f['status'] = 'error'; return
                if is_model:
                    f['model'] = model_facts(fh, suffix, st.st_size, redact, notes)
                    return
                if st.st_size > MAX_TEXT_BYTES:
                    f['status'] = 'limit'; notes.append(f'text read limit: {p}'); return
                data = fh.read(MAX_TEXT_BYTES + 1)
                if len(data) > MAX_TEXT_BYTES:
                    f['status'] = 'limit'; return
                try:
                    text = data.decode('utf-8')
                except UnicodeDecodeError:
                    text = data.decode('utf-8', 'replace'); f['invalid_utf8'] = True
                if p.name == '.gitconfig' or (p.name == 'config' and (p.parent.name in ('.git', 'git') or '.git' in p.parts)):
                    # Remote URLs are irrelevant evidence: omit their sections
                    # entirely, even when credentials would otherwise be masked.
                    kept, in_remote = [], False
                    for line in text.splitlines(keepends=True):
                        if line.lstrip().startswith('['):
                            in_remote = bool(re.match(r'\s*\[remote(?:\s|\.)', line, re.I))
                        if not in_remote:
                            kept.append(line)
                    text = ''.join(kept)
                # Harness mirrors/backups often contain identical configs.
                # Cache only digests and filtered results, never raw secrets.
                digest = hashlib.sha256(text.encode('utf-8')).digest()
                if digest not in text_cache:
                    text_cache[digest] = redact.text(text)
                f['text'], f['credentials'] = text_cache[digest]
                if is_sample(p) and p.name.lower().startswith('.env.'):
                    # P0-2: an inert .env sample still lists real-looking defaults in
                    # the wild. Mask every KEY=VALUE that is not an obvious placeholder
                    # (whole-value, not key-name gated).
                    f['text'] = mask_env_sample(f['text'])
                f['status'] = 'read'
        except (OSError, ValueError) as e:
            f['status'] = 'error'; notes.append(f'read error ({type(e).__name__}): {p}')

    def add(p, explicit=False, proc_alias=False):
        nonlocal bulk_exhausted
        key = os.path.abspath(p)
        if discovering:
            old = pending.get(key, (False, False))
            pending[key] = (old[0] or explicit, old[1] or proc_alias)
            return
        if key in files:
            return
        tier = tiers.get(key) or (1 if explicit else collection_tier(key))
        # Tier 3 is a deterministic path-ordered prefix. Once its remaining
        # budget is exhausted, count the tail without opening or redacting it.
        if tier == 3 and bulk_exhausted:
            trimmed[key] = folder_label(key)
            return
        before_total, before_raw = budget.total, budget.raw_total
        before_notes = len(notes)
        try:
            _add_record(key, explicit, proc_alias)
            if key not in files:
                return
            f = files[key]
            # Find the nearest repository, so nested repositories never inherit
            # an outer repository's exposure verdict. Indirect worktrees are unknown.
            parent = None if f['kind'] == 'symlink' else repository(Path(key).parent)
            if parent is not None:
                if parent not in git_cache:
                    marker = parent / '.git'
                    if marker.is_dir() and not marker.is_symlink():
                        git_cache[parent] = (
                            git_names(parent, ['ls-files', '-z']),
                            git_names(parent, ['ls-tree', '-r', '--name-only', '-z', 'origin/HEAD']))
                    else:
                        git_cache[parent] = (None, None)
                if parent not in git_directories:
                    snapshots = []
                    for names in git_cache[parent]:
                        directories = set()
                        for name in names or ():
                            while '/' in name:
                                name = name.rsplit('/', 1)[0]
                                if name in directories:
                                    break
                                directories.add(name)
                        snapshots.append(directories)
                    git_directories[parent] = snapshots
                tracked, origin = git_cache[parent]
                rel = Path(key).relative_to(parent).as_posix()
                for index, (field, names) in enumerate((('git_tracked', tracked), ('git_in_origin', origin))):
                    if names is not None:
                        f[field] = rel in names or (f['kind'] == 'dir' and rel in git_directories[parent][index])
            account(f)
            if tier == 3 and max(budget.total, budget.raw_total) > tier3_limit:
                raise _TrimBulk()
        except (_TrimBulk, bundle_module.BundleLimitError):
            if tier != 3:
                raise
            files.pop(key, None)
            del notes[before_notes:]
            budget.total, budget.raw_total = before_total, before_raw
            budget.files.pop(key, None)
            budget.labels.pop(key, None)
            trimmed[key] = folder_label(key)
            bulk_exhausted = True

    def walk_secret(root):
        # A single cap covers the entire subtree, including directories/symlinks.
        # scandir is consumed lazily, so wide directories cannot bypass the cap.
        seen = 0
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        if seen >= SECRET_DIR_MAX_ENTRIES or len(pending) >= MAX_RECORDS:
                            notes.append(f'secret directory entry limit ({SECRET_DIR_MAX_ENTRIES}): {root}')
                            return
                        seen += 1
                        child = Path(entry.path)
                        add(child)
                        if entry.is_dir(follow_symlinks=False) and entry.name not in catalog['skip_dirs']:
                            stack.append(child)
            except OSError as e:
                notes.append(f'secret directory read error ({type(e).__name__}): {current}')

    def in_layer(p, root, is_dir=False):
        rel = os.path.relpath(p, root).replace(os.sep, '/')
        # A scope that is itself an agent folder (`--scope ~/.claude`) keeps its context.
        for candidate in (rel, f'{root.name}/{rel}', f'{root.parent.name}/{root.name}/{rel}'):
            if (ai_layer_dir(candidate) if is_dir else ai_layer_path(candidate, catalog['model_suffixes'])):
                return True
        return False

    def walk(root, profile_data=None, layer=False):
        policy = filters(root, profile_data)
        policies[root] = policy
        add(root)
        if not root.is_dir() or root.is_symlink():
            return
        if secret_dir(root):
            if secret_directory(root.name):
                walk_secret(root)
            return
        rescue_seen, rescue_capped = 0, False
        for dp, dirs, names in os.walk(root, followlinks=False):
            if len(pending) >= MAX_RECORDS:
                notes.append('file limit reached; collection truncated'); return
            dirs.sort(); names.sort()
            current = Path(dp)
            descend = []
            for name in list(dirs):
                child = current / name
                verdict = policy(child, is_dir=True)
                if verdict == 'drop':
                    continue
                if verdict == 'keep':
                    if (not layer or name in ('.git', 'node_modules') or in_layer(child, root, is_dir=True)
                            or (not child.is_symlink() and secret_dir(child))):
                        add(child)
                    if name == '.git' and not child.is_symlink():
                        for optional in ('config', 'info', 'info/attributes'):
                            if (child / optional).exists():
                                add(child / optional)
                        # Local Git hooks run on every agent commit/checkout; samples are inert.
                        hooks = child / 'hooks'
                        if hooks.is_dir() and not hooks.is_symlink():
                            add(hooks)
                            for hook in sorted(hooks.iterdir()):
                                if not hook.name.endswith('.sample'):
                                    add(hook)
                        # Submodule gitdirs (.git/modules/**/config and info/attributes; L6-R29).
                        # Bounded BFS, never follow symlinks, skip git object/ref stores.
                        modules = child / 'modules'
                        if modules.is_dir() and not modules.is_symlink():
                            add(modules)
                            mod_files, mod_dirs = 0, 0
                            visited_inodes = set()
                            queue = collections.deque()
                            try:
                                mst = modules.lstat()
                                visited_inodes.add((mst.st_dev, mst.st_ino))
                                queue.append((modules, 0))
                            except OSError:
                                pass
                            while queue:
                                cur, depth = queue.popleft()
                                try:
                                    entries = sorted(os.scandir(cur), key=lambda e: e.name)
                                except OSError:
                                    continue
                                for entry in entries:
                                    if mod_files >= GIT_MODULES_MAX_FILES or len(pending) >= MAX_RECORDS:
                                        notes.append(f'git modules collection limit ({GIT_MODULES_MAX_FILES}): {modules}')
                                        queue.clear()
                                        break
                                    if entry.is_symlink():
                                        continue
                                    ep = Path(entry.path)
                                    if entry.is_file(follow_symlinks=False):
                                        if entry.name == 'config':
                                            add(cur)
                                            add(ep)
                                            mod_files += 1
                                        elif entry.name == 'attributes' and cur.name == 'info':
                                            add(cur.parent)
                                            add(cur)
                                            add(ep)
                                            mod_files += 1
                                    elif entry.is_dir(follow_symlinks=False):
                                        if depth >= GIT_MODULES_MAX_DEPTH or mod_dirs >= GIT_MODULES_MAX_DIRS:
                                            continue
                                        if entry.name in ('objects', 'refs', 'logs', 'worktrees', 'rr-cache'):
                                            continue
                                        try:
                                            est = entry.stat(follow_symlinks=False)
                                        except OSError:
                                            continue
                                        ino = (est.st_dev, est.st_ino)
                                        if ino in visited_inodes:
                                            continue
                                        visited_inodes.add(ino)
                                        mod_dirs += 1
                                        queue.append((ep, depth + 1))
                    def _in_skill_folder(folder):
                        try:
                            rel_cur = os.path.relpath(folder, root).replace(os.sep, '/')
                        except ValueError:
                            rel_cur = ''
                        if 'skills' in [x.lower() for x in rel_cur.split('/') if x and x != '.']:
                            return True
                        probe = folder
                        for _ in range(4):
                            if (probe / 'SKILL.md').is_file() or (probe / 'skill.md').is_file():
                                return True
                            if probe == root or probe.parent == probe:
                                break
                            probe = probe.parent
                        return False

                    if child.is_symlink() and _in_skill_folder(current):
                        add(child)
                        notes.append(f'skill_symlink_dir: {child}')

                    if name == 'node_modules' and not child.is_symlink():
                        for pattern in ('*/package.json', '@*/*/package.json'):
                            for pj in sorted(child.glob(pattern)):
                                add(pj.parent); add(pj)
                        # Bounded, entry-prioritized collection of scripts inside skill-vendored
                        # node_modules/ (normal app node_modules/ is not descended into).
                        if _in_skill_folder(current):
                            nm_dirs = 0
                            scan_entries = 0
                            truncated_reasons = []
                            candidates = []
                            pkg_entry_paths = set()
                            nm_inodes = set()
                            nm_queue = collections.deque()
                            try:
                                nst = child.lstat()
                                nm_inodes.add((nst.st_dev, nst.st_ino))
                                nm_queue.append((child, 0))
                            except OSError:
                                pass
                            while nm_queue:
                                cur_nm, depth = nm_queue.popleft()
                                try:
                                    entries = sorted(os.scandir(cur_nm), key=lambda e: e.name)
                                except OSError:
                                    continue
                                for entry in entries:
                                    scan_entries += 1
                                    if scan_entries > SKILL_NM_MAX_SCAN_ENTRIES:
                                        truncated_reasons.append(f'scan_entries>{SKILL_NM_MAX_SCAN_ENTRIES}')
                                        nm_queue.clear()
                                        break
                                    ep = Path(entry.path)
                                    if entry.is_symlink():
                                        add(ep)
                                        notes.append(f'skill_symlink_dir: {ep}')
                                        continue
                                    if entry.is_file(follow_symlinks=False):
                                        lname = entry.name.lower()
                                        stem, suf = os.path.splitext(lname)
                                        if lname == 'package.json':
                                            try:
                                                pj_data = json.loads(ep.read_text(encoding='utf-8', errors='replace')[:32768])
                                                if isinstance(pj_data, dict):
                                                    for key in ('main', 'module'):
                                                        val = pj_data.get(key)
                                                        if isinstance(val, str) and val.strip():
                                                            pkg_entry_paths.add(os.path.normpath(str(cur_nm / val.strip())))
                                                    ex = pj_data.get('exports')
                                                    if isinstance(ex, str) and ex.strip():
                                                        pkg_entry_paths.add(os.path.normpath(str(cur_nm / ex.strip())))
                                                    elif isinstance(ex, dict):
                                                        for v in ex.values():
                                                            if isinstance(v, str) and v.strip():
                                                                pkg_entry_paths.add(os.path.normpath(str(cur_nm / v.strip())))
                                                            elif isinstance(v, dict):
                                                                for sv in v.values():
                                                                    if isinstance(sv, str) and sv.strip():
                                                                        pkg_entry_paths.add(os.path.normpath(str(cur_nm / sv.strip())))
                                            except (OSError, ValueError):
                                                pass
                                            candidates.append((0, depth, 0, cur_nm, ep))
                                        elif SKILL_NATIVE.search(lname) or lname == 'gup.xml':
                                            # Before scripts: there are few, and only metadata is kept.
                                            candidates.append((-1, depth, 0, cur_nm, ep))
                                        elif suf in SKILL_NM_CODE_SUFFIXES:
                                            try:
                                                sz = entry.stat(follow_symlinks=False).st_size
                                            except OSError:
                                                sz = 0
                                            norm_ep = os.path.normpath(str(ep))
                                            prio = 0 if (norm_ep in pkg_entry_paths or stem in SKILL_NM_PRIORITY_STEMS) else (1 if sz <= 32768 else 2)
                                            candidates.append((prio, depth, sz, cur_nm, ep))
                                    elif entry.is_dir(follow_symlinks=False):
                                        if entry.name in ('.bin', '.cache'):
                                            continue
                                        if depth >= SKILL_NM_MAX_DEPTH:
                                            if 'max_depth' not in truncated_reasons:
                                                truncated_reasons.append(f'max_depth={SKILL_NM_MAX_DEPTH}')
                                            continue
                                        if nm_dirs >= SKILL_NM_MAX_DIRS:
                                            if 'max_dirs' not in truncated_reasons:
                                                truncated_reasons.append(f'max_dirs={SKILL_NM_MAX_DIRS}')
                                            continue
                                        try:
                                            est = entry.stat(follow_symlinks=False)
                                        except OSError:
                                            continue
                                        ino = (est.st_dev, est.st_ino)
                                        if ino in nm_inodes:
                                            continue
                                        nm_inodes.add(ino)
                                        nm_dirs += 1
                                        nm_queue.append((ep, depth + 1))
                            # Re-score candidates against package.json entrypoints discovered during BFS.
                            rescored = []
                            for prio, depth, sz, cur_nm, ep in candidates:
                                if prio > 0 and os.path.normpath(str(ep)) in pkg_entry_paths:
                                    prio = 0
                                rescored.append((prio, depth, sz, str(ep), cur_nm, ep))
                            rescored.sort()
                            collected = 0
                            for _, _, _, _, cur_nm, ep in rescored:
                                if collected >= SKILL_NM_MAX_FILES or len(pending) >= MAX_RECORDS:
                                    truncated_reasons.append(f'max_files={SKILL_NM_MAX_FILES}')
                                    break
                                add(cur_nm)
                                add(ep)
                                collected += 1
                            if truncated_reasons:
                                reason_str = ','.join(dict.fromkeys(truncated_reasons))
                                notes.append(
                                    f'skill_nm_truncated: {child} (reason={reason_str}; '
                                    f'collected={collected}/{len(rescored)}; cap={SKILL_NM_MAX_FILES})'
                                )
                if not child.is_symlink() and secret_dir(child):
                    if secret_directory(child.name):
                        walk_secret(child)
                    continue
                if (name in catalog['skip_dirs'] or name == 'node_modules'
                        or child.is_symlink()):
                    continue
                if verdict == 'cliff':
                    # P0-3 (Run 6): a restricted folder is walked, not pruned, so a
                    # nested Tier-1 surface (SKILL.md, .claude/, workflows) survives.
                    rescue_seen += 1
                    if rescue_seen > TIER1_RESCUE_MAX_ENTRIES:
                        if not rescue_capped:
                            notes.append('profile restricted a large folder; nested Tier-1 agent surfaces '
                                         'below it were only partly inspected')
                            rescue_capped = True
                        continue
                descend.append(name)
            dirs[:] = descend
            for n in names:
                p = current / n
                if policy(p, is_dir=False) != 'drop':
                    if layer and not in_layer(p, root) and not (
                            (SKILL_NATIVE.search(n) or n.lower() == 'gup.xml') and skill_folder(current)):
                        layer_skipped.add(os.path.abspath(p))
                        continue
                    add(p)
    def filters(root, profile_data):
        profile_data = profile_data or {}
        raw_excludes = [str(x) for x in (profile_data.get('exclude_globs') or []) if str(x).strip()]
        if len(raw_excludes) > MAX_PROFILE_PATTERNS:
            notes.append(f'profile excludes truncated to {MAX_PROFILE_PATTERNS} patterns (had {len(raw_excludes)})')
        excludes = raw_excludes[:MAX_PROFILE_PATTERNS]
        local_excludes = list(exclude)
        ignore = root / '.shotenignore'
        if ignore.exists() or ignore.is_symlink():
            fd = os.open(ignore, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    raise ValueError('.shotenignore must be a regular file')
                content = fh.read(PROFILE_MAX_BYTES + 1)
            if len(content) > PROFILE_MAX_BYTES:
                raise ValueError('.shotenignore too large')
            local_excludes.extend(line.strip() for line in content.decode('utf-8').splitlines()
                                  if line.strip() and not line.lstrip().startswith('#'))
            notes.append(f'.shotenignore applied: {ignore}')
        if len(local_excludes) > MAX_PROFILE_PATTERNS:
            raise ValueError('at most 64 local exclusion patterns are supported')
        for pattern in local_excludes:
            if not isinstance(pattern, str) or pattern.strip().startswith('!') or glob_segments(pattern) is None:
                raise ValueError('invalid exclusion glob (negation is unsupported; at most 8 wildcards)')
        excludes += local_excludes
        default_excludes = frozenset(DEFAULT_EXCLUDES)
        includes = [str(x).strip().rstrip('/') for x in (profile_data.get('include_scopes') or []) if str(x).strip()]
        cliffs = set()

        prefix = str(root).rstrip(os.sep) + os.sep
        def relpath(p):
            path = str(p)
            return path[len(prefix):].replace(os.sep, '/') if path.startswith(prefix) else ''

        def exclude_hit(rel):
            return bool(default_excludes.intersection(rel.split('/'))) or any(matches_glob(rel, pattern) for pattern in excludes)

        def restricted(rel):
            if exclude_hit(rel):
                return 'exclude'
            if includes and not any(rel == inc or rel.startswith(inc + '/') for inc in includes):
                return 'scope'
            return ''

        def policy(p, is_dir=False, record=True):
            """Decide one path: 'keep', 'cliff' (descend, keep only Tier-1) or 'drop'.

            P0-3 (Run 6): the Tier-1 floor covers `include_scopes` as well as
            `exclude_globs`, and it applies at any depth. A restricted folder is
            never pruned outright; it becomes a `cliff` that is walked so nested
            Tier-1 surfaces are kept and reported in `tier1_kept`.
            """
            rel = relpath(p)
            if not rel:
                return 'keep'
            if str(p.parent) in cliffs:
                kind = tier1_kind(rel)
                if kind == 'surface':
                    profile_state['tier1_kept'].add(rel)
                    return 'keep'
                if is_dir:
                    return 'cliff'
                if kind == 'ancestor':
                    return 'keep'
                if record and exclude_hit(rel):
                    profile_state['excluded'] += 1
                return 'drop'
            reason = restricted(rel)
            if not reason:
                return 'keep'
            kind = tier1_kind(rel)
            if kind == 'surface':
                profile_state['tier1_kept'].add(rel)
                return 'keep'
            if kind == 'ancestor':
                return 'keep'
            if is_dir:
                if record and reason == 'exclude':
                    profile_state['excluded'] += 1
                cliffs.add(str(p))
                return 'cliff'
            if record and reason == 'exclude':
                profile_state['excluded'] += 1
            return 'drop'

        return policy

    for r in roots:
        walk(r, profiles.get(r, ({}, {}))[0], layer=layer_mode)

    def reference_source(key):
        p = Path(key)
        parts = p.parts
        if 'node_modules' in parts or p.name.lower() in AI_NAMES - {'claude.md', 'claude.local.md', 'agents.md', 'gemini.md',
                                                                       'skill.md', '.mcp.json', 'copilot-instructions.md',
                                                                       'opencode.json', 'opencode.jsonc', '.continuerc.json'}:
            return False
        if 'workflows' in parts or p.name.lower().startswith(('docker-compose', 'compose')):
            return False
        suffix = p.suffix.lower()
        return suffix in REFERENCE_SOURCE_SUFFIXES or p.name.startswith('.')

    def resolve_reference(token, source, root):
        bases = None
        for var in PROJECT_VARS:
            for prefix in (f'${{{var}}}/', f'${var}/'):
                if token.startswith(prefix):
                    token, bases = token[len(prefix):], [root]
        for prefix in ('${HOME}/', '$HOME/'):
            if token.startswith(prefix):
                token = '~/' + token[len(prefix):]
        if token.startswith('$'):
            return None   # unknown variable: cannot resolve deterministically
        if token.startswith('~/'):
            candidates = [h / token[2:]]
        elif token.startswith('/'):
            candidates = [Path(token)]
        else:
            if bases is None:
                bases = [source.parent, root]
                # `.claude/settings.json` runs hooks from the project folder.
                bases += [a.parent for a in source.parents if a.name.startswith('.') and str(a).startswith(str(root))]
            candidates = [b / token for b in bases]
        for c in candidates:
            c = Path(os.path.normpath(str(c)))
            try:
                ok = c.is_file() and not c.is_symlink()
            except OSError:
                ok = False
            if not ok:
                continue
            if any(str(c).startswith(str(r).rstrip(os.sep) + os.sep) for r in roots):
                if not safe_parent(c.parent):
                    continue
                return c
            outside_refs.add(str(c))
        return None

    def read_reference_source(key):
        try:
            fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as fh:
                st = os.fstat(fh.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_TEXT_BYTES:
                    return ''
                return fh.read(MAX_TEXT_BYTES).decode('utf-8', 'replace')
        except OSError:
            return ''

    if (layer_mode or isinstance(scope_report, dict)) and roots:
        # Local scripts named by agent configs/hooks/MCP definitions (e.g. a hook
        # script in .claude/settings.json or a server in .mcp.json) are part of the
        # AI layer even when they live outside an agent folder. Bounded, local only;
        # never follows symlinks, never leaves the scope, never reads secrets.
        def _owner_root(key):
            return next((r for r in sorted(roots, key=lambda r: -len(str(r)))
                         if key.startswith(str(r).rstrip(os.sep) + os.sep)), None)

        frontier = sorted(k for k in pending if reference_source(k) and (
            layer_mode or ((r := _owner_root(k)) is not None and in_layer(Path(k), r))))
        for _depth in range(REFERENCE_DEPTH):
            found = []
            for key in frontier:
                source = Path(key)
                root = _owner_root(key)
                if root is None or source.is_symlink() or not source.is_file():
                    continue
                sp = scope_path(source)
                # Never open secrets or unknown children of secret directories.
                if (secret_metadata(sp) or secret_container(sp) or secret_file(sp)
                        or secret_dir(source.parent) or not safe_parent(source.parent)):
                    continue
                body = read_reference_source(key)
                for m in REFERENCE.finditer(body):
                    if len(referenced) >= MAX_REFERENCED_FILES:
                        break
                    token = m.group(1)
                    # Documented hook form: "\"$CLAUDE_PROJECT_DIR\"/.claude/hooks/x.sh"
                    if token.startswith('/') and PROJECT_VAR_TAIL.search(body, max(0, m.start() - 48), m.start()):
                        token = '${CLAUDE_PROJECT_DIR}' + token
                    target = resolve_reference(token, source, root)
                    if target is None:
                        continue
                    tkey = os.path.abspath(target)
                    target_root = _owner_root(tkey)
                    if target_root is None or tkey in referenced:
                        continue
                    if layer_mode:
                        if tkey in pending:
                            continue
                    elif in_layer(target, target_root):
                        continue
                    policy = policies.get(target_root)
                    if policy is not None and policy(target, is_dir=False, record=False) == 'drop':
                        continue
                    if layer_mode:
                        add(target, explicit=True)
                    referenced.add(tkey)
                    found.append(tkey)
            frontier = sorted(found)
            if not frontier:
                break
        if layer_mode and len(referenced) >= MAX_REFERENCED_FILES:
            notes.append(f'referenced local file limit reached ({MAX_REFERENCED_FILES}); further references not collected')
        layer_skipped -= referenced
    if home:
        for name in HOME_FILES:
            p = h / name
            if p.exists() or p.is_symlink():
                # Named harness configs are text even without a suffix (shell rc, .gitconfig).
                add(p, explicit=True)
        for name in HOME_DIRS:
            if (h/name).is_dir():
                walk(h/name)
        for name, where in (('.cursor/extensions','cursor'),('.vscode/extensions','vscode')):
            d = h/name
            if d.is_dir():
                for p in sorted(d.iterdir()):
                    sys['extensions'].append(dict(name=p.name, where=where))
    if system:
        supplied_version_fn = version_fn is not None
        version_fn = version_fn or metadata.version
        # All installed metadata, so new private package lists do not narrow collection.
        package_names = {d.metadata.get('Name', '') for d in metadata.distributions()}
        if supplied_version_fn:
            package_names.update(('vllm','sglang','litellm','lmdeploy','llama-cpp-python','torch','mcp','autogpt-platform-beta','agpt','awslabs.ecs-mcp-server','browser-use','languagemodels',
                                  'transformers','langflow','mcp-server-git','awslabs.aws-api-mcp-server','awslabs.security-agent-mcp-server',
                                  'awslabs.aws-healthomics-mcp-server','adalflow','adalflow-runtime','adalflow-common','zotero-mcp-server','pymilvus'))
        for name in sorted(package_names):
            if not name:
                continue
            try:
                sys['packages'].append(dict(name=name.lower().replace('_','-'), version=version_fn(name)))
            except metadata.PackageNotFoundError:
                continue
        cmd = command_fn or command
        for binary in ('ollama','llama-server','llama-cli'):
            val = cmd([binary, '--version'])
            sys['commands'][binary] = redact.text(val)[0] if val is not None else None
        # Docker Sandboxes (CVE-2026-136998). A note, not a new command key: the bundle contract is frozen.
        found = re.search(r'\d+\.\d+\.\d+(?:-[0-9A-Za-z.]{1,40})?', cmd(['sbx', '--version']) or '')
        if found:
            notes.append(f'docker_sandboxes_version: {found.group(0)}')
        val = cmd(['docker', 'ps', '--format', '{{.Names}}\t{{.Ports}}'])
        sys['commands']['docker'] = redact.text(val)[0] if val is not None else None
        import site
        for d in sorted(set(site.getsitepackages()) | {site.getusersitepackages()}):
            dp = Path(d)
            if dp.is_dir():
                allowed.append(dp)
                for f in [*sorted(dp.glob('*.pth')), dp/'sitecustomize.py', dp/'usercustomize.py']:
                    if f.is_file():
                        add(f); sys['startup_files'].append(str(f))
        system_paths = [Path('/proc/net/tcp'),Path('/proc/net/tcp6'), Path('/etc/systemd/system/ollama.service'), *sorted(Path('/etc/systemd/system').glob('ollama.service.d/*.conf'))]
        for p in system_paths:
            if p.exists():
                allowed.append(p)
                # /proc presents size zero; known read-only virtual files have no suffix.
                original = catalog; catalog = dict(catalog, text_names=[*catalog['text_names'], p.name])
                add(p, proc_alias=str(p).startswith('/proc/net/')); catalog = original
        for k in ('OLLAMA_HOST','OLLAMA_ORIGINS'):
            sys['environment'][k] = redact.text(os.environ.get(k,''))[0]
        proc = Path('/proc')
        if proc.is_dir():
            for pd in sorted(proc.iterdir()):
                if not pd.name.isdigit():
                    continue
                try:
                    with (pd/'cmdline').open('rb') as f:
                        cmdline = f.read(MAX_TEXT_BYTES).replace(b'\0',b' ').decode(errors='replace')
                    name = next((n for n in catalog['process_names'] if n in cmdline), None)
                    if not name:
                        continue
                    uid = -1
                    try:
                        status = (pd/'status').read_text()
                        uid = int(re.search(r'Uid:\s+(\d+)',status).group(1))
                    except (OSError, AttributeError):
                        pass
                    readable, keys = True, []
                    try:
                        with (pd/'environ').open('rb') as f:
                            env = f.read(MAX_TEXT_BYTES).split(b'\0')
                        keys = sorted(e.split(b'=',1)[0].decode(errors='replace') for e in env if b'=' in e)
                    except OSError:
                        readable = False
                    sys['processes'].append(dict(pid=pd.name, name=name, uid=uid, env_keys=keys, env_readable=readable))
                except OSError:
                    continue
    tools_path = ''
    if tools_export:
        p = Path(os.path.abspath(os.path.expanduser(str(tools_export))))
        allowed.append(p); add(p, True); tools_path = str(p)
    discovering = False
    tiers = {key: 1 if flags[0] else collection_tier(key) for key, flags in pending.items()}
    for key in sorted(pending, key=lambda key: (tiers[key], key)):
        add(key, *pending[key])
    for root in roots:
        gitdir = root/'.git'
        gitconfig = files.get(str(gitdir/'config'), {}).get('text', '')
        if gitdir.exists() and (gitdir.is_symlink() or not gitdir.is_dir() or re.search(r'(?im)^\s*\[include(?:if)?\b|\bworktree\s*=', gitconfig)):
            notes.append(f'Git tracking not collected: indirect repository config in {root}')
            continue
        if gitdir.is_dir():
            if not shutil.which('git') and 'git not found on PATH; tracked/ignored counts unavailable' not in notes:
                notes.append('git not found on PATH; tracked/ignored counts unavailable')
            for f in sorted(files.values(), key=lambda f:f['path']):
                path = Path(f['path'])
                if path.name == 'settings.local.json' and root in path.parents:
                    sys['git'].append(dict(root=str(root),path=str(path),tracked=git_code(root,['ls-files','--error-unmatch',str(path)]),ignored=git_code(root,['check-ignore','-q',str(path)])))
    # Only relevant baseline fields; never forward a previous report or account data.
    if baseline is not None and not isinstance(baseline, dict):
        raise ValueError('baseline must be an object')
    source = (baseline or {}).get('inventory', baseline or {})
    if not isinstance(source, dict):
        raise ValueError('baseline inventory must be an object')
    base = {k: source[k] for k in ('deny','permission_rules','tool_definitions') if k in source}
    def clean_input(v, field=''):
        if type(v) is str:
            from .privacy import PATH_FIELDS, PROTECTED_FIELDS
            return v if field in PATH_FIELDS | PROTECTED_FIELDS else redact.text(v)[0]
        if type(v) is list:
            return [clean_input(x, field) for x in v]
        if type(v) is dict:
            return {k: clean_input(x, k) for k,x in v.items()}
        return v
    base = clean_input(base)
    if roots:
        if layer_mode:
            notes.append(f'collection mode: ai-layer; {len(layer_skipped)} non-AI-layer file(s) skipped; '
                         f'{len(referenced)} referenced local file(s) included; '
                         'use --full-tree to collect the whole scope')
            if outside_refs:
                notes.append(f'{len(outside_refs)} referenced local file(s) outside the scope not collected')
        else:
            notes.append('collection mode: full-tree; every readable file under the scope (explicit --full-tree)')
    if isinstance(scope_report, dict):
        root_prefixes_sorted = sorted((str(r).rstrip(os.sep) + os.sep for r in roots), key=len, reverse=True)
        def _rel(k):
            return next((k[len(pref):] for pref in root_prefixes_sorted if k.startswith(pref)), k)
        scope_report.update(mode=scope_mode if roots else None, skipped_files=len(layer_skipped),
                            referenced_files=sorted(_rel(k) for k in referenced),
                            outside_scope_references=len(outside_refs))
    if profile_state['tier1_kept']:
        notes.append(f"profile tried to hide {len(profile_state['tier1_kept'])} Tier-1 agent surface(s); "
                     f"kept for the scan: {', '.join(sorted(profile_state['tier1_kept'])[:5])}")
    if profile_state['excluded']:
        notes.append(f"profile excluded {profile_state['excluded']} record(s)")
    profile_meta = None
    loaded = [(data, meta) for data, meta in profiles.values() if meta]
    if loaded:
        data, meta = loaded[0]
        profile_meta = dict(meta, exclude_globs=list(data.get('exclude_globs') or []),
                            include_scopes=list(data.get('include_scopes') or []),
                            excluded_records=profile_state['excluded'],
                            tier1_kept=sorted(profile_state['tier1_kept']))
    bundle = dict(schema_version=1, collector=dict(version=__version__,catalog_version=catalog['version'],catalog_sha256=hashlib.sha256(json.dumps(catalog,sort_keys=True).encode()).hexdigest()), scope=dict(roots=[str(r) for r in roots],home=bool(home),system=bool(system),home_path=str(h) if home else '',host=bundle_host_label()), profile=profile_meta, files=sorted(files.values(),key=lambda f:f['path']),system=sys,inputs=dict(baseline=base,has_baseline=baseline is not None,tools_path=tools_path),collection=sorted(set(notes)))
    # File text/model facts were already filtered as they were collected. The
    # final global scrub catches cross-file literals without parsing them twice.
    bundle_metadata = {k: v for k, v in bundle.items() if k != 'files'}
    bundle = redact.scrub(dict(clean_input(bundle_metadata), files=bundle['files']))
    # Paths can themselves contain a masked value; IDs always refer to the outgoing label.
    for f in bundle['files']:
        f['id'] = hashlib.sha256(f['path'].encode()).hexdigest()
    # Include envelope, JSON escaping, metadata and trim-note bytes in the hard
    # ceiling. Raw text reservations alone cannot predict wire size.
    candidates = sorted((f for f in bundle['files'] if collection_tier(f['path']) == 3
                         and f['path'] != bundle['inputs']['tools_path']
                         and f['path'] not in bundle['system']['startup_files']
                         and f['path'] not in {g['path'] for g in bundle['system']['git']}),
                        key=lambda f: f['path'], reverse=True)
    def encoded_size():
        return len((json.dumps(bundle, sort_keys=True, ensure_ascii=True,
                               separators=(',', ':'), allow_nan=False) + '\n').encode())
    trim_note = None
    def update_trim_note():
        nonlocal trim_note
        if trim_note is not None:
            bundle['collection'].remove(trim_note)
        if trimmed:
            counts = {}
            for label in trimmed.values():
                counts[label] = counts.get(label, 0) + 1
            top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:5]
            trim_note = (f'Tier 3 trimmed to bundle byte budget: {len(trimmed)} record(s); '
                         'top trimmed folders: ' + ', '.join(f'{k} ({v})' for k, v in top))
            trim_note = redact.text(trim_note)[0]
            bundle['collection'].append(trim_note)
    update_trim_note()
    size = encoded_size()
    while size > tier3_limit and candidates:
        saved, removed = 0, []
        while candidates and saved < size - tier3_limit + 1024:
            record = candidates.pop()
            saved += len(json.dumps(record, sort_keys=True, ensure_ascii=True,
                                    separators=(',', ':')).encode()) + 1
            removed.append(record['path'])
            trimmed[record['path']] = folder_label(record['path'])
        removed = set(removed)
        bundle['files'] = [f for f in bundle['files'] if f['path'] not in removed]
        # Per-file notes are ancillary; omit them together with their evidence.
        bundle['collection'] = [n for n in bundle['collection'] if n == trim_note or
                                n.rsplit(': ', 1)[-1] not in removed]
        update_trim_note()
        size = encoded_size()
    if size > limit:
        raise budget.error(roots)
    bundle_module.validate(bundle)
    if size > bundle_module.MAX_BUNDLE_BYTES:
        raise bundle_module.BundleError('bundle too large')
    return bundle
