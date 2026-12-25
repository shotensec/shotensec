# shotensec

Offline, deterministic, locally masked AI estate evidence collector for [Shoten](https://www.shotensec.com).

`shotensec` inspects the AI layer of a repository (agent configs, skills, hooks, MCP servers, workflows, and model templates), masks secrets locally, and produces a bounded evidence bundle you can audit before anything leaves your machine. It also includes an offline footgun linter (`shoten lint`) and a bundle drift checker (`shoten diff`).

It contains no private rulepack or AI model calls. Evidence collection, `preview`, `lint`, `diff`, and `--dry-run` run fully offline whether or not you are logged in.

## Requirements

- Python 3.11 or later
- Zero runtime dependencies (Python standard library only)

## Install

```bash
pip install shotensec
```

Installing `shotensec` provides two identical CLI entry points: `shoten` and `shotensec`.

## Quickstart

### 1. Run offline checks first

Inspect what will be collected and masked without uploading anything:

```bash
shoten preview --scope .
shoten --scope . --dry-run
shoten lint --scope .
```

- `shoten preview --scope .` prints a plain-English summary of withheld secret files, inline masked values, applied profile exclusions, included folders, and bundle size against the 64 MB ceiling. It uploads nothing and prints no bundle text. Pass `--json` for structured output.
- `shoten --scope . --dry-run` writes the exact bundle JSON to stdout and writes no files unless `--out` is also set. Diagnostics go to stderr. Exit codes: `0` for collection success, `2` for input or collection error. Collection success says nothing about security findings.
- `shoten lint --scope .` runs deterministic offline checks over the same masked evidence.

### 2. Run a hosted scan (optional)

```bash
shoten login
shoten status
shoten scan --scope . --confirm-upload
```

- `shoten login` starts OAuth device login, printing a code and URL to approve in the Shoten Console.
- `shoten status` (alias: `shoten whoami`) shows your plan, free scans remaining, paid credits, and local refresh expiry.
- `shoten scan --scope . --confirm-upload` collects, uploads, waits for completion, and prints `Report URL: https://www.shotensec.com/app#scans/<scan_id>` (also returned as `report_url` with `--json` or `--no-wait`). Nothing is uploaded without `--confirm-upload`.
- `shoten logout` revokes the session on the server and deletes local credentials.

Scan modes:

- `--mode free`: uploads your masked bundle for deterministic checks on Shoten servers (no AI model is used).
- `--mode full`: adds AI review and verification and uses 1 credit. Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes. Split larger scopes rather than running a single full scan; there is no two-credit mode.

## GitHub Action and badges

Add these five lines as `.github/workflows/shoten.yml` to run offline AI-layer linting on every push and pull request:

```yaml
on: [push, pull_request]
jobs:
  shoten:
    runs-on: ubuntu-latest
    steps: [{uses: actions/checkout@v6}, {uses: shotensec/shotensec@main}]
```

No secrets or extra configuration are required. The action installs `shotensec==0.2.11` in an isolated temporary environment and runs `shoten lint --scope . --fail-on low --json`. Installation downloads Python and the package; the lint step itself is offline.

Optional `with` inputs:

- `version`: pin a specific `shotensec` release.
- `fail-on`: threshold for failing CI (`low`, `medium`, or `high`).
- `api-key`: explicitly opts into uploading masked evidence for `shoten scan --scope . --mode free --confirm-upload --json`. It never selects paid mode. Fork pull requests without the secret remain on offline lint.

The Step Summary and outputs (`status`, `findings_count`, `badge_markdown`) report `PASS`, `WARN`, `FAIL`, or `ERROR`. Below-threshold findings and unreadable evidence yield `WARN`; findings at or above the threshold fail CI. A clean lint is not a six-layer security pass. Six-layer `PASS` requires explicit passing evidence across all six layers.

Static SVG badge markdown for a verified clean lint snapshot, linked to your workflow:

```markdown
[![SHOTEN · AI-LAYER LINT · PASS](https://raw.githubusercontent.com/shotensec/shotensec/main/badges/shoten-lint-pass.svg)](../../actions/workflows/shoten.yml)
```

Badges are static SVG snapshots, not a live badge service. Pick the `PASS`, `WARN`, or `FAIL` asset after reviewing the run. See [BADGE-AND-ACTION.md](https://github.com/shotensec/shotensec/blob/main/BADGE-AND-ACTION.md) for full badge examples and optional hosted usage.

## Offline lint and bundle diff

### `shoten lint --scope .`

Runs deterministic offline checks over the masked evidence bundle:

- `SL001`: unpinned `npx`, `bunx`, `uvx`, or `pnpm dlx` MCP server launches, or moving tags such as `@latest`.
- `SL002`: permission or approval bypasses (`bypassPermissions`, `--dangerously-skip-permissions`, `approval_policy = "never"`, `danger-full-access`, VS Code auto-approve, `--yolo`).
- `SL003`: network commands (`curl`, `wget`, `nc`, `| sh`, pipes, `;`/`&&`, `$( )`, backticks, process substitution, redirections such as `> /dev/tcp/...`) or credential store references (`~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.netrc`) in hooks, referenced hook scripts, hook commands, and skill or instruction files. `#` comments and `echo`/`printf` arguments are ignored. Findings identify the origin (`hook`, `referenced script`, or `hook command`).
- `SL004`: zero-width, bidirectional, and Unicode tag characters in instruction and config files.
- `SL005`: exact pins of known-bad MCP packages listed in the packaged offline advisory snapshot (`shotensec/advisories.json`), including `mcp-remote` 0.0.5 to 0.1.15 (CVE-2025-6514, fixed in 0.1.16) and `postmark-mcp` >= 1.0.16 (OSV MAL-2025-47604). This is a curated offline table, not a live vulnerability feed.

Output is a table or `--json`. Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `low`), `2` error.

### `shoten diff <old> <new>`

Compares two saved bundles (JSON files or history folders containing `bundle.json`) relative to each scope root. Reports added, removed, or modified AI-layer paths by category, MCP server changes, hook command changes, new and resolved coverage gaps, and a warning if the two bundles used different collection modes.

Output is a human summary or `--json`. Exit codes: `0` no drift, `1` drift detected, `2` error. Useful as a CI trigger for re-review.

## Scope, exclusions, and approval bundles

### AI-layer default scope

By default, `collect`, `preview`, `scan`, `lint`, and the MCP tools collect only the repository's AI layer:

- Agent and harness folders (`.claude/`, `.cursor/`, `.codex/`, `.agents/`, `.pi/`, `.kiro/`, `.windsurf/`, `.gemini/`, `skills/`, and related paths)
- Instruction and skill files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`)
- MCP and editor configs (`.mcp.json`, `*mcp*`, `.vscode/*.json`)
- GitHub Copilot and workflow files (`.github/copilot-instructions.md`, `.github/{workflows,instructions,prompts,chatmodes,agents}/`)
- Agent and Git hook folders, agent rule and ignore files, model/chat-template/inference files, compose files, and dependency manifests (`package.json`, `pyproject.toml`, `requirements*.txt`)
- Presence metadata (never contents) for known secret files
- Local scripts referenced by those configs (such as hooks in `.claude/settings.json` or MCP servers in `.mcp.json`, including `"$CLAUDE_PROJECT_DIR"/...` forms), followed up to two hops deep, capped at 256 files, inside the scope only, and never through symlinks or secret folders

Pass `--full-tree` to collect the full repository tree instead. Bundle notes record the collection mode and skipped counts. Programmatic callers using the Python API `collect()` keep `scope_mode='full-tree'` as the default; pass `scope_mode='ai-layer'` to match the CLI.

### Optional expanded scopes and inputs

Use `--home` or `--system` only on an authorized host:

- `--home`: reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities, and shell rc settings. Conversation transcripts and session logs are never read.
- `--system`: records installed Python package metadata, supported runner versions, local listeners (using Linux `/proc/net`), process identity and environment key names, and Docker port mappings (forced to the local Unix socket). Runs fixed commands without a shell, never launches packages from the scanned repository, and strips customer credential environments from version probes. Linux has the broadest coverage; Windows and macOS system probes are not fully tested.
- `--tools-export <file>`: include an operator-supplied MCP tool export.
- `--baseline <file>`: include a prior scan or intended deny policy.
- `--catalog <json>`: supply a custom public discovery catalog matching `CATALOG` in `shotensec/collect.py`. Catalogs hold discovery data only, never commands or attack patterns. Nothing is fetched remotely.

### Large repositories and reusable approval bundles

Collect once, review the exact output, and upload that approved snapshot without re-walking or re-masking:

```bash
mkdir -p .shoten
shoten --scope . --exclude 'research/archive/' --exclude 'audit-exports/**' --dry-run --out .shoten/review.json
shoten scan --bundle .shoten/review.json --mode free --confirm-upload
```

- `--out` writes a private (`0600`) bundle, refuses to overwrite an existing file, and excludes the output path from collection if it lies inside the scope.
- `--bundle` validates the JSON contract locally and uploads the snapshot as-is. It is mutually exclusive with `--scope`.
- Each scope root may also include a `.shotenignore` file (one exclusion glob per line; `#` comments; `/`, `*`, `?`, and `**` supported; `!` negation unsupported; up to 64 total patterns per scope, max 8 wildcards each, max 64 KiB file).
- Default exclusions cover dependency, build, and cache folders (`node_modules`, `.venv`, `venv`, `.git`, `__pycache__`, `dist`, `build`, `vendor`, `.ruff_cache`, `.idea`, `coverage`, `.coverage`, `htmlcov`, `.nuxt`, `.output`). Protected agent surfaces (skills, MCP files, harness configs) are still rescued inside excluded trees via a bounded walk.
- Collection packs protected agent/config/hook/launcher/secret metadata first, then source and configs, then bulk docs/logs/archives, trimming bulk records to the 64 MB serialized ceiling. `POST /v1/scans` payloads larger than 1,000,000 serialized bytes are automatically gzip-compressed (`Content-Encoding: gzip`).
- Scan history defaults to `$XDG_CACHE_HOME/shoten/history/` (or `~/.cache/shoten/history/`), leaving the scanned repository untouched. Override with `--history-root`.
- Git exposure checks optionally record `git_tracked` and `git_in_origin` from local index and `origin/HEAD` snapshots only. No Git remote URLs are stored and Git never fetches.

## Local masking and privacy guarantees

The bundle contract and limits are enforced in `shotensec/bundle.py` (bundle version 1). Deterministic ordering omits wall-clock collection times.

- **Secret files withheld:** known secret files (`.env`, `.pem`, `.key`, `credentials.json`, and similar files) and symlinked paths are recorded by presence without reading contents. The only exception is a bounded local `.npmrc` credential-presence check, which records `npmrc-auth-present` or `npmrc-auth-absent` and never file contents.
- **Example env files:** `.env.example`, `.env.sample`, and `.env.template` keep plain config placeholders readable (`PORT=8000`, `DEBUG=true`, `LOG_LEVEL=info`), while still masking any credential-named key (`KEY`, `SECRET`, `TOKEN`, `PASS`, `AUTH`, `DATABASE`/`REDIS`/`MONGO` URLs, etc.) or credential-shaped value. Real `.env` files are always withheld.
- **Scoped inline masking:** recognized credential formats, sensitive assignments (including multiline), headers, URLs, and command arguments are masked. Credential-shaped values (provider patterns, high entropy, mixed alphanumeric and symbols) are scrubbed bundle-wide. Plain words, `host:port`, and repository slugs learned under secret-looking keys are masked where assigned and in that file only, avoiding over-masking across unrelated files.
- **Per-collection HMAC grouping:** secret-bearing path segments and credential groups use a random per-collection HMAC key that stays in memory and is never uploaded. References stay consistent within one bundle but cannot be linked across separate collections.
- **No weights or hostnames:** model records hold parser facts and template hashes only, never model weights or executable pickle streams. `login` sends the generic device label `shotensec-cli` unless `--client-name` is passed, and bundles use the host label `local` unless `SHOTEN_HOST_LABEL` is set.
- **Honest limit:** masking is pattern-based and cannot prove that arbitrary unlabelled sensitive prose is safe to share. Inspect `--dry-run` or `shoten preview` before uploading. Size limits and unreadable files are recorded as coverage gaps, never as a pass.

## Authentication and CI/CD

- Local login tokens are stored in `~/.config/shotensec/credentials.json` (or `$XDG_CONFIG_HOME/shotensec/`) with directory mode `0700`, file mode `0600`, and no symlinks. Group- or world-readable credential files are refused.
- Access tokens last 1 hour and refresh silently. Refresh tokens rotate and expire after 7 days of inactivity.
- For CI/CD, store a dashboard API key in your pipeline secret store as `SHOTEN_API_KEY`. It is read from the environment only, never written to disk, and takes precedence over a stored login.
- `SHOTEN_API_URL` requires HTTPS (plain HTTP is allowed for localhost only). `.shoten/` is never collected back into a later bundle.

## Coding agent skill and local MCP server

`shotensec` ships a customer skill inside the package (`shotensec/skills/shoten-scan/SKILL.md`). Print it with `shoten skill` or locate it with `shoten skill --path`. To install it into a project:

```bash
mkdir -p .claude/skills/shoten-scan && shoten skill > .claude/skills/shoten-scan/SKILL.md
```

Prompt your coding agent with:

> Install Shoten and scan this project.

The agent offers three options:

1. **Privacy preview:** runs `shoten preview --scope .` without uploading anything.
2. **Standard deterministic scan:** runs `shoten scan --scope . --confirm-upload` only after explicit approval in that turn.
3. **Agent-guided scan:** maps directories, writes `<project>/.shoten/profile.yaml` (`exclude_globs`, `include_scopes`), previews, and then runs the confirmed scan.

The coding agent never reads secret files and never replaces `shotensec` collection or masking. A `.shoten/profile.yaml` file can narrow a scan but can never hide Tier-1 agent surfaces (`.claude/`, `.cursor/`, `.github/workflows/`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, compose files, `templates/*.jinja*`).

### Local MCP server

`shoten mcp-server` runs a stdio JSON-RPC 2.0 server using the Python standard library only. It exposes four bounded tools and has no generic file-read tool:

| Tool | Purpose |
|---|---|
| `shoten_privacy_preview(scope, profile?, full_tree?)` | Same summary as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?, full_tree?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI scan path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..`, and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits, and credential source (never raw keys or tokens). |

Example harness configuration (`.mcp.json`, `.pi/mcp.json`, or equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

For Codex, add the same command under `[mcp_servers.shoten]` in `.codex/config.toml`.

## License

Apache License 2.0. See [LICENSE](https://github.com/shotensec/shotensec/blob/main/LICENSE) and [NOTICE](https://github.com/shotensec/shotensec/blob/main/NOTICE). Advisory snapshot sources, retrieval dates, covered packages, and licensing are documented in `shotensec/advisories.json`.
