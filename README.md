# Shoten collector (local development)

## GitHub Action and README badges (local candidate)

Save these **five lines** as `.github/workflows/shoten.yml` after this Action is
released to `shotensec/shotensec@main`. The Action and badge files in this checkout
have not been published by this change; the remote reference is a release target.

<!-- shoten-action-workflow -->
```yaml
on: [push, pull_request]
jobs:
  shoten:
    runs-on: ubuntu-latest
    steps: [{uses: actions/checkout@v6}, {uses: shotensec/shotensec@main}]
```

No secrets or config required. Installs `shotensec==0.2.10` in an isolated temporary
environment and runs `shoten lint --scope . --fail-on low --json`. Installation
downloads Python/package dependencies; the lint itself is offline. Optional
`with` inputs: `version`, `fail-on` (`low`, `medium`, `high`) and `api-key`.
Supplying `api-key` explicitly opts into uploading masked repository evidence for
`shoten scan --scope . --mode free --confirm-upload --json`; it never selects paid
mode. A fork PR without the secret remains on offline lint.

The Step Summary and outputs (`status`, `findings_count`, `badge_markdown`) distinguish
`PASS`, `WARN`, `FAIL`, and execution `ERROR`. Below-threshold findings and unreadable
evidence yield WARN; findings at the threshold fail CI. A clean lint is not a
six-layer security pass. Six-layer PASS requires explicit passing evidence for all
six layers; scan completion alone yields no such claim.

Badge markdown for a **verified clean lint snapshot**, linked to current CI:

```markdown
[![SHOTEN · AI-LAYER LINT · PASS](https://raw.githubusercontent.com/shotensec/shotensec/main/badges/shoten-lint-pass.svg)](../../actions/workflows/shoten.yml)
```

These are static SVG snapshots, not a live badge service. Choose the appropriate
PASS/WARN/FAIL asset after reviewing the run; no README write or commit is performed.
Full badge examples, optional hosted usage, previews and receipts: [BADGE-AND-ACTION.md](BADGE-AND-ACTION.md).

`shotensec` is the proposed open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; `--dry-run` is fully offline whether or not you are logged in (check live quota explicitly with `shoten status`; the local MCP server reaches the API only through `scan`). Login sends the generic device label `shotensec-cli` unless you pass `--client-name`, and bundles carry the host label `local` unless `SHOTEN_HOST_LABEL` is set; the machine hostname is not sent. Nothing here has been published. The collector licence remains an operator decision before release.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Re-test fixes (0.2.6)

Prompted by Akai Tek Labs' re-test of 0.2.5 on the OWASP BLT monorepo and the synthetic bait repo.

- **`.env.example` / `.env.sample` / `.env.template`.** Plain config placeholders (`PORT=8000`, `DEBUG=true`, `LOG_LEVEL=info`, `BLT_API_BASE_URL=http://localhost:8000`) stay readable. A value is still masked when its key name looks like a credential (`KEY`, `SECRET`, `TOKEN`, `PASS`, `PWD`, `AUTH`, `CRED`, `PRIVATE`, `DSN`, `WEBHOOK`, `SIGNING`, `SALT`, `CERT`, `COOKIE`, `SESSION`, `DATABASE`/`REDIS`/`MONGO` URLs, …) or when the value has a credential shape whatever the key (provider pattern, URL credentials, high entropy, letters plus digits/symbols). Real `.env` files stay withheld. An inline `# comment` never makes a value look like a placeholder, and a value starting with `/` or `~` is spared only when it is a plain path, not a base64 key (this path rule now also applies to secret-named keys and MCP `env` values in ordinary files).
- **Repository slugs are not bundle-wide secrets.** A value such as `owasp-blt/blt` (or a relative path) learned under a secret-looking key is masked where it was assigned and in that file only; it is no longer scrubbed from other files (for example GitLab issue URLs in `--full-tree`). Base64-style keys containing `/` and passwords such as `Summer/2024` are still scrubbed everywhere.
- **`lint` SL003 precision.** In hook and referenced scripts, `echo`/`printf` arguments and `#` comments are not treated as commands (`echo " curl http://localhost:8787"` is not flagged). Pipes, `;`/`&&`, `$( )`, backticks, process substitution and redirections such as `> /dev/tcp/…` are still checked. Findings name the origin: `hook`, `referenced script` or `hook command`.
- **`lint` SL003 in skills and instructions.** A skill or instruction that names a credential store (`~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.netrc`, …) is now reported (`medium`; `low` with guard wording such as "never read …"); with a network command it is `high`.
- **`lint` SL005 known-bad MCP versions.** Exact pins of an MCP package with a published advisory are flagged `high`, in MCP launches, skills/instructions and `package.json`. Offline table: `mcp-remote` 0.0.5–0.1.15 (CVE-2025-6514, fixed 0.1.16) and `postmark-mcp` ≥ 1.0.16 (OSV MAL-2025-47604). It is a small curated list, not a vulnerability feed.

The bundle format is unchanged (`bundle.py` is byte-identical to 0.2.4). Repro: `tests/test_akai_026.py`.

## AI-layer scope, mask summary, lint and diff (0.2.5)

Prompted by an independent offline audit (Akai Tek Labs, OWASP `#shameless-plugs`) of 0.2.4 on a synthetic bait repo and on the OWASP BLT monorepo.

- **AI-layer default scope.** `collect`, the flag form, `preview`, `scan`, `lint` and the MCP server tools collect the local AI layer by default: agent/harness folders (`.claude/`, `.cursor/`, `.codex/`, `.agents/`, `.pi/`, `.kiro/`, `.windsurf/`, `.gemini/`, `skills/`, …), `CLAUDE.md`/`AGENTS.md`/`GEMINI.md`/`SKILL.md`, `.mcp.json` and `*mcp*` configs, `.vscode/*.json`, `.github/copilot-instructions.md` and `.github/{workflows,instructions,prompts,chatmodes,agents}/`, agent/Git hook folders, agent rule and ignore files, model/chat-template/inference files, compose files, dependency manifests (`package.json`, `pyproject.toml`, `requirements*.txt`) and the presence (never contents) of secret files. Local scripts referenced by those configs (a hook in `.claude/settings.json`, an MCP server in `.mcp.json`, including `"$CLAUDE_PROJECT_DIR"/…` forms) are added, two hops deep, at most 256, inside the scope only, never through symlinks or secret folders. `--full-tree` restores the legacy full walk. The bundle notes record `collection mode: ai-layer; N non-AI-layer file(s) skipped; M referenced local file(s) included` (or `full-tree`), and `preview` prints them. The Python API `collect()` keeps `scope_mode='full-tree'` as its default for existing programmatic callers; pass `scope_mode='ai-layer'`.
- **No global over-masking.** A value learned under a secret-looking key is masked bundle-wide only when it has credential shape (provider pattern, high entropy, or letters plus digits/symbols). Plain words and `host:port` values (`password: wrangler`) are masked where assigned and elsewhere in that same file as whole tokens only, never in other files or paths. Provider-shaped secrets and `.env` withholding are unchanged.
- **Mask summary.** `shoten preview` prints detections by rule, literal masks and affected files, the most-masked files, withheld secret files, masked path labels and a warning when literal masks are unusually dense (`mask_summary` in `--json`).
- **`shoten lint --scope .`** — offline footgun lint over the same masked evidence: `SL001` unpinned `npx`/`bunx`/`uvx`/`pnpm dlx` MCP launches or moving tags (`@latest`); `SL002` permission/approval bypass (`bypassPermissions`, `--dangerously-skip-permissions`, `approval_policy = "never"`, `danger-full-access`, VS Code auto-approve, `--yolo`); `SL003` network commands or credential stores (`curl`/`wget`/`nc`, `~/.aws`, `~/.ssh`, `| sh`) in hooks, referenced hook scripts, hook commands and instruction files; `SL004` zero-width, bidirectional and Unicode tag characters in instruction/config files. Table output or `--json`; exit 0 clean, 1 findings at/above `--fail-on` (default `low`), 2 error. A clean lint is not a security pass.
- **`shoten diff <old> <new>`** — compares two saved bundles (JSON, or a history folder with `bundle.json`) relative to each scope root: added/removed/modified AI-layer paths by category, added/removed/changed MCP servers, added/removed hook commands, new and resolved coverage gaps, and a warning when the two bundles use different collection modes. Human summary or `--json`; exit 0 no drift, 1 drift, 2 error — usable as a CI re-review trigger.

Repro: `tests/test_akai_025.py` (synthetic bait repo and 520-file monorepo); before/after numbers: `benchmarks/akai_025_repro.py` → `benchmarks/akai-025-before-after.json`.

## Large repositories and reusable approval bundles (0.2.1)

```bash
# Offline: collect once, review the exact output, and keep it for approval.
shoten --scope . --exclude 'research/archive/' --exclude 'audit-exports/**' --dry-run --out .shoten/review.json
# After approval: upload that snapshot immediately, without walking or masking again.
shoten scan --bundle .shoten/review.json --mode free --confirm-upload
# Direct collection + scan supports the same repeatable exclusions.
shoten scan --scope . --exclude 'audit-exports/**' --confirm-upload
```

Create `.shoten/` first for the example above (`mkdir -p .shoten`). A destination such as
`--out bundle.json` also works. The save command prints an exact reuse command on stderr.
A saved bundle is a snapshot: changes made after collection require a new bundle. `--bundle`
validates the bounded JSON contract locally, then uploads it without refreshing it. It is
mutually exclusive with `--scope`; `--exclude` and `--profile` require collection. History for both scope and saved-bundle scans defaults to
`$XDG_CACHE_HOME/shoten/history/` (or `~/.cache/shoten/history/`). The scanned tree
receives no history/cache writes. An explicit `--history-root` overrides that location.

Each scope root may contain `.shotenignore`, with one exclusion glob per line; blank lines
and lines beginning with `#` are ignored. Patterns use `/` separators, `*`/`?` within a path
segment and `**` across segments. Slash-free patterns match any path component; `folder/`
means that whole subtree. Paths with slashes are relative to each scope root. Negation (`!`)
is unsupported. CLI plus ignore-file patterns are limited to 64 per scope, each with at most
8 wildcard characters, and the ignore file is limited to 64 KiB. Existing profile exclusions
still apply. `preview` accepts the same `--exclude` flags.

Dependency/build/cache directories (`node_modules`, `.venv`, `venv`, `.git`, `__pycache__`,
`dist`, `build`, and the existing catalog skips) retain their bounded metadata/config
inspection. New default exclusions cover `vendor`, `.ruff_cache`, `.idea`,
`coverage`, `.coverage`, `htmlcov`, `.nuxt`, and `.output`. Repo-specific folders are not
hardcoded as defaults; exclude them with `--exclude` or `.shotenignore`. The latter exclusions and custom
patterns retain nested protected agent surfaces, including skills, MCP files and supported
harness configuration. Restricted trees receive a bounded rescue walk; collection notes
report when that bound prevents full inspection. Generic `research/` and `audit/` folders
are not ignored automatically because they can contain real AI evidence: exclude archives
explicitly. Collection packs protected agent/config/hook/launcher/secret metadata first, then source
code/configs, then bulk docs/logs/archives. Bulk records are trimmed to the serialized
64 MB ceiling with a count and top-folder note in `collection`. Git exposure records
optionally include boolean `git_tracked` / `git_in_origin` from local index and
`origin/HEAD` snapshots (not a live remote check); unavailable snapshots omit the field.
No Git remote URLs are stored, and Git never fetches. A protected-tier size-limit failure lists the largest contributing folders/files seen before
the stop and prints a shell-quoted `--exclude` retry command. The 64 MB cap remains in force.

`POST /v1/scans` bodies larger than 1,000,000 serialized bytes are automatically gzip-compressed
at level 1, with `Content-Encoding: gzip` and the original JSON content type. Smaller requests
and other endpoints keep their existing wire format. Compression does not increase the
uncompressed bundle limit or alter idempotency keys. Network upload time depends on the link;
compression ratios and local timings are not an end-to-end latency guarantee.

## Evidence and privacy

The contract and its limits are enforced in `shotensec/bundle.py`. Bundle version 1 holds collector/catalog identity, chosen scope, file records, model-parser facts, system/Git observations, masked tools/baseline inputs and collection gaps. File IDs hash outgoing path labels. Config text keeps line breaks and duplicate keys. Model records contain no weights or executable pickle byte streams. Templates keep a hash of the original text for allowlist comparison.

Known secret files and symlinked paths are recorded without content reads, except for a bounded local `.npmrc` credential-presence check. The bundle records only an `npmrc-auth-present` or `npmrc-auth-absent` observation, never `.npmrc` content; unreadable or oversized files remain unknown. The named Linux `/proc/net` alias is resolved deliberately for listener observations. Other resolved reads must stay within the selected roots or explicit home/system/input sources. Indirect Git configuration prevents Git tracking probes; it is recorded as a gap. Unsupported file contents are listed for review. Deterministic ordering excludes wall-clock collection times.

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use keyed labels (HMAC with a random per-collection key that is never uploaded), so evidence references stay distinct and consistent within one bundle but are deliberately not stable across collections. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Packaging metadata defines candidate `shotensec` 0.2.7 and both CLI entry points. `shoten scan` prints the clickable hosted Console `Report URL: https://www.shotensec.com/app#scans/<scan_id>` in human output and includes `report_url` in `--json` / `--no-wait` output. Earlier private wheel and sdist artifacts are preserved under `releases/0.2.0-private-20261211/`; see that release manifest for tested install commands and hashes.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, write per-user cache history
shotensec logout           # revoke the login on the server and delete local credentials
```

Login tokens live in `~/.config/shotensec/credentials.json` (or `$XDG_CONFIG_HOME/shotensec/`): directory 0700, file 0600, no symlinks; group/world-readable files are refused. Access tokens last one hour and refresh silently; refresh tokens rotate.

CI/CD never logs in: put a dashboard API key in the pipeline secret store as `SHOTEN_API_KEY`. It is read from the environment only and never written to disk, and it takes precedence over a stored login. `SHOTEN_API_URL` must be HTTPS (plain HTTP is allowed only for localhost). Nothing is uploaded without `--confirm-upload`; `.shoten/` is never collected back into a later bundle.

## Customer kit: one prompt, three plain-English options

Give a coding agent this prompt and nothing else:

> Install Shoten and scan this project.

The customer skill ships inside the wheel (`shotensec/skills/shoten-scan/SKILL.md`, declared as
package data). `shoten skill` prints it; `shoten skill --path` prints where it is installed. To
install it for a harness that reads project skills:

```bash
mkdir -p .claude/skills/shoten-scan && shoten skill > .claude/skills/shoten-scan/SKILL.md
```

agent then offers at most three options:

1. **Privacy preview** — `shoten preview --scope .`: a short plain-English summary
   (`No raw secret value is uploaded; N known secret files withheld; M inline values masked by
   pattern; files excluded by .shoten/profile.yaml; folders going up; bundle size vs the 64 MB
   limit`). It uploads nothing, prints no bundle text, and is safe to run before the user decides
   anything. `--json` returns the same facts as a structured summary.
2. **Standard deterministic scan** — `shoten scan --scope . --confirm-upload`, run only after the
   user explicitly approves in that turn. No local AI.
3. **Agent-guided scan** — the agent maps directories, writes `<project>/.shoten/profile.yaml`
   (`exclude_globs`, `include_scopes`), previews, then runs the same confirmed scan.

**Hard boundary:** the customer's coding agent never reads `.env`, `.pem`, `.key`, `.npmrc`,
`credentials.json` or other secret files, and never replaces `shotensec` collection or masking.
A `.shoten/profile.yaml` can narrow a scan but never hide a **Tier-1 agent surface** (`.claude/`,
`.cursor/`, `.github/workflows/`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, compose files,
`templates/*.jinja*`). That floor applies at any depth and to `include_scopes` as well as
`exclude_globs`; the preview always names the profile that was applied and lists every rescued path.
The deterministic binary performs every file read, collection and masking step. The agent must
never pass `--confirm-upload` without explicit approval in the current turn.

### Optional local MCP server (stdlib, no extra dependency)

`shoten mcp-server` speaks newline-delimited JSON-RPC 2.0 over stdio. Stdout carries protocol
messages only. Four bounded tools, no generic file read:

| Tool | Purpose |
|---|---|
| `shoten_privacy_preview(scope, profile?, full_tree?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?, full_tree?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

Design and QA: `../shoten-hosted/docs/DEVICE-LOGIN-SPEC-AND-QA-2026-12-08.md`. Coverage audit: `../shoten-hosted/evidence/COLLECTOR-SURFACE-AUDIT-2026-12-08.md`.


## Private acceptance build

Use the supplied local wheel. Do not run `pip install shotensec` or a registry publishing
command for this private build. The customer skill is included in the wheel; the separate
customer kit contains the same skill and optional MCP configuration examples. The stdlib
MCP wrapper already exists (`shoten mcp-server`); no extra plugin or local model is required.

Local preview and collection upload nothing. Hosted `--mode free` uploads evidence for
private deterministic checks; hosted `--mode full` also calls the configured judge and
verifier and reserves one credit. Full scans support up to 250 collected records and
10,000,000 redacted bundle bytes. Larger scopes must be split; no two-credit mode exists.
Both public hosted scan and checkout gates remain closed. Pattern-based masking can miss
unlabelled sensitive text. Review the selected scope before approving an upload.

## Candidate 0.2.7 privacy and advisory changes

Local candidate only; release approval is pending. Credential grouping uses a random
per-collection HMAC key that stays in memory and is never uploaded. Groups are stable
within one bundle, but differ between collections, so cross-scan credential equality
and byte-identical fresh collection output are deliberately unavailable. Older bundles
remain readable. Masking still needs scope review.

Offline lint uses the packaged advisory snapshot shared with the hosted scanner. Exact
versions and unresolved ranges have different outcomes; packages outside the snapshot
are not checked. Source, retrieval date, covered packages, aliases and licensing are
in `shotensec/advisories.json`. The backend candidate defaults CLI refresh inactivity
to seven days: only a refresh exchange renews it. Existing families keep their stored
expiry until rotation; access tokens remain one hour. This policy is separate from
web sessions. Login and status show the local refresh expiry.
