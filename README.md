# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
# Shoten collector

`shotensec` is the open collector; its installed commands are `shotensec` and `shoten` (same entry point). It records masked evidence for the private Shoten engine. It contains no security findings, private rulepack, severity decisions or model calls. Evidence collection is offline. `login`/`status`/`whoami`/`logout`/`scan` talk to the Shoten API; a fresh login, or a logged-in `--dry-run`, also makes one best-effort, two-second account quota request so you can choose a scan mode (the local MCP server reaches it only through `scan`). Licensed under Apache-2.0.

Python 3.11 or later; standard library at runtime. From this checkout:

```bash
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --dry-run
PYTHONPATH=/absolute/path/to/shoten-collector python3 -B -m shotensec --scope /path/to/estate --out /path/outside/estate/bundle.json
```

`--dry-run` prints exactly the bundle bytes and writes no files unless `--out` is also supplied. `--out` creates a private (0600) reusable bundle, refuses to overwrite an existing destination, and excludes that output path from the current collection if it is inside a scope. Diagnostics go to stderr. Exit codes: 0 collected successfully; 2 input/collection error. Collection success says nothing about security findings.

Add `--home` or `--system` only for an authorized scope. `--home` reads supported harness configs (Claude Code/Desktop, Codex, Gemini/Antigravity, Cursor, Windsurf, Kiro, Amp, Zed, Continue, Goose, Aider, OpenCode, Pi, VS Code/Copilot, Cline, Roo), their skills, agents, commands, hooks, plugins and extensions, `~/.gitconfig`, extension identities and shell rc settings. Conversation transcripts and session logs are never read. `--system` records installed Python package metadata, supported runner versions, local listeners, process identity/environment key names and Docker port mappings. It runs fixed commands without a shell; it never launches a package from the scanned repository. Version probes receive no customer credential environment; Docker is forced to its local Unix socket. Platform/read failures remain visible in collection notes. Linux system observations have the most coverage; this is not a tested Windows/macOS release.

Use `--tools-export <file>` for an operator-supplied MCP tool export and `--baseline <file>` for the previous scan or an intended deny policy. Nothing is fetched. A replacement public discovery catalog can be supplied with `--catalog <json>`; its fields match `CATALOG` in `shotensec/collect.py`. Catalogs contain discovery data, never commands, private floors or attack patterns. Remote catalog fetching awaits Phase 3.

## Large repositories and reusable approval bundles (0.2.1–0.2.3)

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

Privacy filtering masks recognized credential formats and sensitive assignments, headers, URLs and command arguments, including multiline assignments. Secret-shaped values are also removed from other outgoing strings. Generic code tokens are excluded. Secret-bearing path segments use stable digest labels so evidence references remain distinct and consistent. Credential locations remain available to the engine. Tests cover synthetic planted values and forbidden reads. This is pattern-based masking; it cannot establish that arbitrary unlabelled sensitive prose is safe to share. Inspect the dry-run before sharing any bundle. Limits or unreadable text are gaps, never a pass.

Install from PyPI with `pip install shotensec` (Python 3.11+). Both `shotensec` and `shoten` commands are provided. `shoten scan` prints a clickable hosted Console `Report URL` in human output and includes `report_url` in `--json` / `--no-wait` output.

## Hosted account commands (private service, public access paused)

```bash
shotensec login            # OAuth device login: prints a code + URL, you approve in the dashboard
shotensec status           # live plan, free scans remaining, paid credits (alias: whoami)
shotensec scan --scope . --confirm-upload [--mode free|full]   # collect, upload, wait, print Report URL, write per-user cache history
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
| `shoten_privacy_preview(scope, profile?)` | Same facts as `shoten preview`; no upload, no bundle text. |
| `shoten_run_scan(scope, confirm_upload, mode?, profile?, wait?)` | Refuses unless `confirm_upload` is `true`; delegates to the CLI upload/poll path. |
| `shoten_write_profile(scope, exclude_globs?, include_scopes?)` | Writes only `<scope>/.shoten/profile.yaml`; refuses symlinks, `..` and out-of-scope paths. |
| `shoten_whoami()` | Account, plan, free scans remaining, credits and credential source — never raw keys or tokens. |

Typical harness config (Claude Code `.mcp.json`, Pi `.pi/mcp.json`, or the equivalent):

```json
{"mcpServers": {"shoten": {"command": "shoten", "args": ["mcp-server"]}}}
```

Codex uses the same command in `.codex/config.toml` under `[mcp_servers.shoten]`. The MCP server
adds no network calls of its own and cannot read arbitrary files.

## Service availability and limits

Local preview and collection upload nothing. Hosted service access may be restricted.
Full scans support up to 250 collected records and 10,000,000 redacted bundle bytes.
Larger scopes must be split. Pattern-based masking can miss unlabelled sensitive text.
Review the selected scope before approving an upload.
