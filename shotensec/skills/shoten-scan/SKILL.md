---
name: shoten-scan
description: Install Shoten and run a privacy-previewed, locally masked AI-estate security scan on this project. Use when the user says "install Shoten and scan this project", "run a Shoten scan", "security-review my AI/coding-agent setup with Shoten", or asks for a Shoten review of prompts, MCP configs, skills, templates, workflows or model loaders.
---

# Shoten scan (customer skill)

Shoten reviews the project's AI/coding-agent estate — prompts, MCP and tool configuration,
skills, hooks, templates, CI workflows, model loaders — and returns a hosted security report.
The installed `shotensec` binary performs **all** file reads, collection and secret masking.
You orchestrate; the binary collects. Never do its job yourself.

## Step 0 — Install (only if missing)

This release is private and unpublished. If `shoten` is missing, obtain the local
`shotensec-0.2.0-py3-none-any.whl` and its SHA256 from the operator. Verify the hash, then
install that supplied local wheel with `pipx install "$WHEEL"` or an isolated virtual environment.
`WHEEL` must be the actual path supplied by the operator. Do not fetch a registry package,
register a package name, or invent an installation URL.

If `shoten` already resolves, check `shoten --help` and skip installation. Never install into
the scanned project's own environment unless the user explicitly asks.

Local collection and privacy preview work without an account and upload nothing. Security
findings come from the hosted private engine. Public hosted scanning and checkout remain
closed pending manual acceptance; a paused response is a stop, never permission to bypass it.

## Step 1 — Ask once, with at most 3 options

Send one short message and wait for the answer. Do not start an upload before it.
Offer exactly these three, in plain English:

1. **Privacy preview (dry run)** — "Show exactly what would be sent, and upload nothing."
2. **Standard scan** — "Collect the project, upload the already-masked bundle and return the report.
   No local AI, no extra tooling."
3. **Agent-guided scan** — "I map your agent folders, exclude build/junk directories, then preview
   and scan once you approve."

Never invent a fourth option, never merge two options into one, never mark one as "recommended
anyway" and proceed.

## Step 2 — Option 1: privacy preview (safe to run immediately)

```bash
shoten preview --scope .
```

It prints a short plain-English summary and writes nothing. This is the only dry-run path: use
`shoten preview` (or the `shoten_privacy_preview` MCP tool). Never build or parse a raw bundle.
Relay the summary in your own words, e.g.:

> The preview uploads nothing: 3 known secret files withheld (`.env`, `.npmrc`, `key.pem`)
> and 6 recognized inline values masked by pattern; folders going up: `src/`, `skills/`, `templates/`.
> If a committed `.shoten/profile.yaml` was loaded the preview always names it (`Profile applied: …
> (N exclude_globs, M include_scopes, K files excluded)`) and says that Tier-1 agent surfaces
> cannot be hidden — at any depth, by `exclude_globs` or by leaving them out of `include_scopes`.

By default only the local AI layer is collected (agent configs, MCP, skills, hooks, rules, model
files and local scripts they reference); the preview states the collection mode and how many
other files were skipped. Add `--full-tree` only if the user explicitly asks for the whole
repository. Relay the preview's Mask summary too; if it warns that literal masks are unusually
dense, show the most-masked files so the user can check for an ordinary word being masked.
`shoten lint --scope .` is a free, offline footgun check that uploads nothing (unpinned or
known-vulnerable MCP packages, permission bypasses, network/credential-store use in hooks,
scripts and skills, hidden Unicode). A clean lint is not a security pass.

Masking is pattern-based and may miss unlabelled personal or confidential text. Ask the user to
review the scope before approving upload. Never paste raw JSON or the bundle into the chat. If the preview fails, show the error and stop.
Then ask whether to continue with a scan.

## Step 3 — Option 2: standard deterministic scan

Only after the user explicitly approves a scan **in this turn**:

```bash
shoten scan --scope . --confirm-upload
```

This uses the default hosted free deterministic mode. Sign in with `shoten login` first when
hosted access is enabled. A paid AI-assisted scan requires explicit approval for one credit and
`shoten scan --scope . --mode full --confirm-upload`. The paid ceiling is 250 collected records
and 10 MB redacted per scan; split larger scopes. There is no two-credit oversized mode.

The scan command collects locally, uploads the masked bundle, waits for the report and writes
`.shoten/history/<UTC>/report.md`. Summarize the findings and give the folder path.
No local model is used and no project code is executed.

## Step 4 — Option 3: agent-guided scan

1. **Map directories only** — `ls`, `find . -maxdepth 2 -type d`, `git ls-files | head`. Directory
   and file *names* only; never open a file to decide what to exclude.
2. **Exclude junk** — write the profile with the MCP tool `shoten_write_profile`, or hand-write
   `<project>/.shoten/profile.yaml`:

   ```yaml
   exclude_globs:
     - "node_modules/**"
     - "dist/**"
     - "build/**"
     - "docs/**"
     - "fixtures/**"
   include_scopes: []
   ```

   Keep security-relevant surfaces in scope (`.claude/`, `.mcp.json`, `skills/`, `templates/`,
   `.github/workflows/`, `docker-compose*.yml`, model loaders). Exclude only generated or
   bulky non-evidence folders.
3. **Preview** — run Step 2 and show the plain-English summary.
4. **Scan** — only after explicit approval in this turn: `shoten scan --scope . --confirm-upload`.

## Hard privacy boundary — never break these

- **Never read, print, copy or summarize** `.env`, `.env.*` (including `*.sample`/`*.example`/
  `*.template`), `.pem`, `.key`, `.p12`, `.pfx`, `.npmrc`, `.pypirc`, `.netrc`,
  `credentials.json`, `service-account.json`, `id_rsa*`, `.git-credentials`, or anything inside
  `.ssh/`, `.aws/`, `.kube/`, `.gnupg/`, `.private/`. You do not need them: `shotensec` records
  their presence and withholds their content, and masks every non-placeholder value in an inert
  `.env` template.
- **Never replace `shotensec` collection or masking.** No custom collector, no staging copy of the
  project, no unzip/repack, no "cleaning up" the bundle, no preprocessing or reformatting files,
  no own regex redaction. The deterministic binary always does the reading and masking.
- **Never pass `--confirm-upload`** (or `confirm_upload: true`) without the user's explicit approval
  in the current turn. A previous approval does not carry over, and "go ahead" from an earlier
  message does not count.
- **Never pass secrets on the command line**, in environment variables you set, or in files you write.
- **Never widen the scope** to the home directory, `/`, or unrelated repositories. Use `--home` /
  `--system` only when the user explicitly asks for them.
- **Never show raw bundle JSON, `bundle.json`, or file contents** to the user. Summarize.

## Optional: local MCP server

If the user's harness is already configured with `shoten mcp-server` (stdio, no network of its own),
prefer these tools over shelling out:

- `shoten_privacy_preview` — same plain-English summary as Option 1.
- `shoten_run_scan` — refuses unless `confirm_upload` is `true`; same upload path as Option 2.
- `shoten_write_profile` — safely writes only `<scope>/.shoten/profile.yaml`.
- `shoten_whoami` — account, plan and credit balance; never raw tokens.

The boundary above applies unchanged to MCP calls.

## Finish

Report: the option used, the privacy summary, the report's headline findings, the local folder
path, and any collection gaps (unreadable or oversized files) as gaps — never as passes.
