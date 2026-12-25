# GitHub Action and badges

## Five-line workflow

Save as `.github/workflows/shoten.yml`:

```yaml
on: [push, pull_request]
jobs:
  shoten:
    runs-on: ubuntu-latest
    steps: [{uses: actions/checkout@v6}, {uses: shotensec/shotensec@main}]
```

The Action needs no secrets or configuration. It sets up Python 3.12, installs `shotensec==0.2.11` from PyPI into a temporary virtual environment, and runs `shoten lint --scope . --fail-on low --json`. Installation needs the network. The lint step uploads nothing, and the Action writes no files to your repository.

`@main` follows the latest Action code. To pin it, replace `main` with a full commit SHA.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `version` | `0.2.11` | `shotensec` release to install from PyPI |
| `fail-on` | `low` | Lowest finding severity that fails the check: `low`, `medium` or `high` |
| `api-key` | empty | Opts into uploading masked evidence for a hosted scan |

## Optional hosted scan

Use this step in place of the Shoten step above:

```yaml
- uses: shotensec/shotensec@main
  id: shoten
  with:
    fail-on: medium
    api-key: ${{ secrets.SHOTEN_API_KEY }}
```

Setting `api-key` authorizes the upload of masked repository evidence through `shoten scan --scope . --mode free --confirm-upload --json`. It never selects paid mode. Quota and API errors produce `ERROR` and fail the job.

## Results

| Status | Meaning | Exit code |
| --- | --- | --- |
| `PASS` | Clean offline lint, or a hosted report with passing evidence for all six layers | 0 |
| `WARN` | Findings below the threshold, unreadable files, or incomplete six-layer evidence | 0 |
| `FAIL` | A finding at or above `fail-on` | 1 |
| `ERROR` | Installation, input, timeout or report failure | 2 |

Outputs are `status`, `findings_count` and `badge_markdown`. On `ERROR` the count is `unknown` and the badge is empty. The Step Summary shows the status and count, never finding text, file paths or tokens.

A clean lint is not a six-layer assessment or a security certification.

## Badges

Badges are static SVG snapshots. They do not update themselves, so choose the one that matches your reviewed run.

| Status | Offline lint | Hosted six-layer check |
| --- | --- | --- |
| Pass | ![Lint pass](badges/shoten-lint-pass.svg) | ![Checked pass](badges/shoten-checked-pass.svg) |
| Warn | ![Lint warn](badges/shoten-lint-warn.svg) | ![Checked warn](badges/shoten-checked-warn.svg) |
| Fail | ![Lint fail](badges/shoten-lint-fail.svg) | ![Checked fail](badges/shoten-checked-fail.svg) |

Markdown for your README, linked to your workflow:

```markdown
[![SHOTEN · AI-LAYER LINT · PASS](https://raw.githubusercontent.com/shotensec/shotensec/main/badges/shoten-lint-pass.svg)](../../actions/workflows/shoten.yml)
[![SHOTEN · AI-LAYER CHECKED · 6/6 PASS](https://raw.githubusercontent.com/shotensec/shotensec/main/badges/shoten-checked-pass.svg)](../../actions/workflows/shoten.yml)
```

For a badge that follows the latest workflow run, use GitHub's own:

```markdown
[![Shoten CI](../../actions/workflows/shoten.yml/badge.svg)](../../actions/workflows/shoten.yml)
```
