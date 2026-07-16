# Code Guard Action

Scan the code in a pull request for security bugs, and flag them inline on the diff. It runs on the added lines of every PR, checks them with a deterministic rule engine (no LLM), and posts findings as annotations. Useful when a lot of your code is AI-generated and you want a cheap gate before it merges.

It catches the high-frequency classes: command, code, and SQL injection, SSRF, hardcoded secrets and API keys, weak crypto, unsafe deserialization, disabled TLS verification, and XSS. It's a first pass, not a full audit.

## Usage

Add `.github/workflows/code-guard.yml` to your repo:

```yaml
name: Code Guard
on:
  pull_request:
permissions:
  contents: read
  pull-requests: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: mlawsonking/code-guard-action@v1
        with:
          fail-on: block   # block | review | never
```

That's the whole setup. No checkout needed — the action reads the PR diff directly. Findings show up inline on the "Files changed" tab, and the check fails if anything hits the `fail-on` threshold.

## Inputs

| Input | Default | What it does |
|---|---|---|
| `fail-on` | `block` | Fail the check when the worst verdict is at least this level (`block`, `review`, or `never`). |
| `api` | the hosted API | Override only if you self-host the Code Guard API. |

## Outputs

| Output | What it is |
|---|---|
| `verdict` | The worst verdict across changed files: `pass`, `review`, or `block`. |
| `findings` | Total number of findings. |

## How it works

The action calls the [Code Guard](https://code-guard-api.vercel.app) API (`/api/scan-diff`), which scans only the added lines of each file and returns findings with line numbers and fixes. The API is free, deterministic, and runs no model. Code Guard is one of a set of agent guards: https://github.com/mlawsonking/MCP.

MIT.
