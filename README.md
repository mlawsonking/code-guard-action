# Code Guard Action

Scan the code in a pull request for security bugs and flag them inline on the diff. It runs on the
added lines of every PR, checks them with a deterministic rule engine (no LLM), and posts findings
as annotations. Useful when a lot of your code is AI-generated and you want a cheap gate before it
merges.

Since v1.1 it also checks the dependencies a PR adds.

It catches the high-frequency classes: command, code and SQL injection, SSRF, hardcoded secrets and
API keys, weak crypto, unsafe deserialization, disabled TLS verification, and XSS. On added
dependencies it checks the name for typosquat shapes and asks OSV for known vulnerabilities and
malware advisories. It is a first pass, not a full audit.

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

That is the whole setup. No checkout needed, because the action reads the PR diff directly. Findings
show up inline on the "Files changed" tab, and the check fails if anything hits the `fail-on`
threshold.

## Inputs

| Input | Default | What it does |
|---|---|---|
| `fail-on` | `block` | Fail the check when the worst verdict is at least this level (`block`, `review`, or `never`). |
| `check-packages` | `true` | Also check dependencies added to `package.json`, `requirements.txt` or `pyproject.toml`. |
| `api` | the hosted API | Only set this if you self-host. See "Where the rules run" below. |

## Outputs

| Output | What it is |
|---|---|
| `verdict` | The worst verdict across changed files: `pass`, `review`, or `block`. |
| `findings` | Total number of findings. |
| `packages-checked` | How many added dependencies were checked. |
| `unscanned` | How many checks could not run. Anything above zero means the verdict is incomplete. |

## Where the rules run

They run inside your job. The action bundles a copy of the
[agent-guards](https://github.com/mlawsonking/MCP/tree/main/agent-guards) engines, so no diff is
sent to any scanning service and the check does not depend on anyone's hosting being up. That
changed in v1.1. Before that the action posted each diff to `code-guard-api.vercel.app`, and setting
the `api` input still switches back to a hosted scanner if you run one.

The one outbound call is to `api.osv.dev`, and only for the names of dependencies a PR adds. Set
`check-packages: false` to turn that off and the action makes no network call at all beyond fetching
the PR diff from GitHub.

## When a check cannot run

The action says so, and the verdict cannot stay at `pass`. A file it could not scan, or an OSV
lookup that failed, is listed under "checks that did not run" and the verdict is at least `review`.

This is the one behaviour change in v1.1 that could turn a previously green check red. Before, a
file that failed to scan was logged and the run carried on, so a scanner outage produced a green
check with zero findings. That is the most misleading output a security check can produce.
Everything else is backward compatible: the same inputs, the same output names, the same verdict
values.

## Limits

Regular expressions against known patterns, one line at a time, plus a whole-file pass for
credentials. Not static analysis: no parser, no data flow, no taint tracking. It finds the spellings
it knows and misses the rest. The dependency name check compares against a bundled list of the 3,000
most downloaded packages on npm and PyPI and cannot tell a legitimate near-collision from a
deliberate one. OSV only knows what has been reported to it.

Code Guard is one of a set of agent guards: https://github.com/mlawsonking/MCP

MIT.
