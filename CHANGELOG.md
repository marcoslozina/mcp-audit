# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] - 2026-12-30

### Security

- **Human-readable report**: text that comes from the scanned server (names,
  locations, descriptions) is now printed literally. Before, it was parsed as
  `rich` markup, so a hostile server could hide text in its own report or
  crash it with an unbalanced tag. `--format json` was not affected.

### Fixed

- The check id (for example `[unicode-concealment]`) shows up again next to
  each finding in the human-readable report. It was being parsed as markup.

### Documentation

- README: removed the claim that few other scanners check for hidden Unicode.
  Others do now.

## [0.1.1] - 2026-12-13

First PyPI release, published as `mcp-scan-audit` because `mcp-audit` is taken on PyPI by an unrelated project. The `mcp-audit` command is unchanged. The `v0.1.0` tag was pushed before the release workflow existed, so it was never published.

### Added

- **Remote (HTTP) transport support**: `mcp-audit inspect`/`scan`/`badge`
  now accept a single `http://` or `https://` URL after `--`, in addition
  to the existing stdio launch-command form, detected automatically from
  the target string (`mcp_audit.parser.is_url_target`). Connects using
  Streamable HTTP, the remote transport defined by the MCP spec
  (2025-06-18, replacing the older 2024-11-05 HTTP+SSE transport),
  confirmed directly against the installed `mcp` SDK (`>=2.1.1`) rather
  than assumed. `ServerSnapshot` gained an `endpoint_url` field recording
  the exact URL connected to (scheme included), alongside the existing
  `transport` field now taking the value `"http"` for a remote target.
  mcp-audit sends no auth headers of any kind on an HTTP connection today
  — a server that requires auth will fail the whole handshake rather than
  return a snapshot; see the two checks below for why that's intentional.
  New fixtures: `examples/toy_http_server.py` (the same clean server as
  `toy_server.py`, served over plain HTTP with no auth) and
  `examples/toy_http_server_authed.py` (same server, gated behind a
  minimal bearer-token check, to exercise the "auth correctly rejected"
  path end-to-end).
- **transport-security** check now runs for real against a remote target
  instead of always reporting `not_applicable`: `https://` passes clean,
  `http://` is a `high` finding (plaintext transport — tool-call
  arguments, results, and any bearer token sent alongside them are
  readable/tamperable by anyone able to observe the connection). Still
  `not_applicable` for stdio, which has no transport to secure.
- **unauthenticated-discovery** check (new): whether a remote server hands
  out its full `initialize`/`list_tools` surface (every tool/resource/
  prompt, descriptions included) to a caller sending zero auth headers —
  a distinct risk from `transport-security`, since an `https://` endpoint
  can still leak its entire surface to anyone who finds the URL. Reports a
  `high` finding whenever a snapshot exists for an HTTP target (which, by
  construction, only happens when the handshake already succeeded with no
  auth material sent); `not_applicable` for stdio. Explicitly does not
  claim to verify every possible auth scheme — only "did discovery require
  *some* auth header" — see the check's module docstring. First raised via
  community feedback on r/mcp; was blocked on remote transport support
  landing first.
- **tool-poisoning** check: heuristic detection of plain, visible
  prompt-injection instructions in tool/resource/prompt descriptions
  (prompt-override directives, model-directed concealment instructions,
  imperative pre/post-conditions, conditional hidden redirection,
  `<IMPORTANT>`/`<HIDDEN>`-style instruction-wrapper tags, and
  sensitive-path/exfiltration-verb co-occurrence) — the visible-text half
  of the tool-poisoning attack class `unicode-concealment` doesn't cover.
  Always runs, no `--source-dir` needed.
- **cross-tool-shadowing** check: heuristic detection of a tool name
  suspiciously similar (but not identical) to a well-known tool from the
  official filesystem/git/fetch/memory MCP reference servers, or to
  another tool on the same server — the "similar name"/"namespace
  pollution" vectors of the cross-tool-shadowing/name-squatting attack
  class. Levenshtein-distance heuristic. Always runs, no `--source-dir`
  needed.
- `.github/workflows/traffic-archive.yml`: a daily scheduled workflow (plus
  manual `workflow_dispatch`) that archives GitHub's repo traffic data
  (views/clones) to `data/traffic-history.jsonl`, since GitHub's traffic API
  only retains 14 days of history. Requires a `TRAFFIC_PAT` repository
  secret (fine-grained PAT, `Administration: Read-only`) — the automatic
  `GITHUB_TOKEN` cannot be granted that permission, confirmed empirically
  (see the workflow file's header comment).
- `action.yml`: a reusable, composite GitHub Action wrapping `mcp-audit
  scan --format json`, so consumers can gate a PR with `uses:
  marcoslozina/mcp-audit@v1` instead of copy-pasting
  `examples/github-actions/mcp-audit-ci.yml`. Installs Python + `uv`,
  installs `mcp-audit` from this repo as an isolated `uv tool` (not on
  PyPI yet), runs the scan against the given `server-command` (plus
  optional `source-dir`, `server-id`, `update-baseline`), uploads the JSON
  report as a workflow artifact, and fails the step on `mcp-audit`'s own
  non-zero exit code. Exposes `report-path`, `exit-code`, and `summary`
  outputs. Deliberately does not expose a `fail-on-severity` input — the
  underlying CLI doesn't support tuning the critical/high gate today, and
  this action doesn't invent behavior it can't back up. Verified against a
  real GitHub Actions run (not just YAML syntax) via a temporary
  `uses: ./` workflow: a clean pass against `examples/toy_server.py` and a
  correctly-failed run (exit 1, Unicode-concealment critical finding)
  against `examples/evil_server.py`, both confirmed in the Actions log
  before the workflow was removed and the `v1` tag was cut. See the
  README's "Use the reusable mcp-audit GitHub Action" section.
- **`unicode-concealment` script/range allowlist (opt-in)**: `scan
  --script-allowlist` flags characters outside printable ASCII, common
  typographic punctuation and the Latin script in tool/resource/prompt
  descriptions, as `medium` findings that do not gate CI. Text is
  NFC-normalized before checking, and TAG-block and known-invisible
  characters are left to the existing denylist, so they are not reported
  twice. Off by default: a survey of two third-party servers found false
  positives on legitimate box-drawing characters in one of them. Pass the
  flag before `--`, like the other options.

### Security

- Cleared 53 open Dependabot alerts (1 critical, 18 high, 29 moderate, 5
  low). Runtime: `pyjwt` 2.13.0 to 2.15.1, `mcp` 2.1.1 to 2.3.0 and
  `opentelemetry-api` 1.44.0 to 1.46.1. Dev only, via `pre-commit`:
  `virtualenv` 21.7.5 to 21.16.0 and `filelock` 3.32.4 to 4.3.3.
- The `mcp` minimum is now `>=2.3.0` (was `>=2.1.1`), so a fresh resolve
  cannot pick a release with the reported vulnerabilities.

### Fixed

- **cross-tool-shadowing** no longer flags two different words that sit two
  edits apart when the rest of the name matches (`search_code` vs
  `search_nodes`, a false positive seen on a real third-party server). When
  both names have the same number of words, the similarity threshold is now
  also applied to each differing word. Real typos inside one word are still
  flagged, including the documented `read_flle` and `list_directoy` cases.

### Documentation

- README: new "Closing the update blind window" section (after "Use the
  reusable mcp-audit GitHub Action") spelling out the recipe for the actual
  gap in `rug-pull-detection` raised in post-launch feedback — the
  diff-against-baseline logic already runs on every scan, but nothing
  re-triggers a scan when an MCP server's pinned version changes, so drift
  can sit undetected until someone happens to re-run it. The recipe wires
  the existing reusable Action (`marcoslozina/mcp-audit@v1`) to a
  `pull_request` trigger filtered by `paths:` on the files that carry a
  version pin (`requirements.txt`, `pyproject.toml`, `package.json`,
  lockfiles), with an optional
  `if: github.event.pull_request.user.login == 'dependabot[bot]'` guard to
  target Dependabot's own PRs specifically — that's the exact conditional
  GitHub's own docs use for this, confirmed before writing it rather than
  assumed. No new `mcp-audit` code or infrastructure: this is purely two
  already-shipped pieces (the check and the Action) combined via a CI
  trigger. Documented as a real limitation: this only helps when the
  consuming repo pins the MCP server's version in a versioned file — a
  floating URL or an unpinned `npx -y package` invocation isn't covered.
- README: new roadmap item under "Still ahead" proposing a script/range
  allowlist mode for `unicode-concealment`, as a complement to (not a
  replacement for) its existing denylist of catalogued TAG-block/invisible
  characters — flagging by default any character outside the Unicode
  script/range expected for a description's declared language, since an
  allowlist can catch a concealment technique nobody has documented yet,
  which a denylist can't by design. Documents the honest trade-off up
  front: higher false-positive risk against legitimately multilingual
  descriptions, non-ASCII proper nouns, and normal typographic punctuation,
  so the "expected range" needs careful definition before defaulting this
  on. Surfaced via community feedback on r/mcp.

## [0.1.0] - 2026-08-27

Initial public release: a CLI that connects to an MCP server over stdio,
inspects what it exposes, and runs eight security checks against that
snapshot.

### Added

- Core stdio parser and CLI scaffold: `mcp-audit inspect` / `mcp-audit scan`
  connect to a target MCP server the same way an AI client would and build a
  `ServerSnapshot` of its tools, resources, and prompts.
- Eight security checks, each implementing a shared `Check` interface and
  reporting an honest `ran` / `skipped` / `not_applicable` status alongside
  its findings:
  - **unicode-concealment** — Unicode TAG-block and other invisible/bidi
    concealment payloads hidden in tool/resource/prompt descriptions.
  - **secrets** (hardcoded secrets) — vendor API key formats, secret-like
    assignments, and high-entropy string literals, via `--source-dir`.
  - **transport** — plaintext/missing-auth transport checks, honestly
    reported as `not_applicable` for the current stdio-only transport.
  - **rug-pull** — detects a tool's description or input schema changing
    after a user already approved it, by diffing against a saved baseline
    in `~/.mcp-audit/baselines/` (`--server-id`, `--update-baseline`).
  - **code-injection** — `subprocess`/`os.system(shell=True)`,
    `eval`/`exec`, and string-built SQL, via `--source-dir`, built on top
    of `bandit`'s Python API rather than hand-rolled regex.
  - **path-traversal** — purpose-built AST check for MCP tool/resource
    handlers passing unsanitized input into `open()`, via `--source-dir`.
  - **overprivileged-scopes** — tools whose declared/actual access exceeds
    what their name or description implies, checked at both the protocol
    level (always runs) and the source level (`--source-dir`).
  - **resource-limits** — whether anything bounds how often a tool can be
    called; protocol-level honestly reports `not_applicable` (no
    standardized rate-limit mechanism in the MCP spec), source-level looks
    for known rate-limiting libraries via `--source-dir`.
- `scan` command: human-readable `rich` report (severity-colored findings
  plus a per-check coverage table) and `--format json` for CI/CD gating,
  exiting `1` on any critical/high finding. JSON reports carry a
  `schema_version` field for consumers to detect breaking shape changes.
- `badge` command: reduces a scan to a shields.io endpoint-badge JSON
  payload, for a self-hosted "scanned with mcp-audit" README badge.
- Example fixtures under `examples/`: a clean `toy_server.py`, an
  `evil_server.py` carrying a Unicode-concealment payload, and
  source-only fixtures (`vulnerable_config.py`, `vulnerable_command.py`,
  `vulnerable_path_traversal.py`, `vulnerable_scope.py`,
  `vulnerable_resource_limits.py`) exercising each `--source-dir` check.
  Example GitHub Actions workflows (`examples/github-actions/`) showing
  how to run `mcp-audit` as a consumer CI gate and how to publish the
  `badge` output.
- Automated test suite (`pytest`, `pytest-asyncio`): stdio integration
  tests against `toy_server.py`, unit tests per check under
  `tests/checks/`, subprocess-based end-to-end CLI tests including
  `--format json`, and badge-output tests.
- CI: a `smoke-test.yml` workflow running the real CLI against
  `toy_server.py` (expects clean) and `evil_server.py` (expects caught) on
  every push/PR; a `tests.yml` workflow running `ruff`, `mypy`, and
  `pytest`; CodeQL static analysis via GitHub's default code-scanning
  setup.
- Local safety net: `.pre-commit-config.yaml` running `ruff` (lint +
  format), `mypy`, and a `gitleaks` secret scan on every commit, with the
  full `pytest` suite on pre-push.
- Documentation: `README.md` (product pitch, checks table, real-world
  detections against official MCP reference servers and against the Damn
  Vulnerable MCP Server training lab, CI usage, badge setup, sustainability
  section), `AGENTS.md` (codebase conventions and SDK gotchas for AI coding
  agents), `CONTRIBUTING.md` (environment setup, how to add a new check, CI
  expectations), `SECURITY.md` (private vulnerability reporting via GitHub
  Security Advisories), `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1),
  and the MIT `LICENSE`.
- `.github/FUNDING.yml` (Buy Me a Coffee).

### Changed

- Factored the scan pipeline into a shared `_run_scan_report` helper so
  `scan` and `badge` run the same connect-and-check logic instead of
  duplicating it.
- Applied `ruff format` across `src/` and `tests/` to match the pinned
  formatter version enforced by the new pre-commit hook.

### Fixed

- `RugPullCheck` baselines are now isolated from the real developer's
  `~/.mcp-audit/baselines` in tests, via an `MCP_AUDIT_BASELINE_DIR`
  environment variable override checked at construction time.
- `scan --format json` no longer swallows handshake/transport failures
  (target command not found, protocol mismatch) as plain-text stderr —
  these now emit a structured JSON error object on stdout so CI tooling
  can always `json.loads()` the output.
- Assorted documentation drift between `README.md`, `AGENTS.md`, and
  `CONTRIBUTING.md` (stale placeholders, an inaccurate workflow count, an
  incorrect claim about how `ruff` is installed).

[Unreleased]: https://github.com/marcoslozina/mcp-audit/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/marcoslozina/mcp-audit/releases/tag/v0.1.2
[0.1.1]: https://github.com/marcoslozina/mcp-audit/releases/tag/v0.1.1
[0.1.0]: https://github.com/marcoslozina/mcp-audit/releases/tag/v0.1.0
