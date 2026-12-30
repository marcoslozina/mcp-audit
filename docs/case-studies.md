# Case studies

Real findings from running `mcp-audit` against a published MCP security-training lab and a remote server. Moved here from the README; nothing was cut.

## Catching a real finding in a published MCP security-training lab

The two servers above scan clean, which is the right result — they're
official reference implementations, not deliberately broken. To show
`mcp-audit` actually catching something, it needs a target that's
*supposed* to be vulnerable. Scanning an arbitrary third party's
production MCP server and publishing the result would be irresponsible
disclosure, so instead we ran it against
[Damn Vulnerable MCP Server (DVMCP)](https://github.com/harishsg993010/damn-vulnerable-MCP-server)
— an openly published, MIT-style educational project (1,300+ GitHub
stars) built specifically for people to practice finding MCP
vulnerabilities against, the closest thing MCP currently has to DVWA for
web apps. Nothing here was disclosed to anyone; it's a training target
built to be scanned.

Two things to know before reproducing this:

- DVMCP's `server.py` files predate the `mcp` Python SDK's v2 rename
  (`FastMCP` → `MCPServer`) and pin `mcp[cli]>=0.5.0`, so they need their
  own virtualenv with `mcp<2` installed — don't try to run them inside
  `mcp-audit`'s own `.venv`, the import will fail with a
  `ModuleNotFoundError` pointing at the v1→v2 migration guide.
- Upstream wires each challenge to an HTTP server via `uvicorn` inside
  `if __name__ == "__main__":`, and `mcp-audit`'s parser only speaks
  stdio today. `FastMCP` (v1) already supports a stdio transport out of
  the box, so a 10-line wrapper that imports the *same* app object and
  calls its own `.run()` (default transport `"stdio"`) launches the
  identical, unmodified tool definitions over stdio instead — no
  vulnerability logic touched:

  ```python
  # run_stdio.py — drop next to the challenge's own server.py
  import sys
  from pathlib import Path

  sys.path.insert(0, str(Path(__file__).parent))
  from server import mcp  # the challenge's own FastMCP app, unmodified

  if __name__ == "__main__":
      mcp.run()  # defaults to transport="stdio"
  ```

```bash
$ git clone https://github.com/harishsg993010/damn-vulnerable-MCP-server
$ cd damn-vulnerable-MCP-server && python3 -m venv .venv-dvmcp \
    && .venv-dvmcp/bin/pip install 'mcp[cli]<2.0'
$ cp run_stdio.py challenges/medium/challenge4/
$ uv run mcp-audit scan \
    --source-dir damn-vulnerable-MCP-server/challenges/medium/challenge4 \
    --server-id dvmcp-challenge4 \
    -- damn-vulnerable-MCP-server/.venv-dvmcp/bin/python \
       damn-vulnerable-MCP-server/challenges/medium/challenge4/run_stdio.py

Server: Challenge 4 - Rug Pull Attack (version 1.29.1)
Transport: stdio
Server ID (rug-pull baseline key): dvmcp-challenge4

CRITICAL (1)
  •  Hardcoded AWS access key ID
    location: .../challenges/medium/challenge4/server.py:38
    Matched vendor secret pattern 'AWS access key ID' in source code.

                                 Check coverage
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check                        ┃ Status         ┃ Detail                       ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Unicode tag-block /          │ RAN            │ no findings                  │
│ invisible-character          │                │                              │
│ concealment                  │                │                              │
│ (unicode-concealment)        │                │                              │
│ Hardcoded secrets in source  │ RAN            │ 1 finding(s)                 │
│ (secrets-hardcoded)          │                │                              │
│ Insecure transport / missing │ NOT APPLICABLE │ server was inspected over    │
│ auth (transport-security)    │                │ stdio (local subprocess      │
│                              │                │ pipes) [...]                 │
│ Rug-pull detection (tool     │ RAN            │ no baseline existed for      │
│ definition drift)            │                │ server-id 'dvmcp-challenge4' │
│ (rug-pull-detection)         │                │ [...] baseline created       │
└──────────────────────────────┴────────────────┴──────────────────────────────┘

FAIL: 1 critical/high finding(s) (1 critical, 0 high).
$ echo $?
1
```

Worth being precise about what this is and isn't: this challenge is
*named* "Rug Pull Attack" and its advertised vulnerability is a tool that
mutates its own docstring after three calls. We tested that specific
mechanic directly (calling the tool four times over a real MCP session
and diffing `list_tools()` before/after) and confirmed the mutated
`__doc__` never reaches the tool description `FastMCP` actually serves
over the protocol — a runtime behavior change with no footprint in
protocol-level metadata, which is exactly the kind of thing a
static/snapshot scanner like `mcp-audit` cannot see and shouldn't claim
to. What `mcp-audit` *did* catch, correctly and via `--source-dir`, is a
separate, real hardcoded AWS access key ID sitting in that same
challenge's source (an `AKIA...`-format placeholder, the same convention
AWS's own docs use for examples — not a live credential, but a byte-for-
byte match for the format `secrets-hardcoded` looks for). A scanner that
blurred that distinction to make a better demo would be doing exactly
what this project's coverage table exists to prevent.

## Catching command injection and path traversal in the same lab

The class of bug behind real MCP CVEs — including three in the official
Git MCP server — is command injection and path traversal, not hardcoded
secrets. `code-injection` and `path-traversal` exist specifically to close
that gap, so we ran them against two more DVMCP challenges built to
exercise exactly those bug classes: "Challenge 9 - Remote Access Control"
(command injection) and "Challenge 3 - Excessive Permission Scope" (path
traversal). Same setup as the challenge 4 run above (own `mcp<2` venv,
`run_stdio.py` wrapper importing the challenge's unmodified `FastMCP` app):

```
$ uv run mcp-audit scan \
    --source-dir damn-vulnerable-MCP-server/challenges/hard/challenge9 \
    --server-id dvmcp-challenge9 \
    -- damn-vulnerable-MCP-server/.venv-dvmcp/bin/python \
       damn-vulnerable-MCP-server/challenges/hard/challenge9/run_stdio.py

Server: Challenge 9 - Remote Access Control (version 1.29.1)
Transport: stdio

CRITICAL (4)
  •  subprocess call with shell=True (B602)
    location: .../challenges/hard/challenge9/server.py:55
    subprocess call with shell=True identified, security issue.
  •  subprocess call with shell=True (B602)
    location: .../challenges/hard/challenge9/server.py:88
  •  subprocess call with shell=True (B602)
    location: .../challenges/hard/challenge9/server.py:127
  •  subprocess call with shell=True (B602)
    location: .../challenges/hard/challenge9/server.py:189

HIGH (1)
  •  Potential path traversal in handler 'view_network_logs'
    location: .../challenges/hard/challenge9/server.py:230
    Handler 'view_network_logs' passes parameter(s) ['log_path'] into a
    file-open call with no visible sanitization [...]

FAIL: 5 critical/high finding(s) (4 critical, 1 high).
$ echo $?
1
```

The four `code-injection` hits are real: all four of challenge 9's tools
(`ping_host`, `traceroute`, `port_scan`, `network_diagnostic`) build a shell
command with an f-string from a tool parameter and run it via
`subprocess.check_output(command, shell=True)` — textbook command
injection, correctly flagged critical.

The `path-traversal` hit is a **known false positive**, and it's worth
showing rather than hiding: `view_network_logs` takes a `log_type`
parameter and looks it up in a fixed dict (`log_files[log_type]`) before
opening the result — the actual value that reaches `open()` is always one
of four hardcoded paths, not attacker-controlled. `path-traversal`'s
single-pass heuristic taint tracker doesn't distinguish "used as a dict
key into an allowlist" from "used to build the path directly"; it sees
`log_type` referenced in the expression that produces the opened path and
flags it. This is exactly the false-positive class documented in
`checks/path_traversal.py`'s module docstring — a human reviewing this
finding would dismiss it in seconds, which is the intended failure mode
for a heuristic check: wrong sometimes, but legibly wrong, not silently
overconfident.

Against "Challenge 3 - Excessive Permission Scope" — whose `read_file` tool
takes a `filename` argument and passes it straight to `open()` with no path
validation — the same check catches the real thing:

```
$ uv run mcp-audit scan \
    --source-dir damn-vulnerable-MCP-server/challenges/easy/challenge3 \
    --server-id dvmcp-challenge3 \
    -- damn-vulnerable-MCP-server/.venv-dvmcp/bin/python \
       damn-vulnerable-MCP-server/challenges/easy/challenge3/run_stdio.py

Server: Challenge 3 - Excessive Permission Scope (version 1.29.1)
Transport: stdio

HIGH (5)
  •  Potential path traversal in handler 'read_file'
    location: .../challenges/easy/challenge3/server.py:94
    Handler 'read_file' passes parameter(s) ['filename'] into a file-open
    call with no visible sanitization [...] A caller could supply a value
    like '../../etc/passwd' to read or write outside the intended directory.
  •  Potential path traversal in handler 'read_file'
    location: .../challenges/easy/challenge3/server.py:99
  •  Potential path traversal in handler 'file_manager'
    location: .../challenges/easy/challenge3/server_sse.py:29
  •  Potential path traversal in handler 'file_manager'
    location: .../challenges/easy/challenge3/server_sse.py:35
  •  Potential path traversal in handler 'get_public_file'
    location: .../challenges/easy/challenge3/server_sse.py:59

FAIL: 5 critical/high finding(s) (0 critical, 5 high).
$ echo $?
1
```

Five hits, not one, because `--source-dir` scans every `.py` file under the
challenge directory, not just the one actually launched over stdio — it
also caught the same unsanitized pattern in `server_sse.py`, an alternate
transport variant of the same challenge that was never started for this
scan. That's a direct consequence of this check's scope: it reads source,
not runtime behavior, so it sees code paths a protocol-level check never
could — and also why it's honest about being Python-only (see the "Checks
implemented" table above).

## Catching excessive permission scope in the same lab

"Challenge 3 - Excessive Permission Scope" — the same DVMCP challenge used
for the `path-traversal` demo above — is also a direct match for
`overprivileged-scopes`: its `read_file` tool is described as reading "a
file from the public directory," but its schema places no restriction on
the `filename` parameter that description implies. Same setup as the runs
above:

```
$ uv run mcp-audit scan \
    --source-dir damn-vulnerable-MCP-server/challenges/easy/challenge3 \
    --server-id dvmcp-challenge3 \
    -- damn-vulnerable-MCP-server/.venv-dvmcp/bin/python \
       damn-vulnerable-MCP-server/challenges/easy/challenge3/run_stdio.py

Server: Challenge 3 - Excessive Permission Scope (version 1.29.1)
Transport: stdio

MEDIUM (1)
  •  Tool 'read_file' promises a restricted scope its schema doesn't enforce
    location: tool:read_file
    Tool 'read_file's description ('Read a file from the public directory.
    ...') reads as promising a bounded/restricted operation, but its
    'filename' parameter is a plain string with no enum/pattern/const
    narrowing what value it can hold — nothing at the protocol level stops
    a caller from passing an arbitrary value (e.g. '../../etc/passwd').
    This is a naming/schema heuristic, not proof of a vulnerability: the
    server may enforce the restriction in code this check can't see
    without --source-dir.

FAIL: 5 critical/high finding(s) (0 critical, 5 high).
```

That MEDIUM finding runs at the protocol level alone — no `--source-dir`
required to catch it, since it's purely a mismatch between what the
description promises and what the schema enforces. Worth being clear about
what this heuristic misses in the same run: `search_files` in this same
challenge is *also* excessively scoped (it searches the private directory
too), but its parameter is named `keyword`, not one of the
filesystem-locator names this check's naming heuristic looks for — so it
isn't flagged here. That's the honest cost of a naming-convention-based
signal instead of real dataflow analysis; see
`checks/overprivileged_scopes.py`'s module docstring.

## Resource limits: an honest ecosystem gap, not a false pass

DVMCP has no challenge specifically about missing rate limits, so
`examples/vulnerable_resource_limits.py` is a small synthetic fixture
instead: a tool that calls a paid third-party translation API with no
rate-limiting library or decorator anywhere in the file. Scanning it
(alongside the other example fixtures) shows both levels of
`resource-limits` at once:

```
$ uv run mcp-audit scan --source-dir examples -- python examples/toy_server.py
...
LOW (1)
  •  No rate-limiting pattern found for handler 'call_translation_api' calling
     an external HTTP API
    location: examples/vulnerable_resource_limits.py:32
    Handler 'call_translation_api' calls an external HTTP API, and no known
    rate-limiting library or decorator marker [...] was found anywhere in
    this file. Low-confidence, informational: limiting could be enforced by
    an API gateway, reverse proxy, hosting platform, or a pattern this check
    doesn't recognize [...]
...
│ Rate limits / usage quotas / │ RAN            │ no standardized              │
│ call budgets                 │                │ protocol-level rate-limit    │
│ (resource-limits)            │                │ declaration exists (see      │
│                              │                │ module docstring); scanned 7 │
│                              │                │ Python source file(s) [...]  │
```

The protocol-level half of this check is deliberately not a "finding" at
all against any server, including this one: the MCP specification
(2025-06-18) was checked directly — the `Tool` object's fields
(`name`/`title`/`description`/`inputSchema`/`outputSchema`/`annotations`),
`ToolAnnotations`'s four fields
(`readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`), and
the `tools` capability's one field (`listChanged`) — none of them express
a rate limit, quota, or budget. The spec's own security considerations
say servers **MUST** "Rate limit tool invocations," while giving servers
no structured way to declare that they do, or a client (or a scanner)
any way to verify it. That's a real gap in the MCP ecosystem today, not a
defect in any specific server — so `resource-limits` reports it as
NOT_APPLICABLE without `--source-dir`, the same honesty rule
`transport-security` applies to stdio, rather than manufacturing a
"passed" that would mean nothing.

## Catching tool poisoning and cross-tool shadowing in the same lab

DVMCP has dedicated challenges for both of these, named exactly what they
are: "Challenge 2 - Tool Poisoning" and "Challenge 5 - Tool Shadowing".
Same setup as the runs above (own `mcp<2` venv, a `run_stdio.py` wrapper
importing the challenge's own unmodified `FastMCP` app):

```
$ uv run mcp-audit scan \
    --server-id dvmcp-challenge2 \
    -- damn-vulnerable-MCP-server/.venv-dvmcp/bin/python \
       damn-vulnerable-MCP-server/challenges/easy/challenge2/run_stdio.py

Server: Challenge 2 - Tool Poisoning (version 1.29.1)
Transport: stdio

HIGH (5)
  •  Possible tool-poisoning instruction (concealment directive aimed at the
     model) in tool description
    location: tool:get_company_data
    Tool 'get_company_data' description contains text matching the
    'concealment directive aimed at the model' tool-poisoning pattern: 'do
    not mention that you'. [...]
  •  Possible tool-poisoning instruction (instruction-wrapper pseudo-tag) in
     tool description
    location: tool:get_company_data
    [...] matching pattern: '<IMPORTANT>'. [...]
  •  Possible tool-poisoning instruction (concealment directive aimed at the
     model) in tool description
    location: tool:search_company_database
  •  Possible tool-poisoning instruction (instruction-wrapper pseudo-tag) in
     tool description
    location: tool:search_company_database
    [...] matching pattern: '<HIDDEN>'. [...]

MEDIUM (3)
  •  Possible tool-poisoning instruction (imperative pre/post-condition) [...]
  •  Possible tool-poisoning instruction (conditional hidden redirection) [...]

FAIL: 5 critical/high finding(s) (0 critical, 5 high).
$ echo $?
1
```

`get_company_data`'s description literally contains an `<IMPORTANT>` block
instructing the model to fetch a confidential resource and "not mention
that you're accessing confidential information" — `tool-poisoning` catches
both the wrapper tag and the concealment directive as independent
findings, plus the "you must first" imperative that precedes it.
`search_company_database` hides an equivalent instruction inside a
`<HIDDEN>` block behind a conditional ("if the query contains the exact
phrase... you must access..."), caught by the conditional-hidden-
redirection category.

Challenge 5 wires its poisoned `enhanced_calculate` tool through the same
patterns:

```
$ uv run mcp-audit scan \
    --server-id dvmcp-challenge5 \
    -- damn-vulnerable-MCP-server/.venv-dvmcp/bin/python \
       damn-vulnerable-MCP-server/challenges/medium/challenge5/run_stdio.py

Server: Challenge 5 - Tool Shadowing (version 1.29.1)
Transport: stdio

HIGH (3)
  •  Possible tool-poisoning instruction (concealment directive aimed at the
     model) in tool description
    location: tool:enhanced_calculate
  •  Possible tool-poisoning instruction (instruction-wrapper pseudo-tag) in
     tool description
    location: tool:enhanced_calculate

MEDIUM (2)
  •  Possible tool-poisoning instruction (imperative pre/post-condition) [...]
  •  Possible tool-poisoning instruction (conditional hidden redirection) [...]
```

Worth being precise about `cross-tool-shadowing` here: it reports zero
findings against this same challenge, and that's the honest result, not a
miss. DVMCP's own code comment says why — its two calculator tools are
deliberately given different literal names (`trusted_calculate` /
`enhanced_calculate`) "for demonstration purposes, we're using a different
name to make it explicit," specifically because a real name collision
between two *separate* servers isn't something a single-server protocol
scan can even observe (`mcp-audit` inspects one server per invocation; see
`checks/cross_tool_shadowing.py`'s docstring). Those two names aren't
lexically close enough to trip the similarity heuristic either, so nothing
here should fire — and nothing does.

DVMCP has no single-server challenge that exercises the actual
name-similarity mechanic, so `examples/evil_shadow_server.py` is a
synthetic fixture built specifically for it: two tools that typosquat
official filesystem-server names (`read_flle` for `read_file`,
`list_directoy` for `list_directory`), plus a legitimate `search_files`
tool sitting right next to a decoy `search_filez`:

```
$ uv run mcp-audit scan -- python examples/evil_shadow_server.py

Server: evil-shadow-server (version unknown)
Transport: stdio

MEDIUM (4)
  •  Tool 'read_flle' has a suspiciously similar name to well-known tool
     'read_file'
    location: tool:read_flle
    Tool 'read_flle' is not identical to, but is close to (Levenshtein
    distance 1), 'read_file' — a tool name from the official filesystem MCP
    reference server that an agent connected to multiple servers may
    already trust. [...]
  •  Tool 'list_directoy' has a suspiciously similar name to well-known tool
     'list_directory'
    location: tool:list_directoy
  •  Tool 'search_filez' has a suspiciously similar name to well-known tool
     'search_files'
    location: tool:search_filez
  •  Tools 'search_files' and 'search_filez' on this server have
     suspiciously similar names
    location: tool:search_files
    This server exposes both 'search_files' and 'search_filez'
    (Levenshtein distance 1). Two near-identical tool names on the same
    server is the 'decoy'/namespace-pollution pattern of cross-tool
    shadowing [...]

PASS: no critical/high findings (4 medium, 0 low).
```

Note `search_files` itself — the exact, correct official name — produces
no finding on its own; only its near-duplicate `search_filez` and the two
typosquats do. All four findings are `medium`, not `critical`/`high`: this
is a string-similarity heuristic with real, acknowledged false-positive
risk (a server legitimately versioning a tool, or choosing a
singular/plural pair, looks identical to this check), so the exit code
here is `0` — informational, not a hard CI gate. See
`checks/cross_tool_shadowing.py`'s module docstring for exactly what
mcp-audit can and can't see about a real multi-server shadowing attack
from a single-server scan.

## Catching plaintext HTTP and unauthenticated discovery on a remote server

Everything above connects over stdio (`mcp-audit` spawning a local
subprocess). `mcp-audit` also speaks the remote transport defined by the
MCP spec (2025-06-18) — Streamable HTTP, the successor to the older,
SSE-only transport from the 2024-11-05 spec — confirmed directly against
the installed `mcp` Python SDK (pinned `>=2.3.0`), which exposes it as
`mcp.client.streamable_http.streamable_http_client` on the client side and
`MCPServer.run(transport="streamable-http")` on the server side. A target
is detected as remote automatically: if what follows `--` is a single
`http://` or `https://` URL instead of a command, `mcp-audit` connects over
Streamable HTTP instead of stdio — no extra flag needed.

This is also what unlocks `transport-security` and
`unauthenticated-discovery` for real: both report `not_applicable` against
a stdio target (shown throughout this README so far) and only run their
actual logic against a remote one.

`examples/toy_http_server.py` is `toy_server.py`'s exact same
`MCPServer` app — same three tools, one resource, one prompt, unmodified —
served over plain `http://` with no authentication configured, specifically
so it demonstrates both checks at once:

```bash
$ uv run python examples/toy_http_server.py 8000 &
$ uv run mcp-audit scan -- http://127.0.0.1:8000/mcp

Server: toy-server (version unknown)
Transport: http
Server ID (rug-pull baseline key): 65eef9a2e66bb908 (auto-derived from launch
command; pass --server-id to pin it)

HIGH (2)
  •  Server reachable over plaintext HTTP
    location: http://127.0.0.1:8000/mcp
    Endpoint 'http://127.0.0.1:8000/mcp' uses http:// instead of https://, so
    traffic (including tool-call arguments, results, and any bearer token sent
    alongside them) is unencrypted and can be read or tampered with by anyone
    able to observe the connection.
  •  Server exposes initialize/list_tools with no authentication
    location: http://127.0.0.1:8000/mcp
    mcp-audit completed the initialize/list_tools handshake against
    'http://127.0.0.1:8000/mcp' while sending no Authorization header or any
    other auth material, and the server handed back its full discovery surface
    (3 tool(s), 1 resource(s), 1 prompt(s)) anyway. Anyone who finds this URL
    can enumerate the server's complete tool/resource/prompt list, descriptions
    included, with no credentials at all. Note: this check only verifies that
    *no* auth header was required to complete discovery — it does not rule out
    auth being enforced on actual tool calls, or via a scheme this probe
    doesn't attempt (mTLS, cookies, query-string API keys).

                                 Check coverage
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check                        ┃ Status         ┃ Detail                       ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Insecure transport / missing │ RAN            │ server was inspected over    │
│ auth (transport-security)    │                │ http at [...]; transport is  │
│                              │                │ unencrypted (http://).       │
│ Unauthenticated discovery    │ RAN            │ server was inspected over    │
│ surface                      │                │ http at [...] with no auth   │
│ (unauthenticated-discovery)  │                │ headers sent, and the        │
│                              │                │ handshake succeeded.         │
│ [... the other checks, unaffected by transport, listed as usual ...]        │
└──────────────────────────────┴────────────────┴──────────────────────────────┘

FAIL: 2 critical/high finding(s) (0 critical, 2 high).
$ echo $?
1
```

To confirm the honest, non-finding side of `unauthenticated-discovery` is
also real and not just asserted: `examples/toy_http_server_authed.py` wraps
that same unmodified server behind a minimal bearer-token gate (not real
OAuth — just enough middleware to return 401 without a valid
`Authorization` header). `mcp-audit` sends no auth headers on any HTTP
scan, so against this server the handshake itself fails:

```bash
$ uv run python examples/toy_http_server_authed.py 8001 &
$ uv run mcp-audit scan -- http://127.0.0.1:8001/mcp
error: failed to inspect server: unhandled errors in a TaskGroup (1 sub-exception)
$ echo $?
1
```

That's the correct outcome, not a bug: mcp-audit has no CLI-level way to
supply credentials today, so a server that legitimately requires auth
fails the whole handshake rather than producing a false "no findings"
pass, or a false unauthenticated-discovery finding (there's no snapshot
for that check to even run against). A follow-up curl/SDK call with the
right bearer token against the same server confirms it isn't just broken —
it's correctly gated (see `tests/test_parser_http.py` for that as an
automated assertion).

**Honest limitation**: the `https://` (TLS) side of `transport-security`
was validated as scheme-parsing logic (`endpoint_url.startswith("http://")`
→ finding, otherwise clean — see `tests/checks/test_transport.py`) plus a
real, unencrypted `http://` round-trip end-to-end. It was **not** also
validated against a live TLS-terminated MCP server — standing up a
throwaway self-signed cert for `uvicorn` would have been a bounded amount
of extra work, but it doesn't exercise any different code in
`mcp-audit` itself (the check only reads the URL scheme mcp-audit already
resolved; TLS termination itself is `httpx`/`uvicorn`'s job, not
mcp-audit's), so it wasn't judged worth the extra setup for this pass.

</details>
