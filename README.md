![fastapi-mcp-doctor: your Depends() auth does not protect your MCP tools](assets/hero.svg)

![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Agent skill](https://img.shields.io/badge/agent-skill-6644c1)
![Python](https://img.shields.io/badge/python-3776AB?logo=python&logoColor=white)
![Python >=3.10](https://img.shields.io/badge/python-%3E%3D3.10-blue)
![Tests: 14 passing](https://img.shields.io/badge/tests-14%20passing-brightgreen)
[![Share on X](https://img.shields.io/badge/share-on%20X-000000?logo=x)](https://x.com/intent/post?text=fastapi-mcp-doctor%3A%20your%20Depends%28%29%20auth%20does%20not%20protect%20your%20MCP%20tools&url=https://github.com/Atlas-AT/fastapi-mcp-doctor)

# fastapi-mcp-doctor

**Your `Depends()` auth does not protect your MCP tools.**
fastapi-mcp-doctor scans a FastAPI codebase for MCP auth gaps and probes
the live server with no credentials to prove whether the tools are open:
RED or GREEN, with evidence and exit codes for CI.

FastAPI 0.169 shipped native MCP support through `app.mcp()`, built on
FastMCP. The trap: route auth wired through FastAPI `Depends()` does not
run for MCP tools. We verified it live on fastapi 0.169.1, 0.170.1 and
0.170.6: REST without a key returns 401, an unauthenticated MCP
`tools/call` on the same app returns 200 with the data. HTTP middleware
does run for `/mcp`, and `app.mcp(auth=...)` fails closed. Two more
migration traps: a `Depends()` parameter inside an `@mcp.tool` crashes
registration with TypeError, and a `Header()` parameter on a tool is
silently exposed in the tool schema as a caller-supplied argument, so
`x_api_key` becomes whatever the caller claims it is.

If you are migrating off the unmaintained `fastapi_mcp` package (last
release v0.4.0, July 2025, breaks on mcp 2.x without an `mcp<2` pin),
this matters twice: that package did carry your `Depends()` auth to
tools. The native replacement does not.

## Quickstart

Requires Python 3.10+. No dependencies.

```
git clone https://github.com/Atlas-AT/fastapi-mcp-doctor.git
cd fastapi-mcp-doctor
PYTHONPATH=src python3 -m fastapi_mcp_doctor scan fixtures/vulnerable.py
```

Expected: verdict RED, rule FMD001, exit code 2. Then scan your own app:

```
PYTHONPATH=src python3 -m fastapi_mcp_doctor scan /path/to/your/app
PYTHONPATH=src python3 -m fastapi_mcp_doctor scan /path/to/your/app --json
```

Or install it: `pip install .` gives you the `fastapi-mcp-doctor` command.

## Probe: prove it live

Scan is static. Probe is proof. It sends an unauthenticated MCP
`initialize`, `tools/list`, and optionally one `tools/call`, and reports
RED if any of them succeed with no credentials, GREEN if the server
answers 401 or 403.

```
fastapi-mcp-doctor probe http://127.0.0.1:8000/mcp
fastapi-mcp-doctor probe http://127.0.0.1:8000/mcp --tool get_stock --args '{"item": "widget"}'
```

**Only probe servers you own or are authorized to test.** The probe sends
no credentials and calls at most the one tool you name, but an
unauthenticated tool call against someone else's server is still their
server. Pick a read-only tool for `--tool`.

Exit codes for both commands: 0 GREEN, 1 WARN, 2 RED, 3 probe could not
reach the server. That drops straight into CI or a deploy gate.

## How it works

![Scan, probe, verdict](assets/how-it-works.svg)

1. **Scan.** Zero-dependency AST scan of a file or directory tree
   (skips venv, .git, node_modules, caches; `--exclude <regex>` for the
   rest). Middleware and `Depends()` wiring in sibling modules counts,
   so a split app does not false-positive per file.
2. **Probe.** Stdlib-only MCP client: handles `mcp-session-id` and both
   JSON and SSE (`text/event-stream`) responses.
3. **Verdict.** Findings carry rule ids, file and line, and a fix hint.
   RED from probe means unauthenticated access was proven, not inferred.

## Checks

| Rule | Level | What it catches |
|---|---|---|
| FMD001 | RED | `app.mcp()` with no `auth=`, no middleware, `Depends()` route auth present. Tools are open. |
| FMD002 | WARN | `app.mcp()` with no `auth=` and no route auth found. Open if reachable beyond localhost. |
| FMD003 | GREEN | `auth=` set on `app.mcp()` or `FastMCP.from_fastapi/from_openapi`. Confirm with probe. |
| FMD004 | GREEN | No `auth=`, but HTTP middleware present. Middleware runs for `/mcp`. Confirm it rejects, then probe. |
| FMD005 | RED | `Depends()` parameter inside an `@mcp.tool`. FastMCP raises TypeError at registration; startup crash. |
| FMD006 | RED | `Header()`/`Query()`/`Cookie()`/`Path()`/`Body()`/`Form()`/`File()` parameter on a tool. Exposed as a caller-supplied argument; auth-looking names are silent identity spoofing. |
| FMD007 | RED/WARN | `FastMCP.from_fastapi()` or `from_openapi()` with no `auth=`. RED when `Depends()` route auth is present. |
| FMD008 | WARN | Legacy `fastapi_mcp` / `FastApiMCP` usage. Unmaintained, needs `mcp<2` pin, migrate and re-check auth. |

## Sample verdict

![Verdict RED: REST 401, unauthenticated tool call 200](assets/receipt.svg)

Real output captured 2026-12-30 against a local demo app on fastapi
0.170.6, plus the same tool behind `app.mcp(auth=...)` returning GREEN:
[examples/example-output.md](examples/example-output.md)

```
Verdict: RED  http://127.0.0.1:8791/mcp
  initialize (no credentials): HTTP 200
  tools/list (no credentials): HTTP 200  tools: get_stock
  tools/call get_stock (no credentials): HTTP 200
unauthenticated access proven: tools/call get_stock succeeded with no credentials
```

Fixtures for every rule live in `fixtures/`: vulnerable, secured,
middleware, depends_tool, header_tool, legacy, from_fastapi, open_no_auth.

## The fix, in one line each

- Open tools: pass a FastMCP auth provider, `app.mcp(auth=...)`, or add
  HTTP middleware that rejects unauthenticated `/mcp` requests.
- `Depends()` in a tool: use FastMCP's `Depends` from
  `fastmcp.dependencies`, or read identity from the MCP auth context.
- `Header()` in a tool: delete the parameter. Identity comes from the
  auth context, never from tool input.

## Limits

Honest limits, v0.1.0:

- **Static scan has blind spots.** Auth wired dynamically, in a module
  outside the scanned tree, or in a reverse proxy in front of the app
  is invisible to scan. GREEN from scan is a hypothesis; probe is the
  test.
- **Probe proves one thing:** whether unauthenticated MCP access works
  from where you run it. It does not test authorization between users,
  scopes, or whether authenticated callers see only their own data.
- **Middleware GREEN is not proof** the middleware checks credentials;
  it only notes middleware runs for `/mcp`. Probe settles it.
- Rules are evidence-based against fastapi 0.169.1 to 0.170.6 and
  fastmcp-slim 4.2.12. Other versions may behave differently; the probe
  result on your stack wins over any rule here.

## Development

```
python3 -m unittest discover -s tests -v   # 14 tests
PYTHONPATH=src python3 -m fastapi_mcp_doctor scan fixtures/vulnerable.py   # RED, exit 2
PYTHONPATH=src python3 -m fastapi_mcp_doctor scan fixtures/secured.py      # GREEN, exit 0
```

Zero dependencies by design. A security tool you cannot read in an
afternoon is just another thing you are trusting blindly.

## License

MIT © 2026 Atlas
