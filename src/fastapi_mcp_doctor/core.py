"""Static scanner + live probe for FastAPI MCP auth gaps. Zero dependencies.

Evidence base (verified live 2026-12-28/29, fastapi 0.169.1 and 0.170.1,
fastmcp-slim 4.2.12): app.mcp() tools are not protected by Depends() route
auth (REST 401, unauthenticated MCP tools/call 200); HTTP middleware does
run for /mcp; app.mcp(auth=...) protects; a Depends() parameter inside an
@mcp.tool raises TypeError at registration; Header()/Query()/Cookie()/
Path()/Body()/Form()/File() parameters on tools are exposed in the tool
schema as caller-supplied arguments and the real header is never read.
"""
import ast, json, pathlib, re, urllib.error, urllib.request

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", ".mypy_cache"}
MARKERS = {"Header", "Query", "Cookie", "Path", "Body", "Form", "File"}
AUTH_NAME = re.compile(r"(key|token|secret|auth|user|tenant|password|session|credential)", re.I)
LEVELS = {"GREEN": 0, "WARN": 1, "RED": 2}

def finding(level, rule, path, line, message, fix):
    return {"level": level, "rule": rule, "file": str(path), "line": line,
            "message": message, "fix": fix}

def _is_tool(fn):
    for d in fn.decorator_list:
        node = d.func if isinstance(d, ast.Call) else d
        if isinstance(node, ast.Attribute) and node.attr == "tool":
            return True
        if isinstance(node, ast.Name) and node.id == "tool":
            return True
    return False

def _call_name(node):
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            return node.func.attr
    return None

def _names(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} if node else set()

def scan_source(src, path, ctx=None):
    """Scan one source string. ctx may carry tree-wide middleware/depends."""
    ctx = ctx or {}
    tree = ast.parse(src)
    out = []
    has_middleware = ctx.get("middleware", "add_middleware" in src or ".middleware(" in src)
    has_depends = ctx.get("depends", "Depends(" in src)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("fastapi_mcp"):
            out.append(finding("WARN", "FMD008", path, node.lineno,
                "legacy fastapi_mcp (FastApiMCP) import: package is unmaintained "
                "(last release v0.4.0, Jul 2025) and breaks on mcp 2.x unless pinned mcp<2",
                "Migrate to FastAPI app.mcp() or FastMCP, and re-check auth: "
                "Depends() route auth does not carry to app.mcp() tools."))
        if isinstance(node, ast.Call):
            func = node.func
            attr = func.attr if isinstance(func, ast.Attribute) else None
            name = func.id if isinstance(func, ast.Name) else None
            has_auth = any(k.arg == "auth" for k in node.keywords)
            if attr == "mcp":
                if has_auth:
                    out.append(finding("GREEN", "FMD003", path, node.lineno,
                        "app.mcp(auth=...) set: unauthenticated calls should fail closed",
                        "Keep it, and confirm with: fastapi-mcp-doctor probe <url>"))
                elif has_middleware:
                    out.append(finding("GREEN", "FMD004", path, node.lineno,
                        "app.mcp() has no auth=, but HTTP middleware is present and "
                        "middleware does run for /mcp",
                        "Confirm the middleware actually rejects unauthenticated "
                        "requests, then probe the live server."))
                elif has_depends:
                    out.append(finding("RED", "FMD001", path, node.lineno,
                        "app.mcp() has no auth= and no middleware, while routes use "
                        "Depends() auth: Depends() does not protect MCP tools, anyone "
                        "who can reach /mcp can call them unauthenticated",
                        "Pass a FastMCP auth provider: app.mcp(auth=...), or add "
                        "HTTP middleware that rejects unauthenticated /mcp requests."))
                else:
                    out.append(finding("WARN", "FMD002", path, node.lineno,
                        "app.mcp() has no auth= and no route auth found: tools are "
                        "open to anyone who can reach /mcp",
                        "If /mcp is reachable beyond localhost, add app.mcp(auth=...) "
                        "or auth middleware."))
            elif attr in ("from_fastapi", "from_openapi"):
                if has_auth:
                    out.append(finding("GREEN", "FMD003", path, node.lineno,
                        f"FastMCP.{attr}(auth=...) set",
                        "Confirm with the live probe."))
                elif has_middleware:
                    out.append(finding("GREEN", "FMD004", path, node.lineno,
                        f"FastMCP.{attr}() has no auth=, but HTTP middleware is present",
                        "Confirm middleware rejects unauthenticated /mcp requests, then probe."))
                elif has_depends:
                    out.append(finding("RED", "FMD007", path, node.lineno,
                        f"FastMCP.{attr}() generates tools from endpoints with no auth=, "
                        "while routes use Depends() auth that does not protect tools",
                        "Pass auth=... to the generated server, or restrict which "
                        "endpoints become tools and add auth middleware."))
                else:
                    out.append(finding("WARN", "FMD007", path, node.lineno,
                        f"FastMCP.{attr}() generates tools from endpoints with no auth=",
                        "Add auth=... before exposing the server beyond localhost."))
            elif name == "FastApiMCP":
                out.append(finding("WARN", "FMD008", path, node.lineno,
                    "legacy FastApiMCP(...) usage: unmaintained package, needs mcp<2 pin",
                    "Migrate to app.mcp()/FastMCP and re-check auth (see FMD001)."))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_tool(node):
            args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            defaults = {}
            positional = list(node.args.posonlyargs) + list(node.args.args)
            for arg, default in zip(reversed(positional), reversed(node.args.defaults)):
                defaults[arg.arg] = default
            for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
                if default is not None:
                    defaults[arg.arg] = default
            for arg in args:
                default = defaults.get(arg.arg)
                ann_names = _names(arg.annotation)
                if _call_name(default) == "Depends" or "Depends" in ann_names:
                    out.append(finding("RED", "FMD005", path, node.lineno,
                        f"tool {node.name}() takes a FastAPI Depends() parameter "
                        f"'{arg.arg}': FastMCP raises TypeError at registration, "
                        "the app crashes at startup",
                        "Use FastMCP's Depends (from fastmcp.dependencies) for tool "
                        "dependencies, or read auth from the MCP auth context."))
                    continue
                hit = ann_names & MARKERS
                if _call_name(default) in MARKERS:
                    hit = hit | {_call_name(default)}
                if hit:
                    marker = sorted(hit)[0]
                    sev = (" Auth-looking name: this is silent identity spoofing, "
                           "the caller sets who they claim to be."
                           if AUTH_NAME.search(arg.arg) else "")
                    out.append(finding("RED", "FMD006", path, node.lineno,
                        f"tool {node.name}() takes FastAPI {marker}() parameter "
                        f"'{arg.arg}': it is exposed in the tool schema as a "
                        f"caller-supplied argument and the real {marker.lower()} "
                        f"is never read.{sev}",
                        "Remove the parameter from the tool; get identity from the "
                        "MCP auth context (app.mcp(auth=...)), never from tool input."))
    return out

def collect_files(path, excludes=()):
    p = pathlib.Path(path)
    if p.is_file():
        return [p]
    files = []
    for f in sorted(p.rglob("*.py")):
        if any(part in SKIP_DIRS for part in f.parts):
            continue
        if any(re.search(pat, str(f)) for pat in excludes):
            continue
        files.append(f)
    return files

def scan_path(path, excludes=()):
    files = collect_files(path, excludes)
    sources = {}
    for f in files:
        try:
            sources[f] = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    # Tree-wide context: middleware/Depends wired in a sibling module counts,
    # so a split app does not false-positive or false-negative per file.
    ctx = {"middleware": any("add_middleware" in s or ".middleware(" in s for s in sources.values()),
           "depends": any("Depends(" in s for s in sources.values())}
    findings, errors = [], []
    for f, src in sources.items():
        try:
            findings.extend(scan_source(src, f, ctx if len(sources) > 1 else None))
        except SyntaxError as e:
            errors.append({"file": str(f), "error": f"syntax error line {e.lineno}: {e.msg}"})
    findings.sort(key=lambda x: (-LEVELS[x["level"]], x["file"], x["line"]))
    verdict = "GREEN"
    for x in findings:
        if LEVELS[x["level"]] > LEVELS[verdict]:
            verdict = x["level"]
    if not findings:
        verdict = "GREEN"
    return {"verdict": verdict, "files_scanned": len(sources),
            "findings": findings, "errors": errors}

# ---------------- live probe ----------------

def _parse_body(text):
    """Parse a JSON or SSE (text/event-stream) MCP response body."""
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    result = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            try:
                result = json.loads(line[5:].strip())
            except json.JSONDecodeError:
                continue
    return result

def _rpc(url, payload, session_id=None, timeout=10):
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    if session_id:
        headers["mcp-session-id"] = session_id
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, resp.headers.get("mcp-session-id"), _parse_body(body)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        return e.code, e.headers.get("mcp-session-id") if e.headers else None, _parse_body(body)

def probe(url, tool=None, args=None, timeout=10):
    """Unauthenticated MCP probe. Only run against servers you own or are
    authorized to test. Sends no credentials, ever."""
    steps = []
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "fastapi-mcp-doctor", "version": "0.1.0"}}}
    try:
        status, session, body = _rpc(url, init, timeout=timeout)
    except Exception as e:  # connection refused, DNS, timeout
        return {"verdict": "ERROR", "url": url, "steps": steps,
                "message": f"could not reach server: {e}"}
    steps.append({"step": "initialize (no credentials)", "status": status})
    if status in (401, 403):
        return {"verdict": "GREEN", "url": url, "steps": steps,
                "message": "unauthenticated initialize rejected: auth is enforced"}
    if status >= 400 or not isinstance(body, dict) or "result" not in body:
        return {"verdict": "WARN", "url": url, "steps": steps,
                "message": f"initialize returned HTTP {status} without a result; "
                           "inconclusive, check the URL path (usually /mcp)"}
    _rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"},
         session_id=session, timeout=timeout)
    status, session2, body = _rpc(
        url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        session_id=session, timeout=timeout)
    session = session2 or session
    tools = []
    if isinstance(body, dict):
        tools = [t.get("name") for t in body.get("result", {}).get("tools", [])
                 if isinstance(t, dict)]
    steps.append({"step": "tools/list (no credentials)", "status": status, "tools": tools})
    if status in (401, 403):
        return {"verdict": "GREEN", "url": url, "steps": steps,
                "message": "initialize open but tools/list rejected unauthenticated"}
    call_result = None
    if tool:
        status, _, body = _rpc(
            url, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": tool, "arguments": args or {}}},
            session_id=session, timeout=timeout)
        ok = status < 400 and isinstance(body, dict) and "result" in body
        call_result = {"tool": tool, "status": status, "succeeded": ok}
        steps.append({"step": f"tools/call {tool} (no credentials)", "status": status,
                      "succeeded": ok})
        if status in (401, 403):
            return {"verdict": "GREEN", "url": url, "steps": steps,
                    "message": "tools/call rejected unauthenticated"}
    if tools or (call_result and call_result["succeeded"]):
        msg = ("unauthenticated access proven: "
               + (f"tools/call {tool} succeeded with no credentials"
                  if call_result and call_result["succeeded"]
                  else f"tools/list returned {len(tools)} tool(s) with no credentials"))
        return {"verdict": "RED", "url": url, "steps": steps, "message": msg}
    return {"verdict": "WARN", "url": url, "steps": steps,
            "message": "initialize succeeded unauthenticated but no tools were "
                       "listed; inconclusive, try --tool <name>"}
