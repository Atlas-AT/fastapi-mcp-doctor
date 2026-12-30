# Example output, captured 2026-12-30

Real local run: fastapi 0.170.6, fastmcp-slim 4.2.12, mcp 2.4.1, Python 3.12.
Demo app: global Depends() key auth on routes, mcp = app.mcp() with no auth=.
REST GET /stock without key returned 401.

## scan fixtures/vulnerable.py
```
Verdict: RED  (1 file(s) scanned)
RED   [FMD001] fixtures/vulnerable.py:6
      app.mcp() has no auth= and no middleware, while routes use Depends() auth: Depends() does not protect MCP tools, anyone who can reach /mcp can call them unauthenticated
      fix: Pass a FastMCP auth provider: app.mcp(auth=...), or add HTTP middleware that rejects unauthenticated /mcp requests.
exit code: 2
```

## scan fixtures/header_tool.py
```
Verdict: RED  (1 file(s) scanned)
RED   [FMD006] fixtures/header_tool.py:8
      tool whoami() takes FastAPI Header() parameter 'x_api_key': it is exposed in the tool schema as a caller-supplied argument and the real header is never read. Auth-looking name: this is silent identity spoofing, the caller sets who they claim to be.
      fix: Remove the parameter from the tool; get identity from the MCP auth context (app.mcp(auth=...)), never from tool input.
GREEN [FMD003] fixtures/header_tool.py:5
      app.mcp(auth=...) set: unauthenticated calls should fail closed
      fix: Keep it, and confirm with: fastapi-mcp-doctor probe <url>
exit code: 2
```

## probe http://127.0.0.1:8791/mcp --tool get_stock (vulnerable demo)
```
Probing with no credentials. Only probe servers you own or are authorized to test.
Verdict: RED  http://127.0.0.1:8791/mcp
  initialize (no credentials): HTTP 200
  tools/list (no credentials): HTTP 200  tools: get_stock
  tools/call get_stock (no credentials): HTTP 200
unauthenticated access proven: tools/call get_stock succeeded with no credentials
exit code: 2
```

## probe http://127.0.0.1:8792/mcp (same tool, app.mcp(auth=...))
```
Probing with no credentials. Only probe servers you own or are authorized to test.
Verdict: GREEN  http://127.0.0.1:8792/mcp
  initialize (no credentials): HTTP 401
unauthenticated initialize rejected: auth is enforced
exit code: 0
```
