---
name: fastapi-mcp-doctor
description: Check a FastAPI app that exposes MCP tools for auth gaps. Use when the user adds app.mcp(), FastMCP.from_fastapi, or migrates off fastapi_mcp, or asks whether their MCP tools are protected.
---

# fastapi-mcp-doctor

1. Run `fastapi-mcp-doctor scan <path>` (or `PYTHONPATH=src python3 -m fastapi_mcp_doctor scan <path>` from this repo).
2. Quote findings verbatim with rule ids. RED means fix before exposing /mcp beyond localhost.
3. To prove it live, run `fastapi-mcp-doctor probe <url>` only against a server the user owns or is authorized to test. Never probe third-party servers.
4. GREEN from scan is not proof: middleware and cross-module wiring need the probe to confirm.
