import json, pathlib, sys, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from fastapi_mcp_doctor.core import probe, scan_path, scan_source
from fastapi_mcp_doctor.__main__ import main

FIX = pathlib.Path(__file__).resolve().parents[1] / "fixtures"

def rules(name):
    r = scan_path(FIX / name)
    return r["verdict"], {f["rule"] for f in r["findings"]}

class ScanTests(unittest.TestCase):
    def test_vulnerable_red(self):
        v, r = rules("vulnerable.py"); self.assertEqual(v, "RED"); self.assertIn("FMD001", r)
    def test_secured_green(self):
        v, r = rules("secured.py"); self.assertEqual(v, "GREEN"); self.assertIn("FMD003", r)
    def test_middleware_green(self):
        v, r = rules("middleware.py"); self.assertEqual(v, "GREEN"); self.assertIn("FMD004", r)
    def test_depends_tool_red(self):
        v, r = rules("depends_tool.py"); self.assertEqual(v, "RED"); self.assertIn("FMD005", r)
    def test_header_tool_red_spoofing(self):
        r = scan_path(FIX / "header_tool.py")
        self.assertEqual(r["verdict"], "RED")
        f = [x for x in r["findings"] if x["rule"] == "FMD006"][0]
        self.assertIn("identity spoofing", f["message"])
    def test_legacy_warn(self):
        v, r = rules("legacy.py"); self.assertEqual(v, "WARN"); self.assertIn("FMD008", r)
    def test_from_fastapi_red_with_depends(self):
        v, r = rules("from_fastapi.py"); self.assertEqual(v, "RED"); self.assertIn("FMD007", r)
    def test_open_no_auth_warn(self):
        v, r = rules("open_no_auth.py"); self.assertEqual(v, "WARN"); self.assertIn("FMD002", r)
    def test_query_param_tool_red(self):
        src = "mcp=app.mcp(auth=x)\n@mcp.tool\ndef f(q: str = Query(...)): pass\n"
        out = scan_source(src, "x.py")
        self.assertTrue(any(f["rule"] == "FMD006" for f in out))
    def test_cli_exit_codes(self):
        self.assertEqual(main(["scan", str(FIX / "vulnerable.py")]), 2)
        self.assertEqual(main(["scan", str(FIX / "legacy.py")]), 1)
        self.assertEqual(main(["scan", str(FIX / "secured.py")]), 0)

class Stub(BaseHTTPRequestHandler):
    mode = "open"  # or "locked"
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.mode == "locked":
            self.send_response(401); self.end_headers(); self.wfile.write(b"{}"); return
        method = body.get("method")
        if method == "initialize":
            payload = {"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-03-26"}}
            data = f"event: message\ndata: {json.dumps(payload)}\n\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("mcp-session-id", "test-session")
            self.end_headers(); self.wfile.write(data); return
        if method == "notifications/initialized":
            self.send_response(202); self.end_headers(); return
        if method == "tools/list":
            payload = {"jsonrpc": "2.0", "id": body["id"],
                       "result": {"tools": [{"name": "get_stock"}]}}
        elif method == "tools/call":
            payload = {"jsonrpc": "2.0", "id": body["id"],
                       "result": {"content": [{"type": "text", "text": "5"}]}}
        else:
            payload = {"jsonrpc": "2.0", "id": body.get("id"), "result": {}}
        data = json.dumps(payload).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(data)

class ProbeTests(unittest.TestCase):
    def serve(self, mode):
        Stub.mode = mode
        srv = HTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}/mcp"
    def test_probe_open_red_sse(self):
        r = probe(self.serve("open"))
        self.assertEqual(r["verdict"], "RED")
        self.assertIn("get_stock", r["steps"][1]["tools"])
    def test_probe_open_tool_call_red(self):
        r = probe(self.serve("open"), tool="get_stock", args={"item": "x"})
        self.assertEqual(r["verdict"], "RED")
        self.assertIn("tools/call get_stock succeeded", r["message"])
    def test_probe_locked_green(self):
        r = probe(self.serve("locked"))
        self.assertEqual(r["verdict"], "GREEN")
    def test_probe_unreachable_error(self):
        r = probe("http://127.0.0.1:1/mcp", timeout=2)
        self.assertEqual(r["verdict"], "ERROR")

if __name__ == "__main__":
    unittest.main()
