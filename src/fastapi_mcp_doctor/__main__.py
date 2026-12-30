"""CLI: fastapi-mcp-doctor scan <path> | probe <url>"""
import argparse, json, sys
from .core import LEVELS, probe, scan_path

def _print_scan(result):
    print(f"Verdict: {result['verdict']}  ({result['files_scanned']} file(s) scanned)")
    for f in result["findings"]:
        print(f"{f['level']:5} [{f['rule']}] {f['file']}:{f['line']}")
        print(f"      {f['message']}")
        print(f"      fix: {f['fix']}")
    for e in result["errors"]:
        print(f"WARN  {e['file']}: {e['error']}")
    if not result["findings"]:
        print("No MCP auth patterns found.")

def _print_probe(result):
    print("Probing with no credentials. Only probe servers you own or are "
          "authorized to test.")
    print(f"Verdict: {result['verdict']}  {result['url']}")
    for s in result["steps"]:
        extra = ""
        if s.get("tools"):
            extra = f"  tools: {', '.join(t for t in s['tools'] if t)}"
        print(f"  {s['step']}: HTTP {s['status']}{extra}")
    print(result["message"])

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="fastapi-mcp-doctor",
        description="Scan and probe FastAPI MCP servers for auth gaps: "
                    "Depends() route auth does not protect app.mcp() tools.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_scan = sub.add_parser("scan", help="static AST scan of a file or directory")
    p_scan.add_argument("path")
    p_scan.add_argument("--json", action="store_true")
    p_scan.add_argument("--exclude", action="append", default=[],
                        help="regex for paths to skip (repeatable)")
    p_probe = sub.add_parser("probe", help="live unauthenticated probe of an MCP URL")
    p_probe.add_argument("url", help="MCP endpoint URL, usually ending in /mcp")
    p_probe.add_argument("--tool", help="also call this tool with no credentials")
    p_probe.add_argument("--args", default="{}", help="JSON arguments for --tool")
    p_probe.add_argument("--timeout", type=float, default=10)
    p_probe.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.cmd == "scan":
        result = scan_path(args.path, excludes=args.exclude)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_scan(result)
        return LEVELS[result["verdict"]]
    try:
        tool_args = json.loads(args.args)
    except json.JSONDecodeError as e:
        print(f"--args is not valid JSON: {e}", file=sys.stderr)
        return 3
    result = probe(args.url, tool=args.tool, args=tool_args, timeout=args.timeout)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_probe(result)
    return {"GREEN": 0, "WARN": 1, "RED": 2, "ERROR": 3}[result["verdict"]]

if __name__ == "__main__":
    sys.exit(main())
