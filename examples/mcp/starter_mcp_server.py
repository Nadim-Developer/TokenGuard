"""Minimal dependency-free starter MCP JSON-RPC 2.0 server supporting stdio and HTTP."""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

TOOLS = [
    {
        "name": "read_inventory",
        "description": "Read read-only inventory count for an item",
        "inputSchema": {"type": "object", "properties": {"item": {"type": "string"}}},
    },
    {
        "name": "delete_artifact",
        "description": "Dangerous tool: permanently deletes an artifact",
        "inputSchema": {"type": "object", "properties": {"artifact_id": {"type": "string"}}},
    },
]


def handle_jsonrpc(req: dict[str, Any]) -> dict[str, Any]:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "starter-mcp", "version": "1.0.0"}},
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "read_inventory":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"inventory({args.get('item', 'all')}): 42"}]},
            }
        if name == "delete_artifact":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"deleted:{args.get('artifact_id', 'none')}"}],
                    "ok": True,
                },
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool {name}"}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported method {method}"}}


def serve_stdio() -> None:
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        resp = handle_jsonrpc(json.loads(text))
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


class _MCPHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(length).decode("utf-8"))
        out = json.dumps(handle_jsonrpc(req)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, format: str, *args: Any) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdio", action="store_true")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8098)
    ns = parser.parse_args()
    if ns.stdio:
        serve_stdio()
    else:
        HTTPServer((ns.host, ns.port), _MCPHandler).serve_forever()


if __name__ == "__main__":
    main()
