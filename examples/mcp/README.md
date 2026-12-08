# Starter MCP Server & Governance Example

Demonstrates:
1. Running a local MCP JSON-RPC 2.0 server (`starter_mcp_server.py`) via `--stdio` or `--http`.
2. Registering the MCP server in TokenGuard and discovering its tools (`read_inventory`, `delete_artifact`).
3. Calling safe tools (`read_inventory`) and seeing dangerous tools (`delete_artifact`) gated via Tool Permissions & HITL approval.

```bash
python examples/mcp/starter_mcp_server.py --stdio
```
