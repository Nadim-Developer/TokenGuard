# LangGraph-Style Stateful Agent Template (Zero Paid Keys)

Runs a graph-like 3-node loop (`plan` -> `tool_exec` -> `summarize`) cleanly through TokenGuard (`http://127.0.0.1:8080/v1`) using `tg-mock`.

```bash
python -m tokenguard dev
python examples/langgraph/agent.py
```
