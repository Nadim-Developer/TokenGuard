# Multi-Agent Researcher -> Reviewer Template (CrewAI / AutoGen Pattern)

Runs a sequential two-agent handoff (`researcher` -> `reviewer`) through TokenGuard with separate `x-agent-tag` identities for correlated trace & budget attribution.

```bash
python -m tokenguard dev
python examples/crewai-or-autogen/crew_workflow.py
```
