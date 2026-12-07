# Success Metrics & Product Telemetry Philosophy

**Privacy Rule:** TokenGuard sends **zero automatic phone-home telemetry**. Metrics below measure self-hosted or opted-in project outcomes rather than secret background tracking.

| North-Star Metric | Definition | Target Signal |
| --- | --- | --- |
| **Time to First Traced Request (TTFTR)** | Elapsed time from running `tokenguard init` to receiving a traced `200 OK` `/v1/chat/completions` response using Mock provider | **< 2 minutes** (<= 5 min ceiling) |
| **% of Proxied Requests Traced** | Fraction of gateway `/v1/*` requests producing complete correlated trace & span records with cost/token accounting | **100%** (including cancelled streams) |
| **Replay Determinism Rate** | % of recorded requests replayed against `mock` provider matching expected fixture/assertions reproducibly | **100%** |
| **CI Evaluation Runs** | Count / adoption of `tokenguard eval` runs in repository and downstream project CI pipelines | Increasing weekly usage across releases |
| **Governance Interception Accuracy** | True-positive rate for hard budget caps, loop breakers, dangerous-tool HITL pauses, and zero false bypasses in regression suites | **0 critical bypasses** |
| **Weekly Active Projects & Template Adoption** | Active repositories/workspaces initialized via `tokenguard init` or `tokenguard project import` and working starter templates | >= 3 validated templates + >= 1 MCP starter |
| **Ecosystem Contributions** | Community PRs adding provider plugins, MCP integrations, templates, and accepted RFCs | Clear contributor funnel & clean CI green rate |
