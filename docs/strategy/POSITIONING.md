# Positioning & Brand Strategy

## 1. Recommended Positioning

**Primary Positioning Statement:**

> **TokenGuard is the open-source, local-first control plane for AI agents — uniting an OpenAI-compatible gateway, trace inspector, deterministic replay/eval harness, budget & tool governance, and MCP registry in one installable tool.**

**Five-Second Pitch:**
*"Run your AI agents against any model — or an offline deterministic mock — while automatically tracking tokens, enforcing budgets, guarding dangerous tools, replaying traces, and running evals locally."*

---

## 2. Competitive Comparison (Fact-Based, Observable Feature Scope)

| Capability | TokenGuard (`local-first`) | LiteLLM | Portkey / Helicone / Langfuse | Open WebUI | Standalone MCP Gateways |
| --- | --- | --- | --- | --- | --- |
| OpenAI-compatible multi-provider proxy | Yes | Yes | Yes (Gateway tools) / Partial (Obs) | UI-first | No |
| Local encrypted `SecretVault` on disk (BYOK) | Yes (Fernet + atomic) | Config/DB/env | Cloud / Self-host DB | Self-host DB | Varies |
| Built-in deterministic mock provider & trace replay | Roadmap P1/P2 | Mock helpers only | Partial dataset replay | No | No |
| Inline loop, volume & USD quota breaker | Yes | Budget limits | Rate/cost guards | Basic | Tool limits |
| Human-in-the-loop async request pause/resume | Yes | No | Limited webhooks | No | Prompt-based |
| Local CLI eval runner (`tokenguard eval`) | Roadmap P2 | No | Langfuse/PromptLayer evals (cloud/DB) | No | No |
| MCP discovery, tool permission & audit proxy | Roadmap P4 | Emerging | No | Emerging | Yes |
| Telemetry disabled by default (strict local opt-in) | Yes | Opt-out / env | Cloud / self-host collectors | Optional | Varies |

**Differentiators:**
1. Local-first single-node UX (zero external accounts or managed DB required for full dev loop).
2. Unified **gateway + tracing + governance + deterministic replay/eval + MCP policy** under one CLI and dashboard.
3. Explicit privacy guarantee: zero phone-home telemetry and opt-in payload logging.

*(Note: TokenGuard avoids unverified claims such as "fastest" or "most secure" unless backed by reproducible benchmark artifacts.)*

---

## 3. Five Alternative Names & Taglines

| Candidate Name | Tagline | Tradeoffs |
| --- | --- | --- |
| **TokenGuard** *(current)* | *"The local-first control plane for AI agents."* | Strong recognition for cost/guardrails; may slightly under-communicate tracing, evals, and MCP scope until pair-branded with control-plane tagline. |
| **AgentDock** | *"Docker Desktop + Postman for AI agents."* | Evokes local dev ergonomics strongly; "Dock" risks similarity to Docker or macOS utilities. |
| **RelayGate** | *"Local gateway, traces, and guardrails for AI agents."* | Emphasizes routing/policy proxy; less clear emphasis on evals and replay. |
| **ModelForge** | *"Run, trace, and test AI agents locally."* | Broad builder feel, but collides with common gaming/ML naming conventions. |
| **VektorControl** | *"Local control plane for models, tools, and MCP."* | Distinct enterprise/platform tone; slightly abstract for indie developers. |

---

## 4. Brand & Trademark Considerations

1. Before publishing a public trademark or PyPI namespace outside `tokenguard`, run clearance checks across USPTO/EUIPO/WIPO databases and GitHub/PyPI/npm name collisions (`tokenguard` / `token-guard`).
2. Keep `"TokenGuard"` across package (`tokenguard`), CLI (`tokenguard`), repository (`Nadim-Developer/TokenGuard`), and storage defaults until explicit trademark/maintainer sign-off justifies an alias or rebrand.
3. Lead visually with the subtitle **"Open-Source AI Agent Control Plane"** so users immediately understand its gateway + trace + eval + MCP breadth.

---

## 5. Recommended Long-Term Decision

Keep **`TokenGuard`** as the canonical brand, CLI, and PyPI package name while anchoring positioning around **"Open-Source Local-First Control Plane for AI Agents"** — preserving existing ecosystem momentum while naturally framing tracing, mock replay, evaluations, governance, and MCP management alongside token protection.
