# TokenGuard — Remaining Roadmap

These items are intentionally deferred beyond the stabilization release to avoid unnecessary complexity or unverified dependencies:

## Short-Term (Next Milestone)
1. **Provider Edit Modal & Model Discovery Sync (`providers.html`, `api/router.py`)**:
   - Complete the `editProvider(id)` modal in `providers.html` (`PATCH /api/v1/providers/{id}` is already implemented on the backend).
   - Sync upstream `/v1/models` metadata automatically into the `models` table after `POST /api/v1/providers/{id}/test` succeeds.
2. **Anthropic Non-Streaming Response Normalization (`providers/openai_compatible.py`)**:
   - Optionally normalize Anthropic `/v1/messages` response JSON into OpenAI `choices[0].message` format when clients invoke `/v1/chat/completions` against an Anthropic provider.
3. **True Live Provider Integration Tests (Opt-In)**:
   - Add an opt-in `@pytest.mark.live_provider` test suite gated on environment variables (`OPENAI_API_KEY` / local Ollama) outside standard CI.
4. **Lint & Static Type Enforcement (`pyproject.toml`, CI)**:
   - Align `ruff` and `mypy` rules with Python 3.14 / SQLAlchemy 1.4 stubs and add `ruff check` + `mypy` to `.github/workflows/ci.yml`.

## Medium-Term
5. **Optional Semantic Caching**:
   - Add an opt-in lightweight local embedding index (`sqlite-vec` or cosine similarity over normalized embeddings) as a secondary layer behind exact-first caching.
6. **True Async Pause-and-Resume HITL Gate**:
   - Hold in-flight requests in an `asyncio.Event` queue while awaiting dashboard approval (`PAUSE` / `REQUIRE_APPROVAL`) with configurable wait timeout, rather than returning `403`/`429` immediately.
7. **Windows Packaging & Tray Launcher (`packaging/`)**:
   - Package a signed Windows installer / background tray utility for one-click startup.
