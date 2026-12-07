# TokenGuard — Remaining Roadmap (`Post-0.2.0`)

All items previously targeted for short- and medium-term delivery (provider edit modals, upstream `/models` discovery sync, Anthropic non-streaming response normalization, opt-in live-provider integration tests, opt-in semantic cache, true async `asyncio.Event` HITL wait gate, and SQLAlchemy 2.x / `mypy` verification) are now **complete in `0.2.0`**.

The items below remain intentionally scoped for future releases:

## Future Enhancements
1. **Multi-Worker / Shared Redis Coordination**:
   - Currently `TG_PROXY_WORKERS` is intentionally constrained to `1` so in-memory rate limiters, circuit breakers, and HITL `asyncio.Event` waiters remain coherent. Adding an optional Redis backend would unlock horizontal multi-worker scaling.
2. **PostgreSQL Production Migration Validation**:
   - TokenGuard targets local-first SQLite (`aiosqlite` + WAL) out of the box. Dedicated PostgreSQL (`asyncpg`) schema migration testing and pooling benchmarks remain future work.
3. **Additional Provider Streaming Normalization**:
   - Non-streaming Anthropic `/v1/messages` responses normalize to OpenAI format; expanding unified streaming chunk translation across Bedrock/Vertex native formats can follow if needed.
4. **Signed Windows Desktop Tray / Installer Packaging (`packaging/`)**:
   - Package a code-signed Windows desktop tray utility / MSIX/Inno installer so restricted Windows AppLocker workstations can install signed scripts without blocking `.exe` entry-point shims or `.pyd` extensions.
5. **Distributed Tracing Exporter Configuration**:
   - OpenTelemetry spans and Prometheus `/metrics` are wired in `core/observability.py`; pre-packaged OTLP collector dashboards and Grafana JSON exports can be added as optional deployment extras.
