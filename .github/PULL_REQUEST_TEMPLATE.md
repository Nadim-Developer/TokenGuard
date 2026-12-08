## Summary
<!-- Describe what this PR changes and why. -->

## Related Issue / RFC
<!-- Link issue or docs/rfcs/... if applicable. -->

## Checklist
- [ ] Preserves local-first defaults (`telemetry_export_enabled=False`, `capture_prompts=False`, zero plaintext secrets)
- [ ] `python -m ruff check src/ tests/` passes
- [ ] `python -m ruff format --check src/ tests/` passes
- [ ] `python -m mypy src/` passes
- [ ] `python -m pytest tests/ -m "not live_provider"` passes
- [ ] Regression tests and docs updated where applicable
