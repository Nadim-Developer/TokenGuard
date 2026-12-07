# TokenGuard Release Checklist

1. Verify version consistency across `pyproject.toml`, `src/tokenguard/_version.py`, `CHANGELOG.md`, and `tokenguard --version`.
2. Ensure clean working tree (`git status`) with no secrets, `.env`, `.master.key`, `.secrets.enc`, or `data/*.db` staged.
3. Run quality gates:
   - `python -m ruff check src/ tests/`
   - `python -m ruff format --check src/ tests/`
   - `python -m mypy src/`
   - `python -m pip check`
   - `python -m pip_audit --vulnerability-service osv`
   - `python -m pytest tests/ -m "not live_provider" --cov=tokenguard --cov-fail-under=60 -v`
4. Verify fresh Alembic cycle (`upgrade head`, `downgrade base`, `upgrade head`).
5. Build distribution artifacts (`python -m build`), install wheel into a fresh virtualenv, and verify `tokenguard --version`, `tokenguard init-db`, and `dashboard/templates/*.html` inclusion.
6. Confirm GitHub Actions `CI`, `CodeQL SAST`, and `Dependency Review` pass before tagging.
