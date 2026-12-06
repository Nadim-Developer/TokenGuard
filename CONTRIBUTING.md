# Contributing to TokenGuard

Thank you for your interest in contributing to TokenGuard!

## Development Setup

```bash
# Clone the repository
git clone https://github.com/Nadim-Developer/TokenGuard.git
cd TokenGuard

# Create a virtual environment
python -m venv .venv
.venv\Scripts\activate      # Windows
# source .venv/bin/activate  # Linux / macOS

# Install in editable mode with dev dependencies
pip install -e ".[dev]"

# Initialize the local SQLite database
python run.py init-db
```

> **Windows 11 / AppLocker Note:** TokenGuard uses SQLAlchemy `1.4.x` declarative patterns and sets `SQLALCHEMY_USE_CEXT=0` so it runs cleanly in environments where compiled SQLAlchemy C-extensions are blocked by AppLocker.

## Running Checks

```bash
# Run tests
pytest

# Lint and format
ruff check src/ tests/
ruff format --check src/ tests/

# Type check
mypy src/
```

## Pull Request Process

1. Fork the repository and create a branch from `main`.
2. Keep changes focused and add unit/integration tests for new behavior.
3. Ensure `pytest` passes and no `.env`, `data/`, or `*.db` files are staged.
4. Open a Pull Request describing what changed and why.
