"""Phase 5 release, packaging, and version consistency tests."""

from __future__ import annotations

import tomllib
from pathlib import Path

from click.testing import CliRunner

import tokenguard
from tokenguard.cli.main import cli
from tokenguard.config.settings import get_settings, reset_settings
from tokenguard.main import create_app


def test_version_single_source_of_truth_and_package_data() -> None:
    root = Path(__file__).resolve().parents[2]
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_version = pyproject["project"]["version"]

    reset_settings()
    settings = get_settings()
    app = create_app()
    runner = CliRunner()
    cli_ver = runner.invoke(cli, ["--version"])

    assert pkg_version == tokenguard.__version__
    assert settings.app_version == pkg_version
    assert app.version == pkg_version
    assert cli_ver.exit_code == 0 and pkg_version in cli_ver.output

    templates_dir = Path(tokenguard.__file__).resolve().parent / "dashboard" / "templates"
    for name in (
        "base.html",
        "index.html",
        "providers.html",
        "models.html",
        "routing.html",
        "requests.html",
        "analytics.html",
        "protection.html",
        "cache.html",
        "settings.html",
        "logs.html",
        "traces.html",
        "evals.html",
        "policies.html",
        "mcp.html",
        "projects.html",
        "keys.html",
        "prompts.html",
    ):
        assert (templates_dir / name).is_file(), f"Missing template {name}"
