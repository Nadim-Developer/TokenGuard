"""Phase 5 tests: custom plugin SDK example, Helm/Prometheus manifests, community & RFC assets."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import yaml


def test_phase5_ecosystem_plugin_helm_monitoring_and_community_assets() -> None:
    root = Path(__file__).resolve().parents[2]

    # 1. Sample provider plugin loads and creates valid adapter subclass
    plugin_path = root / "examples" / "plugins" / "sample_provider_plugin" / "sample_plugin.py"
    spec = importlib.util.spec_from_file_location("sample_tpl_plugin", str(plugin_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    plugin_inst = mod.SampleTemplateProviderPlugin()
    assert plugin_inst.provider_type == "sample_template_plugin"
    adapter_cls = plugin_inst.create_adapter_class()
    assert adapter_cls.__name__ == "LocalTemplatePluginAdapter"

    # 2. Helm & Prometheus YAML parse cleanly
    chart = yaml.safe_load((root / "deploy" / "helm" / "tokenguard" / "Chart.yaml").read_text(encoding="utf-8"))
    assert chart["name"] == "tokenguard"
    vals = yaml.safe_load((root / "deploy" / "helm" / "tokenguard" / "values.yaml").read_text(encoding="utf-8"))
    assert vals["env"]["TG_OBS_CAPTURE_PROMPTS"] == "false"
    alerts = yaml.safe_load((root / "deploy" / "monitoring" / "prometheus-alerts.yaml").read_text(encoding="utf-8"))
    assert len(alerts["groups"][0]["rules"]) == 3

    # 3. Community, RFC, VS Code & Launch Kit files exist cleanly
    required_paths = [
        root / "CODE_OF_CONDUCT.md",
        root / ".github" / "PULL_REQUEST_TEMPLATE.md",
        root / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml",
        root / ".github" / "ISSUE_TEMPLATE" / "feature_request.yml",
        root / "docs" / "rfcs" / "README.md",
        root / "docs" / "rfcs" / "0000-template.md",
        root / "integrations" / "vscode-tokenguard" / "package.json",
        root / "integrations" / "vscode-tokenguard" / "extension.js",
        root / "docs" / "launch" / "README.md",
        root / "docs" / "launch" / "hacker-news-post.md",
        root / "docs" / "launch" / "launch-checklist.md",
    ]
    for p in required_paths:
        assert p.exists(), f"Missing expected asset: {p}"
