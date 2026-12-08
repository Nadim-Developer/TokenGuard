"""Idempotent first-run onboarding and local mock seeding helpers."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from sqlalchemy import select

from tokenguard.config.settings import get_settings
from tokenguard.providers.mock import DEFAULT_MOCK_MODELS
from tokenguard.storage.database import get_session, init_database
from tokenguard.storage.models import Model, Provider, ProviderStatus, ProviderType


async def ensure_mock_provider_seeded() -> dict[str, Any]:
    """Ensure local SQLite tables exist and a deterministic local-mock provider + models are seeded."""
    await init_database()
    created_provider = False
    models_seeded = 0
    async with get_session() as session:
        existing = (
            await session.execute(select(Provider).where(Provider.type == ProviderType.MOCK))
        ).scalar_one_or_none()
        if existing is None:
            provider = Provider(
                id=str(uuid.uuid4()),
                name="local-mock",
                type=ProviderType.MOCK,
                base_url="mock://local",
                auth_ref=None,
                enabled=True,
                status=ProviderStatus.ACTIVE,
                capabilities={
                    "streaming": True,
                    "tools": True,
                    "vision": True,
                    "json_mode": True,
                    "deterministic": True,
                },
                priority=10,
                config={"mock_response": None},
            )
            session.add(provider)
            await session.flush()
            created_provider = True
        else:
            provider = existing
            if not provider.enabled:
                provider.enabled = True
            provider.status = ProviderStatus.ACTIVE

        existing_models = (await session.execute(select(Model).where(Model.provider_id == provider.id))).scalars().all()
        known_names = {m.model_name for m in existing_models}
        for mdef in DEFAULT_MOCK_MODELS:
            mname = str(mdef["id"])
            if mname not in known_names:
                session.add(
                    Model(
                        id=str(uuid.uuid4()),
                        provider_id=provider.id,
                        model_name=mname,
                        display_name=mname,
                        enabled=True,
                        context_limit=int(mdef.get("context_length", 128000)),
                        supports_tools=bool(mdef.get("supports_tools", True)),
                        supports_vision=bool(mdef.get("supports_vision", True)),
                        supports_json_mode=bool(mdef.get("supports_json_mode", True)),
                        supports_streaming=True,
                        pricing={"input_per_1m": 0.0, "output_per_1m": 0.0},
                    )
                )
                models_seeded += 1
        await session.commit()
    return {
        "provider_id": provider.id,
        "provider_name": provider.name,
        "created_provider": created_provider,
        "models_seeded": models_seeded,
    }


def write_workspace_manifest(target_dir: Path, force: bool = False) -> Path | None:
    """Create starter tokenguard.yaml manifest in target_dir if missing (or when force=True)."""
    settings = get_settings()
    manifest_path = target_dir / "tokenguard.yaml"
    if manifest_path.exists() and not force:
        return None
    manifest = {
        "version": "1",
        "project": target_dir.name or "tokenguard-agent",
        "gateway": {
            "base_url": f"http://{settings.proxy.host}:{settings.proxy.port}/v1",
            "default_model": "tg-mock",
        },
        "privacy": {
            "capture_prompts": False,
            "telemetry_enabled": False,
        },
        "budgets": {
            "default_session_hard_usd": 5.0,
        },
        "evaluations": {
            "suite": "examples/evaluation/tokenguard.eval.yaml",
        },
    }
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return manifest_path


def write_docker_dev_files(target_dir: Path, force: bool = False) -> list[Path]:
    """Write portable Docker Compose development files cleanly without secrets."""
    written: list[Path] = []
    compose_path = target_dir / "docker-compose.dev.yml"
    if not compose_path.exists() or force:
        compose_path.write_text(
            """services:
  tokenguard:
    build:
      context: .
      dockerfile: deploy/docker/Dockerfile
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      TG_PROXY_HOST: "0.0.0.0"
      TG_PROXY_PORT: "8080"
      TG_SECURITY_BIND_LOCALHOST_ONLY: "false"
      TG_SECURITY_ALLOW_PUBLIC_BIND_OVERRIDE: "true"
      TG_STORAGE_DATA_DIR: "/app/data"
    volumes:
      - tokenguard_data:/app/data
    command: ["python", "-m", "tokenguard", "dev", "--host", "0.0.0.0", "--port", "8080"]
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health/ready')"]
      interval: 15s
      timeout: 5s
      retries: 3

volumes:
  tokenguard_data:
""",
            encoding="utf-8",
        )
        written.append(compose_path)
    return written
