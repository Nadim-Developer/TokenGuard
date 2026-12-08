"""Deterministic and gateway-backed evaluation manifest runner for CI and local testing."""

from __future__ import annotations

import json
import re
import time
import uuid
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import yaml  # type: ignore[import-untyped]
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.providers.mock import mock_engine
from tokenguard.storage.models import EvalRun

_HTTP_OK = 200


def load_eval_manifest(path: Path) -> dict[str, Any]:
    """Load an evaluation manifest from YAML or JSON."""
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw) if path.suffix.lower() == ".json" else yaml.safe_load(raw)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise TypeError(f"Evaluation manifest '{path}' must be an object with a 'cases' list")
    return data


def _check_json_schema(text: str, schema: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    try:
        obj = json.loads(text)
    except (ValueError, json.JSONDecodeError) as exc:
        return [f"Response is not valid JSON: {exc}"]
    if schema.get("type") == "object" and not isinstance(obj, dict):
        return [f"Expected JSON object, got {type(obj).__name__}"]
    if isinstance(obj, dict):
        for req_key in schema.get("required") or []:
            if req_key not in obj:
                failures.append(f"Missing required JSON key '{req_key}'")
        props = schema.get("properties") or {}
        type_map: dict[str, type[Any] | tuple[type[Any], ...]] = {
            "string": str,
            "number": (int, float),
            "integer": int,
            "boolean": bool,
            "array": list,
            "object": dict,
        }
        for key, prop_spec in props.items():
            if key in obj and isinstance(prop_spec, dict):
                expected = prop_spec.get("type")
                if isinstance(expected, str) and expected in type_map and not isinstance(obj[key], type_map[expected]):
                    failures.append(f"Field '{key}' expected {expected}, got {type(obj[key]).__name__}")
    return failures


def evaluate_assertions(
    case: dict[str, Any],
    *,
    status_code: int,
    payload: dict[str, Any],
    latency_ms: int,
) -> list[str]:
    """Evaluate all configured assertions for one test case; returns list of failure messages."""
    assertions = case.get("assertions") or {}
    failures: list[str] = []

    expected_status = assertions.get("status_code", _HTTP_OK)
    if status_code != int(expected_status):
        failures.append(f"status_code {status_code} != expected {expected_status}")

    choices = payload.get("choices") or []
    msg = (choices[0] or {}).get("message") or {} if choices else {}
    content = str(msg.get("content") or "")
    tool_calls = msg.get("tool_calls") or []
    called_names = [str((tc.get("function") or {}).get("name", "")) for tc in tool_calls if isinstance(tc, dict)]

    contains_vals = assertions.get("contains")
    if isinstance(contains_vals, str):
        contains_vals = [contains_vals]
    if isinstance(contains_vals, list):
        for needle in contains_vals:
            if str(needle) not in content:
                failures.append(f"Expected substring '{needle}' not found in output")

    not_contains_vals = assertions.get("not_contains")
    if isinstance(not_contains_vals, str):
        not_contains_vals = [not_contains_vals]
    if isinstance(not_contains_vals, list):
        for needle in not_contains_vals:
            if str(needle) in content:
                failures.append(f"Forbidden substring '{needle}' present in output")

    regex_pat = assertions.get("regex")
    if isinstance(regex_pat, str) and not re.search(regex_pat, content):
        failures.append(f"Output did not match regex /{regex_pat}/")

    json_schema = assertions.get("json_schema")
    if isinstance(json_schema, dict):
        failures.extend(_check_json_schema(content, json_schema))

    tool_called = assertions.get("tool_called")
    if isinstance(tool_called, str) and tool_called not in called_names:
        failures.append(f"Expected tool '{tool_called}' not called (got {called_names})")

    usage = payload.get("usage") or {}
    total_tokens = int(usage.get("total_tokens") or 0)
    cost = float(usage.get("cost") or 0.0)

    if "max_tokens" in assertions and total_tokens > int(assertions["max_tokens"]):
        failures.append(f"total_tokens {total_tokens} > max_tokens {assertions['max_tokens']}")
    if "max_latency_ms" in assertions and latency_ms > int(assertions["max_latency_ms"]):
        failures.append(f"latency_ms {latency_ms} > max_latency_ms {assertions['max_latency_ms']}")
    if "max_cost_usd" in assertions and cost > float(assertions["max_cost_usd"]):
        failures.append(f"cost {cost} > max_cost_usd {assertions['max_cost_usd']}")

    return failures


async def run_eval_manifest(
    manifest: dict[str, Any],
    *,
    manifest_path: str | None = None,
    base_url: str | None = None,
    session: AsyncSession | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Execute all evaluation cases deterministically or against a running TokenGuard gateway."""
    suite_name = str(manifest.get("suite") or "default-eval-suite")
    default_model = str(manifest.get("target_model") or "tg-mock")
    cases = manifest.get("cases") or []
    t_suite = time.perf_counter()

    results: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    total_tokens = 0
    total_cost = 0.0

    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            continue
        case_id = str(case.get("id") or f"case-{idx + 1}")
        model = str(case.get("model") or default_model)
        messages = case.get("messages")
        if not isinstance(messages, list):
            prompt = str(case.get("prompt") or "")
            messages = [{"role": "user", "content": prompt}]
        body: dict[str, Any] = {"model": model, "messages": messages}
        if case.get("tools"):
            body["tools"] = case["tools"]
        if case.get("response_format"):
            body["response_format"] = case["response_format"]

        t_case = time.perf_counter()
        if base_url:
            headers = {"Content-Type": "application/json", "x-agent-tag": f"eval:{suite_name}"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            async with httpx.AsyncClient(trust_env=False, timeout=30.0) as client:
                resp = await client.post(f"{base_url.rstrip('/')}/chat/completions", json=body, headers=headers)
                status_code = resp.status_code
                try:
                    payload = resp.json()
                except Exception:
                    payload = {"error": {"message": resp.text[:500]}}
        else:
            prov_cfg: dict[str, Any] = {}
            if case.get("mock_response") is not None:
                prov_cfg["mock_response"] = case["mock_response"]
            if case.get("mock_tool_call") is not None:
                prov_cfg["mock_tool_call"] = case["mock_tool_call"]
            payload, _, _, _ = await mock_engine.generate_chat_completion(body, provider_config=prov_cfg)
            status_code = _HTTP_OK

        latency_ms = int((time.perf_counter() - t_case) * 1000)
        failures = evaluate_assertions(case, status_code=status_code, payload=payload, latency_ms=latency_ms)
        usage = payload.get("usage") or {}
        case_tokens = int(usage.get("total_tokens") or 0)
        case_cost = float(usage.get("cost") or 0.0)
        total_tokens += case_tokens
        total_cost += case_cost

        ok = len(failures) == 0
        if ok:
            passed += 1
        else:
            failed += 1
        results.append(
            {
                "id": case_id,
                "passed": ok,
                "status_code": status_code,
                "latency_ms": latency_ms,
                "total_tokens": case_tokens,
                "cost_usd": case_cost,
                "failures": failures,
            }
        )

    duration_ms = int((time.perf_counter() - t_suite) * 1000)
    overall = "passed" if failed == 0 else "failed"
    run_id = str(uuid.uuid4())

    if session is not None:
        session.add(
            EvalRun(
                id=run_id,
                suite_name=suite_name,
                manifest_path=manifest_path,
                target_model=default_model,
                total_cases=len(results),
                passed_cases=passed,
                failed_cases=failed,
                total_tokens=total_tokens,
                total_cost_usd=Decimal(str(round(total_cost, 6))),
                duration_ms=duration_ms,
                status=overall,
                results=results,
            )
        )
        await session.flush()

    return {
        "run_id": run_id,
        "suite_name": suite_name,
        "target_model": default_model,
        "status": overall,
        "total_cases": len(results),
        "passed_cases": passed,
        "failed_cases": failed,
        "total_tokens": total_tokens,
        "total_cost_usd": round(total_cost, 6),
        "duration_ms": duration_ms,
        "results": results,
    }
