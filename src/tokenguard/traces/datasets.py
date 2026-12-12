"""Trace feedback scores and one-click golden dataset curation & evaluation."""

from __future__ import annotations

import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from tokenguard.evals.runner import run_eval_manifest
from tokenguard.storage.models import Dataset, DatasetItem, TraceRecord, TraceScore


async def add_trace_score(
    session: AsyncSession,
    *,
    trace_id: str,
    name: str,
    value: float,
    label: str | None = None,
    comment: str | None = None,
    source: str = "user",
    tenant_id: str | None = None,
) -> dict[str, Any]:
    trace = await session.get(TraceRecord, trace_id)
    if not trace or (tenant_id and tenant_id not in ("default", trace.tenant_id)):
        raise ValueError(f"Trace '{trace_id}' not found")
    sc = TraceScore(
        id=str(uuid.uuid4()),
        trace_id=trace_id,
        name=name.strip(),
        value=Decimal(str(round(value, 4))),
        label=label,
        comment=comment,
        source=source,
    )
    session.add(sc)
    await session.flush()
    return {
        "id": sc.id,
        "trace_id": sc.trace_id,
        "name": sc.name,
        "value": float(sc.value),
        "label": sc.label,
        "comment": sc.comment,
        "source": sc.source,
        "created_at": sc.created_at.isoformat() if sc.created_at else None,
    }


async def list_trace_scores(
    session: AsyncSession,
    trace_id: str,
    tenant_id: str | None = None,
) -> list[dict[str, Any]]:
    if tenant_id and tenant_id != "default":
        trace = await session.get(TraceRecord, trace_id)
        if not trace or trace.tenant_id != tenant_id:
            raise ValueError(f"Trace '{trace_id}' not found")
    rows = (
        (
            await session.execute(
                select(TraceScore).where(TraceScore.trace_id == trace_id).order_by(TraceScore.created_at)
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": s.id,
            "trace_id": s.trace_id,
            "name": s.name,
            "value": float(s.value),
            "label": s.label,
            "comment": s.comment,
            "source": s.source,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in rows
    ]


async def create_dataset(
    session: AsyncSession,
    *,
    name: str,
    description: str | None = None,
    tenant_id: str = "default",
) -> dict[str, Any]:
    clean_name = name.strip()
    existing = (await session.execute(select(Dataset).where(Dataset.name == clean_name))).scalar_one_or_none()
    if existing:
        raise ValueError(f"Dataset '{clean_name}' already exists")
    ds = Dataset(id=str(uuid.uuid4()), name=clean_name, tenant_id=tenant_id, description=description)
    session.add(ds)
    await session.flush()
    return {"id": ds.id, "name": ds.name, "tenant_id": ds.tenant_id, "description": ds.description, "item_count": 0}


async def list_datasets(session: AsyncSession, tenant_id: str | None = None) -> list[dict[str, Any]]:
    query = select(Dataset).options(selectinload(Dataset.items)).order_by(desc(Dataset.created_at))
    if tenant_id and tenant_id != "default":
        query = query.where(Dataset.tenant_id == tenant_id)
    rows = (await session.execute(query)).scalars().all()
    return [
        {
            "id": d.id,
            "name": d.name,
            "tenant_id": d.tenant_id,
            "description": d.description,
            "item_count": len(d.items),
            "created_at": d.created_at.isoformat() if d.created_at else None,
        }
        for d in rows
    ]


async def add_trace_to_dataset(
    session: AsyncSession,
    *,
    trace_id: str,
    dataset_name: str,
    assertions: dict[str, Any] | None = None,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    trace = await session.get(TraceRecord, trace_id)
    if not trace or (tenant_id and tenant_id not in ("default", trace.tenant_id)):
        raise ValueError(f"Trace '{trace_id}' not found")
    ds = (await session.execute(select(Dataset).where(Dataset.name == dataset_name.strip()))).scalar_one_or_none()
    if ds and tenant_id and tenant_id not in ("default", ds.tenant_id):
        raise ValueError(f"Dataset '{dataset_name.strip()}' belongs to another tenant")
    if not ds:
        ds = Dataset(
            id=str(uuid.uuid4()),
            name=dataset_name.strip(),
            tenant_id=trace.tenant_id or (tenant_id or "default"),
            description=f"Curated from trace {trace_id}",
        )
        session.add(ds)
        await session.flush()

    req_msgs = []
    if isinstance(trace.redacted_request, dict) and isinstance(trace.redacted_request.get("messages"), list):
        req_msgs = trace.redacted_request["messages"]
    else:
        req_msgs = [{"role": "user", "content": f"Replay trace {trace.correlation_id}"}]

    expected = None
    if isinstance(trace.redacted_response, dict):
        choices = trace.redacted_response.get("choices")
        if isinstance(choices, list) and choices:
            expected = str(((choices[0] or {}).get("message") or {}).get("content") or "")

    eff_assertions = dict(assertions or {})
    if not eff_assertions and expected:
        eff_assertions = {"contains": expected[:40]}

    item = DatasetItem(
        id=str(uuid.uuid4()),
        dataset_id=ds.id,
        source_trace_id=trace.id,
        input_messages=req_msgs,
        expected_output=expected,
        assertions=eff_assertions,
    )
    session.add(item)
    await session.flush()
    return {
        "item_id": item.id,
        "dataset_id": ds.id,
        "dataset_name": ds.name,
        "source_trace_id": trace.id,
        "assertions": item.assertions,
    }


async def run_dataset_evaluation(
    session: AsyncSession,
    *,
    dataset_id: str,
    target_model: str = "tg-mock",
    tenant_id: str | None = None,
) -> dict[str, Any]:
    ds = (
        await session.execute(select(Dataset).where(Dataset.id == dataset_id).options(selectinload(Dataset.items)))
    ).scalar_one_or_none()
    if not ds or (tenant_id and tenant_id not in ("default", ds.tenant_id)):
        raise ValueError("Dataset not found")
    if not ds.items:
        raise ValueError("Dataset has no items")
    cases = [
        {
            "id": f"item-{idx + 1}",
            "messages": item.input_messages,
            "assertions": item.assertions or {"status_code": 200},
        }
        for idx, item in enumerate(ds.items)
    ]
    manifest = {"suite": f"dataset:{ds.name}", "target_model": target_model, "cases": cases}
    return await run_eval_manifest(manifest, manifest_path=f"dataset:{ds.name}", session=session)
