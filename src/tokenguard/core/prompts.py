"""Versioned Prompt Registry with release labels and safe {{variable}} template rendering."""

from __future__ import annotations

import re
import uuid
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.storage.models import PromptTemplate

_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]{0,63})\s*\}\}")


def extract_template_variables(text: str, system_text: str | None = None) -> list[str]:
    found = set(_VAR_RE.findall(text))
    if system_text:
        found.update(_VAR_RE.findall(system_text))
    return sorted(found)


def render_template_string(template: str, variables: dict[str, Any]) -> str:
    """Safely substitute {{key}} placeholders without Python format-string injection."""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in variables:
            raise ValueError(f"Missing required prompt variable '{key}'")
        return str(variables[key])

    return _VAR_RE.sub(_replace, template)


class PromptManager:
    """Manage named, versioned prompts and release labels."""

    @staticmethod
    def serialize(pt: PromptTemplate) -> dict[str, Any]:
        return {
            "id": pt.id,
            "name": pt.name,
            "version": pt.version,
            "label": pt.label,
            "system_text": pt.system_text,
            "template_text": pt.template_text,
            "variables": pt.variables or [],
            "commit_message": pt.commit_message,
            "created_at": pt.created_at.isoformat() if pt.created_at else None,
        }

    async def create_version(
        self,
        session: AsyncSession,
        *,
        name: str,
        template_text: str,
        system_text: str | None = None,
        label: str | None = None,
        commit_message: str | None = None,
    ) -> dict[str, Any]:
        clean_name = name.strip()
        max_ver = (
            await session.execute(select(func.max(PromptTemplate.version)).where(PromptTemplate.name == clean_name))
        ).scalar_one_or_none()
        next_ver = int(max_ver or 0) + 1

        if label:
            existing_labeled = (
                (
                    await session.execute(
                        select(PromptTemplate).where(PromptTemplate.name == clean_name, PromptTemplate.label == label)
                    )
                )
                .scalars()
                .all()
            )
            for row in existing_labeled:
                row.label = None

        pt = PromptTemplate(
            id=str(uuid.uuid4()),
            name=clean_name,
            version=next_ver,
            label=label.strip() if label else None,
            system_text=system_text,
            template_text=template_text,
            variables=extract_template_variables(template_text, system_text),
            commit_message=commit_message,
        )
        session.add(pt)
        await session.flush()
        return self.serialize(pt)

    async def list_prompts(self, session: AsyncSession, name: str | None = None) -> list[dict[str, Any]]:
        query = select(PromptTemplate).order_by(PromptTemplate.name, desc(PromptTemplate.version))
        if name:
            query = query.where(PromptTemplate.name == name)
        rows = (await session.execute(query)).scalars().all()
        return [self.serialize(r) for r in rows]

    async def resolve_prompt(
        self,
        session: AsyncSession,
        name: str,
        *,
        label: str | None = None,
        version: int | None = None,
    ) -> PromptTemplate:
        query = select(PromptTemplate).where(PromptTemplate.name == name)
        if version is not None:
            query = query.where(PromptTemplate.version == version)
        elif label is not None:
            query = query.where(PromptTemplate.label == label)
        else:
            query = query.order_by(desc(PromptTemplate.version)).limit(1)
        pt = (await session.execute(query)).scalar_one_or_none()
        if pt is None:
            raise ValueError(f"Prompt '{name}' (label={label}, version={version}) not found")
        return pt

    async def render_messages(
        self,
        session: AsyncSession,
        *,
        name: str,
        variables: dict[str, Any] | None = None,
        label: str | None = None,
        version: int | None = None,
    ) -> tuple[list[dict[str, Any]], PromptTemplate]:
        pt = await self.resolve_prompt(session, name, label=label, version=version)
        vars_dict = dict(variables or {})
        msgs: list[dict[str, Any]] = []
        if pt.system_text:
            msgs.append({"role": "system", "content": render_template_string(pt.system_text, vars_dict)})
        msgs.append({"role": "user", "content": render_template_string(pt.template_text, vars_dict)})
        return msgs, pt


prompt_manager = PromptManager()
