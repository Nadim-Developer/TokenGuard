"""TokenGuard database connection and session management."""

from __future__ import annotations

import os

# Disable SQLAlchemy C extensions (blocked by AppLocker on this system)
os.environ.setdefault("SQLALCHEMY_USE_CEXT", "0")

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from tokenguard.config.settings import get_settings
from tokenguard.storage.models import Base


_engine: AsyncEngine | None = None
_session_factory: sessionmaker | None = None


def get_engine() -> AsyncEngine:
    """Get or create the async database engine."""
    global _engine
    if _engine is None:
        settings = get_settings()
        is_sqlite = "sqlite" in settings.database.url
        engine_kwargs: dict[str, object] = {
            "echo": settings.database.echo,
        }
        if is_sqlite:
            engine_kwargs["poolclass"] = NullPool
            engine_kwargs["connect_args"] = {"check_same_thread": False}
        else:
            engine_kwargs["pool_size"] = settings.database.pool_size
            engine_kwargs["max_overflow"] = settings.database.max_overflow
        _engine = create_async_engine(settings.database.url, **engine_kwargs)
    return _engine


def get_session_factory() -> sessionmaker:
    """Get or create the async session factory."""
    global _session_factory
    if _session_factory is None:
        _session_factory = sessionmaker(
            get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
            future=True,
        )
    return _session_factory


@asynccontextmanager
async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Get a database session context manager."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding a database session."""
    async with get_session() as session:
        yield session


async def init_database() -> None:
    """Initialize database tables."""
    engine = get_engine()
    async with engine.begin() as conn:
        # Enable WAL mode for SQLite
        if "sqlite" in str(engine.url):
            await conn.exec_driver_sql("PRAGMA journal_mode=WAL;")
            await conn.exec_driver_sql("PRAGMA synchronous=NORMAL;")
            await conn.exec_driver_sql("PRAGMA cache_size=-32768;")  # 32MB cache
            await conn.exec_driver_sql("PRAGMA temp_store=MEMORY;")
        await conn.run_sync(Base.metadata.create_all)


async def close_database() -> None:
    """Close database connections."""
    global _engine, _session_factory
    if _engine:
        await _engine.dispose()
        _engine = None
        _session_factory = None


async def run_migrations() -> None:
    """Run Alembic migrations programmatically."""
    from alembic import command
    from alembic.config import Config

    settings = get_settings()
    alembic_cfg = Config()
    alembic_cfg.set_main_option("script_location", settings.database.migration_dir)
    alembic_cfg.set_main_option("sqlalchemy.url", settings.database.url)
    command.upgrade(alembic_cfg, "head")