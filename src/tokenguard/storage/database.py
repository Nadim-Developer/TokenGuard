"""TokenGuard database connection and session management."""

from __future__ import annotations

import os

# Disable SQLAlchemy C extensions (blocked by AppLocker on this system)
os.environ.setdefault("SQLALCHEMY_USE_CEXT", "0")

import sqlite3
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from tokenguard.config.settings import get_settings
from tokenguard.storage.models import Base

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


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
        if is_sqlite:

            @event.listens_for(_engine.sync_engine, "connect")
            def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA busy_timeout=5000;")
                cursor.execute("PRAGMA foreign_keys=ON;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
                cursor.close()

    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Get or create the async session factory."""
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


@asynccontextmanager
async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Get a database session context manager."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            if session.new or session.dirty or session.deleted:
                await session.commit()
            elif session.in_transaction():
                await session.rollback()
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


async def backup_database(backup_dir: Path | None = None) -> Path:
    """Create an online SQLite database backup using sqlite3.Connection.backup()."""
    settings = get_settings()
    db_url = settings.database.url
    if "sqlite" not in db_url:
        raise RuntimeError("Online backup helper currently supports SQLite databases only")

    # Extract filesystem path from sqlite+aiosqlite:///./data/tokenguard.db
    raw_path = db_url.split(":///", 1)[-1]
    src_path = Path(raw_path).expanduser().resolve()
    target_dir = (backup_dir or (settings.storage.data_dir / "backups")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    dest_path = target_dir / f"tokenguard-backup-{ts}.db"

    def _run_backup() -> None:
        src_conn = sqlite3.connect(str(src_path))
        dst_conn = sqlite3.connect(str(dest_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

    import asyncio

    await asyncio.to_thread(_run_backup)
    return dest_path


async def run_migrations() -> None:
    """Run Alembic migrations programmatically."""
    from alembic.config import Config

    from alembic import command

    settings = get_settings()
    alembic_cfg = Config()
    alembic_cfg.set_main_option("script_location", settings.database.migration_dir)
    alembic_cfg.set_main_option("sqlalchemy.url", settings.database.url)
    command.upgrade(alembic_cfg, "head")
