# app/db/session.py
import ssl
from collections.abc import AsyncGenerator
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import certifi
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings


def _asyncpg_url_and_connect_args(raw_url: str) -> tuple[str, dict]:
    normalized = raw_url.strip().strip('"').strip("'")
    if normalized.startswith("postgres://"):
        normalized = "postgresql+asyncpg://" + normalized[len("postgres://") :]
    elif normalized.startswith("postgresql://"):
        normalized = "postgresql+asyncpg://" + normalized[len("postgresql://") :]

    parts = urlsplit(normalized)
    if not parts.scheme or not parts.hostname or not parts.username:
        raise ValueError(
            "Invalid DATABASE_URL. Expected postgresql+asyncpg://user:pass@host/db"
        )

    query = [
        (k, v)
        for k, v in parse_qsl(parts.query)
        if k.lower() not in {"sslmode", "channel_binding"}
    ]
    cleaned_url = urlunsplit(parts._replace(query=urlencode(query)))

    connect_args: dict = {}
    if "neon.tech" in normalized or "sslmode=require" in raw_url.lower():
        connect_args["ssl"] = ssl.create_default_context(cafile=certifi.where())

    return cleaned_url, connect_args


db_url, connect_args = _asyncpg_url_and_connect_args(settings.database_url)

engine = create_async_engine(
    db_url,
    connect_args=connect_args,
    pool_pre_ping=True,
    pool_recycle=300,
    pool_size=10,
    max_overflow=20,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session
