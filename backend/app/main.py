# app/main.py
from contextlib import asynccontextmanager
from fastapi import FastAPI
from app.core.config import settings
from app.db.base import Base
from app.db.session import engine
from app.modules.auth.router import router as auth_router


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Use Alembic migrations once past initial local prototyping
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(title=settings.app_name, lifespan=lifespan)


@app.get("/health")
async def health():
    return {"status": "ok"}


app.include_router(auth_router, prefix=settings.api_v1_prefix)
