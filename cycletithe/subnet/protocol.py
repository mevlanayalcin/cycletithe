"""Pydantic protocol models and HTTP reveal/health endpoints for CycleTithe.

Note: bittensor==11.3.8 deprecates Synapse/Axon/Dendrite (None), so miners expose
FastAPI HTTP reveal endpoints whose IP/port are advertised via Subtensor serve_axon.
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


PROTOCOL_VERSION = "0.1.0"


class CommitPayload(BaseModel):
    """On-chain commitment payload posted BEFORE Drand seed reveal."""

    version: str = Field(default=PROTOCOL_VERSION)
    hotkey: str
    uid: int
    task_id: str
    commit_hash: str = Field(min_length=64, max_length=64)
    commit_block: int = Field(ge=0)
    epoch: int = Field(ge=0)
    endpoint_url: str = Field(default="")


class RevealPayload(BaseModel):
    """HTTP-served kernel reveal fetched AFTER Drand seed publication."""

    version: str = Field(default=PROTOCOL_VERSION)
    hotkey: str
    uid: int
    task_id: str
    commit_hash: str = Field(min_length=64, max_length=64)
    salt: str = Field(min_length=1)
    kernel_rs: str = Field(min_length=1, max_length=32768)
    commit_block: int = Field(ge=0)


class HealthResponse(BaseModel):
    """Miner HTTP Axon health check response."""

    status: str = "ok"
    role: str = "miner"
    hotkey: str
    version: str = PROTOCOL_VERSION
    commit_count: int = 0
    uptime_s: float = 0.0


def create_miner_http_app(
    reveal_store: dict[str, RevealPayload | dict[str, Any]],
    hotkey: str,
    role: str = "miner",
) -> FastAPI:
    """Build FastAPI app serving /health and /reveal/{commit_hash}."""
    started = time.monotonic()
    app = FastAPI(title="CycleTithe Miner Reveal API", version=PROTOCOL_VERSION)

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            role=role,
            hotkey=hotkey,
            version=PROTOCOL_VERSION,
            commit_count=len(reveal_store),
            uptime_s=round(time.monotonic() - started, 3),
        )

    @app.get("/reveal/{commit_hash}", response_model=RevealPayload)
    def get_reveal(commit_hash: str) -> RevealPayload:
        item = reveal_store.get(commit_hash)
        if item is None:
            raise HTTPException(status_code=404, detail="commit_hash not found")
        if isinstance(item, RevealPayload):
            return item
        return RevealPayload(**item)

    return app
