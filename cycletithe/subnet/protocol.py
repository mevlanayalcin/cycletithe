"""Pydantic protocol models and HTTP reveal/health endpoints for CycleTithe.

Note: bittensor==11.3.8 deprecates Synapse/Axon/Dendrite (None), so miners expose
FastAPI HTTP reveal endpoints whose IP/port are advertised via Subtensor serve_axon.
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator


PROTOCOL_VERSION = "0.2.0"
MAX_KERNEL_UTF8_BYTES = 32_768
MAX_REVEAL_HTTP_BYTES = 65_536
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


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

    @field_validator("commit_hash")
    @classmethod
    def _validate_hex64(cls, v: str) -> str:
        s = v.strip().lower()
        if not _HEX64_RE.match(s):
            raise ValueError("commit_hash must be 64 hex chars")
        return s


class RevealPayload(BaseModel):
    """HTTP-served kernel reveal fetched AFTER Drand seed publication."""

    version: str = Field(default=PROTOCOL_VERSION)
    hotkey: str
    uid: int
    task_id: str
    commit_hash: str = Field(min_length=64, max_length=64)
    salt: str = Field(min_length=1, max_length=128)
    kernel_rs: str = Field(min_length=1, max_length=MAX_KERNEL_UTF8_BYTES)
    commit_block: int = Field(ge=0)
    reveal_after_block: int | None = Field(default=None, ge=0)

    @field_validator("commit_hash")
    @classmethod
    def _validate_hex64(cls, v: str) -> str:
        s = v.strip().lower()
        if not _HEX64_RE.match(s):
            raise ValueError("commit_hash must be 64 hex chars")
        return s

    @field_validator("kernel_rs")
    @classmethod
    def _validate_utf8_bytes(cls, v: str) -> str:
        if len(v.encode("utf-8")) > MAX_KERNEL_UTF8_BYTES:
            raise ValueError(f"kernel_rs exceeds {MAX_KERNEL_UTF8_BYTES} UTF-8 bytes")
        return v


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
    get_current_block: Callable[[], int] | None = None,
    require_phase_gate: bool = True,
    fallback_lookup: Callable[[str], RevealPayload | dict[str, Any] | None] | None = None,
) -> FastAPI:
    """Build FastAPI app serving /health and phase-gated /reveal/{commit_hash}."""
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
        norm = commit_hash.strip().lower()
        if not _HEX64_RE.match(norm):
            raise HTTPException(status_code=400, detail="invalid commit_hash format")
        item = reveal_store.get(norm) or reveal_store.get(commit_hash)
        if item is None and fallback_lookup is not None:
            item = fallback_lookup(norm)
        if item is None:
            raise HTTPException(status_code=404, detail="commit_hash not found")
        payload = item if isinstance(item, RevealPayload) else RevealPayload(**item)
        if payload.hotkey != hotkey:
            raise HTTPException(status_code=404, detail="commit_hash not found")
        if require_phase_gate:
            if payload.reveal_after_block is None or get_current_block is None:
                raise HTTPException(status_code=425, detail="preimage_phase_gate_unconfigured")
            cur_blk = int(get_current_block())
            if cur_blk <= payload.reveal_after_block:
                raise HTTPException(
                    status_code=425,
                    detail=f"preimage_locked_until_block:{payload.reveal_after_block}",
                )
        elif payload.reveal_after_block is not None and get_current_block is not None:
            cur_blk = int(get_current_block())
            if cur_blk <= payload.reveal_after_block:
                raise HTTPException(
                    status_code=425,
                    detail=f"preimage_locked_until_block:{payload.reveal_after_block}",
                )
        return payload

    return app
