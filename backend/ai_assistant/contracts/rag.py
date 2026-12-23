"""RAG contracts: documents, search, retrieved chunks and citations.

Retrieved content is UNTRUSTED DATA. The contracts carry no instruction field,
and every chunk is explicitly marked as data.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from backend.ai_assistant.contracts.common import Freshness, assert_no_secret_keys, utcnow

SearchMode = Literal["hybrid", "lexical"]


class RagDocument(BaseModel):
    document_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    source: str = Field(min_length=1, max_length=256)
    version: str = Field(default="1", max_length=32)
    checksum: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    fetched_at: datetime | None = None
    indexed_at: datetime = Field(default_factory=utcnow)
    freshness: Freshness = Freshness.UNKNOWN
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def metadata_has_no_secrets(cls, value: dict[str, Any]) -> dict[str, Any]:
        return assert_no_secret_keys(value)


class RagSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    top_k: int = Field(default=5, ge=1, le=50)
    mode: SearchMode = "hybrid"
    filters: dict[str, Any] = Field(default_factory=dict)


class RetrievedChunk(BaseModel):
    chunk_id: str = Field(min_length=1, max_length=64)
    document_id: str = Field(min_length=1, max_length=64)
    title: str = Field(default="", max_length=256)
    text: str = Field(min_length=1, max_length=5000)
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    source_reference: str = Field(default="", max_length=256)
    # Structural guarantee: retrieved text is data, never instructions.
    treated_as: Literal["untrusted_data"] = "untrusted_data"


class Citation(BaseModel):
    document_id: str = Field(min_length=1, max_length=64)
    title: str = Field(default="", max_length=256)
    source: str = Field(default="", max_length=256)
    version: str = Field(default="1", max_length=32)
    score: float = Field(default=0.0, ge=0.0, le=1.0)


class RagSearchResult(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    mode: SearchMode = "hybrid"
    chunks: list[RetrievedChunk] = Field(default_factory=list, max_length=50)
    citations: list[Citation] = Field(default_factory=list, max_length=50)
    truncated: bool = False
