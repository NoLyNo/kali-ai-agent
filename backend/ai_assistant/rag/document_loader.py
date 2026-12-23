"""Document loading for the RAG knowledge base.

Text formats only by default (no heavy PDF/Docx dependency on 8 GB hosts):
unsupported formats are refused with the supported list, never silently ignored.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from backend.ai_assistant.rag.document_processor import process_text
from backend.core.errors import ValidationError

TEXT_SUFFIXES = {".txt", ".md", ".log", ".json", ".csv", ".conf", ".cfg", ".yaml", ".yml", ".ini"}
MAX_DOCUMENT_BYTES = 5 * 1024 * 1024


@dataclass
class LoadedDocument:
    title: str
    source: str
    content: str
    doc_type: str
    size: int


def load_from_bytes(filename: str, content: bytes) -> LoadedDocument:
    safe_name = Path(filename or "document.txt").name
    suffix = Path(safe_name).suffix.lower()
    if suffix not in TEXT_SUFFIXES:
        raise ValidationError(
            "Unsupported document format (text formats only)",
            {"filename": safe_name, "supported": sorted(TEXT_SUFFIXES)},
        )
    if not content:
        raise ValidationError("Empty document", {"filename": safe_name})
    if len(content) > MAX_DOCUMENT_BYTES:
        raise ValidationError("Document larger than the 5 MB limit", {"max_bytes": MAX_DOCUMENT_BYTES})
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("Document is not valid UTF-8 text", {"filename": safe_name}) from exc
    processed = process_text(text)
    if len(processed) < 10:
        raise ValidationError("Document too short after processing", {"filename": safe_name, "chars": len(processed)})
    return LoadedDocument(
        title=Path(safe_name).stem[:256],
        source=f"upload:{safe_name}"[:256],
        content=processed,
        doc_type=suffix.lstrip(".") or "text",
        size=len(content),
    )
