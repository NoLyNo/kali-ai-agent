"""Small reusable CRUD helpers."""

from __future__ import annotations

from typing import Any, TypeVar

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.errors import NotFound

T = TypeVar("T")


def get_or_404(db: Session, model: type[T], item_id: str) -> T:
    obj = db.get(model, item_id)
    if obj is None:
        raise NotFound(f"{model.__name__} {item_id} not found", {"id": item_id})
    return obj


def list_all(db: Session, model: type[T], limit: int = 100, offset: int = 0, **filters: Any) -> list[T]:
    stmt = select(model)
    for key, value in filters.items():
        if value is not None:
            stmt = stmt.where(getattr(model, key) == value)
    stmt = stmt.order_by(model.created_at.desc()).limit(min(limit, 500)).offset(offset)
    return list(db.scalars(stmt).all())


def add(db: Session, obj: T) -> T:
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj
