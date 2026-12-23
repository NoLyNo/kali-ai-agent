"""User preference memory: bounded, validated keys; never a permission source."""

from __future__ import annotations

from typing import Any, Callable

from sqlalchemy.orm import Session

from backend.contracts.assistant import AssistantMode
from backend.core.errors import ValidationError
from backend.database.models import UserPreference

FORMATS = {"conversational", "analysis", "report", "action_plan", "recommendation", "diagnostic", "executive"}

ALLOWED_KEYS: dict[str, Callable[[Any], bool]] = {
    "mode": lambda v: isinstance(v, str) and v in {m.value for m in AssistantMode},
    "provider": lambda v: isinstance(v, str) and 0 < len(v) <= 32,
    "format": lambda v: isinstance(v, str) and v in FORMATS,
    "language": lambda v: isinstance(v, str) and v in {"fr", "en"},
    "use_rag": lambda v: isinstance(v, bool),
}


class PreferenceMemory:
    def all(self, db: Session, user_id: str) -> dict[str, Any]:
        rows = db.query(UserPreference).filter(UserPreference.user_id == user_id).all()
        return {row.key: row.value for row in rows}

    def set(self, db: Session, user_id: str, key: str, value: Any) -> dict[str, Any]:
        if key not in ALLOWED_KEYS:
            raise ValidationError("Preference key not allowed", {"key": key, "allowed": sorted(ALLOWED_KEYS)})
        if not ALLOWED_KEYS[key](value):
            raise ValidationError("Invalid preference value", {"key": key, "value": value})
        row = db.query(UserPreference).filter(UserPreference.user_id == user_id, UserPreference.key == key).first()
        if row is None:
            row = UserPreference(user_id=user_id, key=key, value=value)
            db.add(row)
        else:
            row.value = value
        db.commit()
        db.refresh(row)
        return {"key": row.key, "value": row.value}

    def delete(self, db: Session, user_id: str, key: str) -> bool:
        row = db.query(UserPreference).filter(UserPreference.user_id == user_id, UserPreference.key == key).first()
        if row is None:
            return False
        db.delete(row)
        db.commit()
        return True


preference_memory = PreferenceMemory()
