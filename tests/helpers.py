"""Test helper factories (never imported from conftest to avoid double module init)."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import User
from backend.security.passwords import hash_password


def create_user(username: str, role: str = "viewer", password: str = "ViewerPassword123!") -> User:
    db = get_session_factory()()
    try:
        existing = db.query(User).filter(User.username == username).first()
        if existing:
            return existing
        user = User(
            username=username,
            email=f"{username}@local.invalid",
            password_hash=hash_password(password),
            role=role,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user
    finally:
        db.close()
