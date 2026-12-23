"""JWT creation/validation with session revocation tracking."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.core.errors import Unauthorized
from backend.database.base import get_db
from backend.database.models import SessionToken, User

bearer_scheme = HTTPBearer(auto_error=False)


def create_access_token(user: User, client_ip: str | None = None, db: Session | None = None) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.jwt_expire_minutes)
    jti = uuid.uuid4().hex
    payload = {
        "sub": user.id,
        "username": user.username,
        "role": user.role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "iss": "kali-ai-agent",
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    if db is not None:
        db.add(SessionToken(user_id=user.id, jti=jti, expires_at=expires, ip=client_ip))
        db.commit()
    return token


def create_mfa_token(user: User, minutes: int = 5) -> str:
    """Short-lived token proving the password step, not a session (scope=mfa)."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.id,
        "username": user.username,
        "scope": "mfa",
        "jti": uuid.uuid4().hex,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=minutes)).timestamp()),
        "iss": "kali-ai-agent",
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_token(token: str) -> dict:
    settings = get_settings()
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], issuer="kali-ai-agent")
    except jwt.ExpiredSignatureError as exc:
        raise Unauthorized("Token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise Unauthorized("Invalid token") from exc


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Authentication required", "context": {}},
        )
    claims = decode_token(credentials.credentials)
    session = db.query(SessionToken).filter(SessionToken.jti == claims.get("jti")).first()
    expires_at = session.expires_at if session is not None else None
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if session is None or session.revoked or expires_at < datetime.now(timezone.utc):
        raise Unauthorized("Session revoked or expired")
    user = db.get(User, claims.get("sub"))
    if user is None or not user.is_active:
        raise Unauthorized("User inactive or deleted")
    return user


def revoke_session(db: Session, jti: str) -> None:
    session = db.query(SessionToken).filter(SessionToken.jti == jti).first()
    if session:
        session.revoked = True
        db.commit()


def revoke_expired_sessions() -> int:
    """Housekeeping at startup: mark expired tokens as revoked. Returns the count."""
    from backend.database.base import get_session_factory

    db = get_session_factory()()
    try:
        now = datetime.now(timezone.utc)
        count = 0
        for session in db.query(SessionToken).filter(SessionToken.revoked.is_(False)).all():
            expires = session.expires_at
            if expires is not None and expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires is not None and expires < now:
                session.revoked = True
                count += 1
        db.commit()
        return count
    finally:
        db.close()
