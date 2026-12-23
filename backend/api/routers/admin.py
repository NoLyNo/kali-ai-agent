"""Authentication, user management and audit log endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from backend.api.schemas import LoginRequest, LoginResponse, MfaCode, MfaSetupResponse, MfaVerify, TokenResponse, UserCreate, UserOut
from backend.core.config import get_settings
from backend.core.errors import Conflict, TooManyRequests, Unauthorized
from backend.security.mfa import decrypt_secret, encrypt_secret, generate_secret, provisioning_uri, verify_totp
from backend.security.ratelimit import login_limiter, mfa_limiter
from backend.database.base import get_db
from backend.database.models import AuditLog, User
from backend.database.repository import get_or_404, list_all
from backend.security.audit import record_audit
from backend.security.passwords import hash_password, verify_password
from backend.security.rbac import require_permission
from backend.security.tokens import bearer_scheme, create_access_token, create_mfa_token, decode_token, get_current_user, revoke_session

router = APIRouter(prefix="/api/v1", tags=["auth"])


@router.post("/auth/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    limiter_key = f"{body.username.lower()}|{client_ip}"
    allowed, retry_after = login_limiter.check(limiter_key)
    if not allowed:
        record_audit(db, body.username, "auth.login", outcome="blocked", details={"reason": "rate_limited", "ip": client_ip})
        raise TooManyRequests(
            "Too many failed login attempts; retry later",
            {"retry_after_seconds": retry_after},
        )
    user = db.query(User).filter(User.username == body.username).first()
    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        login_limiter.fail(limiter_key)
        record_audit(db, body.username, "auth.login", outcome="failed", details={"reason": "invalid_credentials"})
        raise Unauthorized("Invalid username or password")
    login_limiter.reset(limiter_key)
    if user.mfa_enabled:
        record_audit(db, user.username, "auth.mfa_challenge", user.id, details={"ip": client_ip})
        return LoginResponse(mfa_required=True, mfa_token=create_mfa_token(user))
    token = create_access_token(user, client_ip=client_ip, db=db)
    record_audit(db, user.username, "auth.login", user.id, details={"ip": client_ip})
    return LoginResponse(access_token=token, expires_in=get_settings().jwt_expire_minutes * 60)


@router.post("/auth/mfa/verify", response_model=TokenResponse)
def mfa_verify(body: MfaVerify, request: Request, db: Session = Depends(get_db)):
    """Second login step: exchange the short-lived MFA token + TOTP code for a session."""
    client_ip = request.client.host if request.client else "unknown"
    claims = decode_token(body.mfa_token)
    if claims.get("scope") != "mfa":
        raise Unauthorized("Invalid MFA token")
    limiter_key = f"mfa|{claims.get('sub')}|{client_ip}"
    allowed, retry_after = mfa_limiter.check(limiter_key)
    if not allowed:
        raise TooManyRequests("Too many MFA attempts; retry later", {"retry_after_seconds": retry_after})
    user = db.get(User, claims.get("sub"))
    if user is None or not user.is_active or not user.mfa_enabled:
        raise Unauthorized("MFA unavailable for this account")
    secret = decrypt_secret(user.mfa_secret_encrypted)
    if not verify_totp(secret, body.code):
        mfa_limiter.fail(limiter_key)
        record_audit(db, user.username, "auth.mfa_verify", outcome="failed", details={"ip": client_ip})
        raise Unauthorized("Invalid MFA code")
    mfa_limiter.reset(limiter_key)
    token = create_access_token(user, client_ip=client_ip, db=db)
    record_audit(db, user.username, "auth.mfa_verify", user.id, details={"ip": client_ip})
    return TokenResponse(access_token=token, expires_in=get_settings().jwt_expire_minutes * 60)


@router.post("/auth/mfa/setup", response_model=MfaSetupResponse)
def mfa_setup(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.mfa_enabled:
        raise Conflict("MFA is already enabled", {"username": user.username})
    secret = generate_secret()
    user.mfa_secret_encrypted = encrypt_secret(secret)
    db.commit()
    record_audit(db, user.username, "auth.mfa_setup", user.id)
    return MfaSetupResponse(secret=secret, otpauth_uri=provisioning_uri(secret, user.username))


@router.post("/auth/mfa/enable")
def mfa_enable(body: MfaCode, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    secret = decrypt_secret(user.mfa_secret_encrypted)
    if not secret:
        raise Conflict("Run MFA setup first", {"username": user.username})
    if not verify_totp(secret, body.code):
        raise Unauthorized("Invalid MFA code")
    user.mfa_enabled = True
    db.commit()
    record_audit(db, user.username, "auth.mfa_enable", user.id)
    return {"mfa_enabled": True}


@router.post("/auth/mfa/disable")
def mfa_disable(body: MfaCode, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    secret = decrypt_secret(user.mfa_secret_encrypted)
    if not user.mfa_enabled or not verify_totp(secret, body.code):
        raise Unauthorized("Invalid MFA code")
    user.mfa_enabled = False
    user.mfa_secret_encrypted = ""
    db.commit()
    record_audit(db, user.username, "auth.mfa_disable", user.id)
    return {"mfa_enabled": False}


@router.post("/auth/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if credentials is None:
        raise Unauthorized("Missing token")
    claims = decode_token(credentials.credentials)
    revoke_session(db, claims["jti"])
    record_audit(db, user.username, "auth.logout", user.id)
    return {"status": "revoked"}


@router.get("/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.get("/users", response_model=list[UserOut])
def list_users(
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_permission("manage_users")),
    db: Session = Depends(get_db),
):
    return list_all(db, User, limit=limit, offset=offset)


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(
    body: UserCreate,
    actor: User = Depends(require_permission("manage_users")),
    db: Session = Depends(get_db),
):
    if db.query(User).filter((User.username == body.username) | (User.email == body.email)).first():
        raise Conflict("Username or email already exists", {"username": body.username})
    user = User(
        username=body.username,
        email=body.email,
        password_hash=hash_password(body.password),
        role=body.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit(db, actor.username, "user.create", user.id, details={"role": body.role})
    return user


@router.patch("/users/{user_id}/role", response_model=UserOut)
def change_role(
    user_id: str,
    role: str,
    actor: User = Depends(require_permission("manage_users")),
    db: Session = Depends(get_db),
):
    if role not in {"viewer", "analyst", "operator", "admin"}:
        from backend.core.errors import ValidationError

        raise ValidationError("Unknown role", {"role": role})
    target = get_or_404(db, User, user_id)
    old = target.role
    target.role = role
    db.commit()
    db.refresh(target)
    record_audit(db, actor.username, "user.role_change", target.id, details={"from": old, "to": role})
    return target


@router.get("/audit-logs")
def audit_logs(
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, AuditLog, limit=limit, offset=offset)
