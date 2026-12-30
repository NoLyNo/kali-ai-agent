"""FastAPI application factory."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.core.config import get_settings, jwt_secret_issue
from backend.core.errors import AppError
from backend.core.events import event_bus
from backend.core.logging import configure_logging, get_logger
from backend.database.base import init_db
from backend.security.audit import record_audit
from backend.database.base import get_session_factory
from backend.database.models import User
from backend.security.passwords import hash_password

log = get_logger("api")


def bootstrap_admin() -> None:
    """Create the initial admin account only when explicitly configured."""
    settings = get_settings()
    password = settings.bootstrap_admin_password
    if not password:
        log.warning("bootstrap_admin_skipped", extra={"reason": "BOOTSTRAP_ADMIN_PASSWORD not set"})
        return
    db = get_session_factory()()
    try:
        existing = db.query(User).filter(User.username == settings.bootstrap_admin_username).first()
        if existing is None:
            db.add(
                User(
                    username=settings.bootstrap_admin_username,
                    email=f"{settings.bootstrap_admin_username}@local.invalid",
                    password_hash=hash_password(password),
                    role="admin",
                )
            )
            db.commit()
            record_audit(db, "system", "bootstrap_admin", settings.bootstrap_admin_username)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    # Fail fast: never start with an example/weak JWT secret.
    issue = jwt_secret_issue(get_settings().jwt_secret)
    if issue:
        raise RuntimeError(
            f"Refusing to start: {issue}. Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(48))\" "
            "and set JWT_SECRET in .env"
        )
    bootstrap_password = get_settings().bootstrap_admin_password
    if bootstrap_password and len(bootstrap_password) < 12:
        raise RuntimeError("Refusing to start: BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters")
    get_settings().ensure_directories()
    init_db()
    bootstrap_admin()
    from backend.tools.registry import tool_registry
    from backend.security.tokens import revoke_expired_sessions

    tool_registry.detect_all()
    revoke_expired_sessions()
    event_bus.set_loop(__import__("asyncio").get_running_loop())

    from backend.automation.scheduler import automation_scheduler

    # Never silently resume a job interrupted by a restart.
    automation_scheduler.recover_interrupted_jobs()
    automation_scheduler.start()
    log.info("app_started", extra={"event": "startup", "mode": get_settings().operation_mode})
    await event_bus.emit("system.started", {"mode": get_settings().operation_mode})
    yield
    automation_scheduler.stop()
    await event_bus.emit("system.stopped", {})
    log.info("app_stopped")


def create_app() -> FastAPI:
    app = FastAPI(
        title=get_settings().app_name,
        version="0.1.0",
        description="Autonomous, policy-governed network security auditing platform",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        # The API returns JSON only; keep the strict CSP away from Swagger UI pages.
        if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
            response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        return response

    @app.exception_handler(AppError)
    async def app_error_handler(_request: Request, exc: AppError):
        return JSONResponse(status_code=exc.status_code, content=exc.to_dict() and {"detail": exc.to_dict()})

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_request: Request, exc: RequestValidationError):
        # Pydantic ctx may contain Exception objects (e.g. ValueError from a custom
        # validator): make every field JSON-safe instead of failing with a 500.
        import json

        def _safe(value):
            try:
                json.dumps(value)
                return value
            except (TypeError, ValueError):
                return str(value)

        errors = []
        for err in exc.errors():
            item = dict(err)
            if isinstance(item.get("ctx"), dict):
                item["ctx"] = {k: _safe(v) for k, v in item["ctx"].items()}
            if "input" in item:
                item["input"] = _safe(item["input"])
            errors.append(item)
        return JSONResponse(
            status_code=422,
            content={"detail": {"code": "VALIDATION_ERROR", "message": "Request validation failed", "context": {"errors": errors}}},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_handler(_request: Request, exc: StarletteHTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": {"code": f"HTTP_{exc.status_code}", "message": str(exc.detail), "context": {}}},
        )

    from backend.api.routers import (
        admin,
        ai,
        assessments,
        assistant,
        authorization,
        automation,
        autonomy,
        backups,
        campaigns,
        dashboard,
        discovery,
        equipment,
        hosts,
        kali_tools,
        missions,
        monitoring,
        networks,
        privileges,
        remediation,
        reports,
        sbom,
        scans,
        security_intelligence,
        soc,
        system,
        tasks,
        terminal,
        tools,
        vulnerabilities,
    )

    for module in (
        admin,
        assistant,
        system,
        networks,
        privileges,
        dashboard,
        discovery,
        equipment,
        hosts,
        kali_tools,
        missions,
        tasks,
        tools,
        autonomy,
        assessments,
        authorization,
        automation,
        campaigns,
        scans,
        soc,
        remediation,
        sbom,
        security_intelligence,
        vulnerabilities,
        backups,
        monitoring,
        ai,
        reports,
    ):
        app.include_router(module.router)

    app.include_router(monitoring.ws_router)
    app.include_router(terminal.ws_router)
    app.include_router(system.root_router)
    return app


app = create_app()
