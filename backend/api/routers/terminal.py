"""Terminal WebSocket: live PTY session with policy-filtered input and guaranteed cleanup."""

from __future__ import annotations

import asyncio
import os

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from backend.core.errors import Unauthorized
from backend.database.base import get_session_factory
from backend.database.models import User
from backend.security.ratelimit import SlidingWindowLimiter
from backend.security.tokens import decode_token

ws_router = APIRouter()
terminal_limiter = SlidingWindowLimiter(max_attempts=20, window_seconds=60)


@ws_router.websocket("/ws/terminal")
async def terminal_ws(websocket: WebSocket):
    protocols = [p.strip() for p in (websocket.headers.get("sec-websocket-protocol") or "").split(",") if p.strip()]
    token = ""
    subprotocol: str | None = None
    if len(protocols) >= 2 and protocols[0].lower() == "bearer":
        token = protocols[1]
        subprotocol = "bearer"
    token = token or websocket.query_params.get("token", "")
    if not token:
        await websocket.close(code=1008, reason="Missing authentication token")
        return
    try:
        claims = decode_token(token)
    except Unauthorized:
        await websocket.close(code=1008, reason="Invalid token")
        return

    db = get_session_factory()()
    try:
        user = db.get(User, claims.get("sub"))
        if user is None or not user.is_active:
            await websocket.close(code=1008, reason="User inactive")
            return

        allowed, _ = terminal_limiter.check(f"terminal|{user.username}")
        if not allowed:
            await websocket.close(code=1013, reason="Rate limit atteint")
            return
        terminal_limiter.fail(f"terminal|{user.username}")

        await websocket.accept(subprotocol=subprotocol)

        if os.name == "nt":
            await websocket.send_json({"type": "unavailable", "reason": "PTY natif requis : terminal disponible uniquement sur l'hôte Linux (Kali)"})
            await websocket.close(code=1000)
            return

        from backend.terminal.session import TerminalSession

        from backend.agents.lifecycle import agent_lifecycle

        if not agent_lifecycle.is_running(db):
            await websocket.send_json({"type": "unavailable", "reason": "Agent arrêté : démarrez-le avant d'ouvrir une session terminal."})
            await websocket.close(code=1000)
            return

        session = TerminalSession(db, user)
        started = session.start()
        if not started["started"]:
            await websocket.send_json({"type": "unavailable", "reason": started["reason"]})
            await websocket.close(code=1000)
            return
        from backend.terminal.registry import register, unregister

        register(session)
        await websocket.send_json({"type": "ready", "session_id": session.session_id, "shell": session.shell, "pid": session.pid})

        async def pump_output() -> None:
            while True:
                data = await asyncio.to_thread(session.read, 0.3)
                if data:
                    await websocket.send_json({"type": "output", "data": data})
                elif session.expired():
                    await websocket.send_json({"type": "closed", "reason": "timeout d'inactivité"})
                    return

        output_task = asyncio.create_task(pump_output())
        try:
            while True:
                message = await websocket.receive_json()
                kind = message.get("type")
                if kind == "input":
                    decision = await asyncio.to_thread(session.submit, str(message.get("data", "")), message.get("approval_id"))
                    await websocket.send_json({"type": "policy", "allowed": decision["allowed"], "category": decision["category"], "reason": decision["reason"]})
                elif kind == "resize":
                    session.resize(int(message.get("rows", 24)), int(message.get("cols", 80)))
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            output_task.cancel()
            from backend.terminal.registry import unregister

            unregister(session.session_id)
            session.close()  # kills the process group and closes the fd
    finally:
        db.close()
