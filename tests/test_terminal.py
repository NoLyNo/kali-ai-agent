"""Controlled terminal (A): policy filter, WS auth/unavailability, PTY cleanup."""

from __future__ import annotations

import os

import pytest
from starlette.websockets import WebSocketDisconnect

from backend.database.base import get_session_factory
from backend.database.models import User
from backend.terminal.policy import validate_terminal_line


def test_terminal_policy_allows_read_only_and_refuses_dangerous():
    from tests.helpers import create_user

    create_user("terminal_admin", "admin", "TerminalAdmin123!")
    db = get_session_factory()()
    try:
        admin = db.query(User).filter(User.username == "terminal_admin").first()
        ok = validate_terminal_line(db, admin, "ls -la")
        assert ok["allowed"] is True
        assert ok["category"] == "A"

        refused = validate_terminal_line(db, admin, "rm -rf /")
        assert refused["allowed"] is False
        assert refused["category"] == "D"
        assert "rm" in refused["reason"]

        substitution = validate_terminal_line(db, admin, "echo $(whoami)")
        assert substitution["allowed"] is False
        assert "Substitution" in substitution["reason"]

        redirect = validate_terminal_line(db, admin, "ls > out.txt")
        assert redirect["allowed"] is False

        chain = validate_terminal_line(db, admin, "ls && toolxyz")
        assert chain["allowed"] is False
        assert "toolxyz" in chain["reason"]

        registered = validate_terminal_line(db, admin, "nmap -sn 127.0.0.1")
        assert registered["allowed"] is True
        assert registered["category"] in {"A", "B"}
        assert "nmap" in registered["executables"]
    finally:
        db.close()


def test_terminal_sudo_requires_approval_and_never_prompts():
    from backend.database.models import ApprovalRequest
    from tests.helpers import create_user

    create_user("terminal_sudo_admin", "admin", "TerminalAdmin123!")
    db = get_session_factory()()
    try:
        admin = db.query(User).filter(User.username == "terminal_sudo_admin").first()

        refused = validate_terminal_line(db, admin, "sudo nmap -sn 127.0.0.1")
        assert refused["allowed"] is False
        assert refused["category"] == "C"
        assert "approbation" in refused["reason"].lower()

        # The inner command is still validated before sudo is considered.
        dangerous = validate_terminal_line(db, admin, "sudo rm -rf /", approval_id="whatever")
        assert dangerous["allowed"] is False
        assert dangerous["category"] == "D"

        # Root-shell flags are refused even with an approval.
        for line in ("sudo -i", "sudo -s", "sudo -u root bash", "sudo -E bash"):
            decision = validate_terminal_line(db, admin, line, approval_id="whatever")
            assert decision["allowed"] is False, line

        approval = ApprovalRequest(
            action_type="terminal_sudo",
            target_type="terminal",
            target_id="terminal_sudo_admin",
            justification="Test",
            payload={},
            status="approved",
            requested_by="terminal_sudo_admin",
            decided_by="admin",
        )
        db.add(approval)
        db.commit()
        db.refresh(approval)

        allowed = validate_terminal_line(db, admin, "sudo nmap -sn 127.0.0.1", approval_id=approval.id)
        assert allowed["allowed"] is True
        assert allowed["normalized"].startswith("sudo -n "), allowed
    finally:
        db.close()


def test_terminal_policy_respects_rbac():
    from tests.helpers import create_user

    create_user("viewer_term", "viewer")
    db = get_session_factory()()
    try:
        viewer = db.query(User).filter(User.username == "viewer_term").first()
        denied = validate_terminal_line(db, viewer, "nmap -sn 127.0.0.1")
        assert denied["allowed"] is False
        assert "scan" in denied["reason"]
        # Read-only commands stay allowed for a viewer.
        assert validate_terminal_line(db, viewer, "ls")["allowed"] is True
    finally:
        db.close()


def test_terminal_ws_requires_auth(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/terminal"):
            pass


@pytest.mark.skipif(os.name != "nt", reason="PTY natif requis (Linux)")
def test_terminal_ws_declares_unavailable_on_windows(client, admin_token):
    with client.websocket_connect("/ws/terminal", subprotocols=["bearer", admin_token]) as ws:
        message = ws.receive_json()
        assert message["type"] == "unavailable"
        assert "Linux" in message["reason"]
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()


@pytest.mark.skipif(os.name == "nt", reason="PTY POSIX uniquement")
def test_pty_session_cleanup_kills_process(client, admin_token):
    import time

    import psutil

    from backend.terminal.session import TerminalSession

    db = get_session_factory()()
    try:
        admin = db.query(User).filter(User.username == "admin").first()
        session = TerminalSession(db, admin)
        started = session.start()
        assert started["started"] is True
        pid = started["pid"]
        assert psutil.pid_exists(pid)
        session.close()
        deadline = time.monotonic() + 5
        while psutil.pid_exists(pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not psutil.pid_exists(pid), "le processus PTY doit être tué à la fermeture"
    finally:
        db.close()
