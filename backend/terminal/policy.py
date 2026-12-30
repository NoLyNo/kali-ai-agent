"""Terminal input policy: every submitted line is validated BEFORE reaching the PTY.

Choix de conception : le shell interactif ne doit jamais devenir un contournement de
l'exécuteur. Chaque segment de la ligne est analysé ; l'exécutable doit être un outil
enregistré (via le registre existant) ou une commande de lecture connue, sinon la ligne
entière est refusée. Les substitutions, redirections et arrière-plans sont interdits.
"""

from __future__ import annotations

import re
import shlex
from typing import Any

from sqlalchemy.orm import Session

from backend.security.authorization import authorization_engine
from backend.contracts.authorization import AuthorizationRequest

# Read-only commands with no side effect on the system state.
SAFE_READ_ONLY = frozenset(
    {
        "ls", "cat", "pwd", "echo", "whoami", "id", "uname", "df", "du", "free", "ps",
        "ip", "ss", "head", "tail", "wc", "sort", "uniq", "grep", "date", "uptime",
        "hostname", "which", "file", "lsof", "netstat", "route", "dig", "nslookup",
        "host", "arp", "env", "history",
        # shell builtins with no system impact
        "cd", "exit", "logout", "clear",
    }
)

SEGMENT_SPLIT = re.compile(r"\|\||&&|\||;|\n")
CATEGORY_RANK = {"A": 0, "B": 1, "C": 2, "D": 3}


# Flags opening a root shell / changing the identity or environment.
FORBIDDEN_SUDO_FLAGS = frozenset({"-i", "-s", "-S", "-E", "-u", "-g", "-U", "--login", "--shell", "--preserve-env"})


def _executables(line: str) -> tuple[list[str], str]:
    executables: list[str] = []
    for segment in SEGMENT_SPLIT.split(line):
        segment = segment.strip()
        if not segment:
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError as exc:
            return [], f"Ligne invalide (guillemets non fermés) : {exc}"
        # Skip leading VAR=value assignments.
        while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
            tokens.pop(0)
        if not tokens:
            continue
        if tokens[0] == "sudo":
            executables.append("sudo")
            rest = tokens[1:]
            while rest and rest[0].startswith("-"):
                flag = rest.pop(0)
                if flag in FORBIDDEN_SUDO_FLAGS or flag.split("=")[0] in FORBIDDEN_SUDO_FLAGS:
                    return [], f"Option sudo interdite : {flag} (shell root / identité / environnement)"
            if not rest:
                return [], "sudo sans commande explicite interdit"
            executables.append(rest[0])
            continue
        executables.append(tokens[0])
    return executables, ""


def validate_terminal_line(db: Session, user, line: str, approval_id: str | None = None) -> dict[str, Any]:
    """Return {allowed, reason, category, executables} - never executes anything."""
    stripped = (line or "").strip()
    if not stripped:
        return {"allowed": False, "reason": "Ligne vide", "category": "A", "executables": []}

    if re.search(r"\$\(|`", stripped):
        return {"allowed": False, "reason": "Substitution de commande interdite ($(...) ou backticks)", "category": "D", "executables": []}
    without_operators = SEGMENT_SPLIT.sub(" ", stripped).replace("2>&1", " ").replace("1>&2", " ")
    if any(operator in without_operators for operator in (">", "<", "&")):
        return {"allowed": False, "reason": "Redirections et exécution en arrière-plan interdites", "category": "D", "executables": []}

    executables, error = _executables(stripped)
    if error:
        return {"allowed": False, "reason": error, "category": "D", "executables": []}
    if not executables:
        return {"allowed": False, "reason": "Aucune commande détectée", "category": "A", "executables": []}

    from backend.tools.registry import tool_registry

    status_list = tool_registry.status()
    binary_to_tool: dict[str, str] = {}
    for status in status_list:
        if status["binary"] != "builtin":
            binary_to_tool.setdefault(status["binary"], status["name"])

    worst = "A"
    uses_sudo = "sudo" in executables
    decisions: list[dict[str, Any]] = []
    for executable in executables:
        if executable == "sudo":
            continue  # handled below: the inner command must itself be allowed
        tool_id = binary_to_tool.get(executable)
        if executable not in SAFE_READ_ONLY and tool_id is None:
            return {
                "allowed": False,
                "reason": f"Commande '{executable}' non autorisée : seuls les outils enregistrés et les commandes de lecture connues sont permis.",
                "category": "D",
                "executables": executables,
            }
        if tool_id is None:
            decisions.append({"executable": executable, "category": "A", "reason": "commande de lecture"})
            continue
        decision = authorization_engine.authorize(
            db,
            user=user,
            request=AuthorizationRequest(operation="terminal_command", tool_id=tool_id, approval_id=approval_id),
        )
        decisions.append({"executable": executable, "tool_id": tool_id, "category": decision.category, "allowed": decision.allowed, "reason": decision.reason})
        if CATEGORY_RANK[decision.category] > CATEGORY_RANK[worst]:
            worst = decision.category
        if not decision.allowed:
            return {"allowed": False, "reason": f"{executable} : {decision.reason}", "category": decision.category, "executables": executables, "decisions": decisions}

    if uses_sudo:
        # Privileged operation (level C): explicit approval required, and the
        # password is NEVER handled by the application (sudo -n only).
        sudo_decision = authorization_engine.authorize(
            db,
            user=user,
            request=AuthorizationRequest(operation="terminal_sudo", approval_id=approval_id),
        )
        decisions.append({"executable": "sudo", "category": sudo_decision.category, "allowed": sudo_decision.allowed, "reason": sudo_decision.reason})
        if CATEGORY_RANK[sudo_decision.category] > CATEGORY_RANK[worst]:
            worst = sudo_decision.category
        if not sudo_decision.allowed:
            return {
                "allowed": False,
                "reason": f"sudo : {sudo_decision.reason}. L'application ne saisit jamais votre mot de passe : authentifiez-vous dans le terminal local de la VM, puis fournissez un identifiant d'approbation si la politique l'exige.",
                "category": sudo_decision.category,
                "executables": executables,
                "decisions": decisions,
            }

    return {
        "allowed": True,
        "reason": f"Commande autorisée (niveau {worst})" + (" · sudo -n (aucun mot de passe capturé)" if uses_sudo else ""),
        "category": worst,
        "executables": executables,
        "decisions": decisions,
        "normalized": _normalize(line, uses_sudo),
    }


def _normalize(line: str, uses_sudo: bool) -> str:
    """Force non-interactive sudo so no password can ever transit the application."""
    if not uses_sudo:
        return line
    return re.sub(r"(^|\|\||&&|\||;)\s*sudo\s+", lambda m: f"{m.group(1)}sudo -n ", line)
