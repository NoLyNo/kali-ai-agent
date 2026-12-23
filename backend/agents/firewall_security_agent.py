"""11. Firewall Security Agent: exposure analysis and saved firewall config audit."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.backups.diff import audit_config_security
from backend.core.config import BACKUP_DIR
from backend.database.models import ConfigBackup, Host, Service
from backend.security.secrets import read_encrypted

PORT_SEVERITY = {
    23: "critical", 21: "high", 445: "high", 3389: "high", 3306: "high", 5432: "high",
    161: "medium", 22: "medium", 80: "medium", 8080: "medium", 139: "medium",
    443: "low", 8443: "low",
}


class FirewallSecurityAgent(BaseAgent):
    name = "FirewallSecurityAgent"
    actions = ("analyze_exposure", "audit_saved_config")
    required_permission = "read"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        if message.action == "analyze_exposure":
            return self._exposure(db)
        return self._audit_config(db)

    def _exposure(self, db: Session) -> dict[str, Any]:
        ips = {h.id: h.ip for h in db.query(Host).all()}
        services = db.query(Service).filter(Service.state == "open").all()
        rows = [
            {
                "ip": ips.get(s.host_id, "?"),
                "port": s.port,
                "protocol": s.protocol,
                "name": s.name,
                "severity": PORT_SEVERITY.get(s.port, "low"),
            }
            for s in services
        ]
        rows.sort(key=lambda r: {"critical": 0, "high": 1, "medium": 2, "low": 3}[r["severity"]])
        counts: dict[str, int] = {}
        for row in rows:
            counts[row["severity"]] = counts.get(row["severity"], 0) + 1
        return {
            "exposed_services": rows[:50],
            "counts": counts,
            "findings": [f"{row['ip']}:{row['port']} ({row['name'] or 'service'}) exposé, gravité {row['severity']}" for row in rows[:5]],
            "note": "Exposition observée par scan réel : ce n'est pas une preuve d'exploitabilité.",
            "recommendation": "Filtrer les ports non nécessaires au niveau du pare-feu et restreindre aux sources légitimes.",
        }

    def _audit_config(self, db: Session) -> dict[str, Any]:
        backups = db.query(ConfigBackup).filter(ConfigBackup.status == "ok").order_by(ConfigBackup.created_at.desc()).limit(5).all()
        results = []
        for backup in backups:
            try:
                text = read_encrypted(BACKUP_DIR / backup.encrypted_path).decode("utf-8", errors="replace")
            except (ValueError, OSError):
                continue
            findings = audit_config_security(text, vendor=backup.vendor_adapter)
            results.append(
                {
                    "backup_id": backup.id,
                    "vendor": backup.vendor_adapter,
                    "findings": len(findings),
                    "items": [{"severity": f["severity"], "rule": f["rule"], "detail": f["detail"][:200]} for f in findings[:5]],
                }
            )
        if not results:
            return {"status": "unavailable", "reason": "Aucune sauvegarde de configuration exploitable : collectez d'abord une configuration."}
        return {"status": "ok", "audited_backups": len(results), "results": results, "note": "Analyse des configurations sauvegardées, chiffrées et déchiffrées localement."}
