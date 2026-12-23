"""Professional HTML and PDF audit reports generated from real database records.

Every value in a report comes from persisted, validated data. Nothing is invented:
missing data is shown as "Aucune donnée" and every vulnerability carries its
verification status and evidence basis.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.flowables import HRFlowable
from sqlalchemy.orm import Session

from backend.core.config import REPORT_DIR, get_settings
from backend.core.events import event_bus
from backend.database.models import (
    Alert,
    AuditLog,
    ConfigBackup,
    ConfigDiff,
    Finding,
    Host,
    Recommendation,
    Report,
    ScanResult,
    Service,
    ToolInvocation,
)
from backend.security.policy import policy_guard

TEMPLATE_DIR = Path(__file__).parent / "templates"
jinja = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=select_autoescape(["html", "j2"]))

APP_NAME = "KALI AI Network Security Agent"
CLASSIFICATION = "DIFFUSION RESTREINTE"

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_LABELS = {"critical": "Critique", "high": "Élevée", "medium": "Moyenne", "low": "Faible", "info": "Information"}
SEVERITY_WEIGHTS = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
STATUS_LABELS = {
    "confirmed": "Confirmée (preuve d'outil)",
    "potential": "Potentielle (correspondance)",
    "unverified": "Non vérifiée",
    "false_positive": "Faux positif",
    "accepted_risk": "Risque accepté (justifié)",
    "remediated": "Corrigée (vérifiée)",
}


def _human_date(dt: datetime) -> str:
    return dt.strftime("%d/%m/%Y à %H:%M UTC")


def _fmt(value: Any, default: str = "—") -> str:
    if value is None or value == "":
        return default
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def compute_risk(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic, documented indicator (not a certified risk metric)."""
    score = 0
    for f in findings:
        if f["status"] == "false_positive":
            continue
        score += SEVERITY_WEIGHTS.get(f["severity"], 0)
    kev = any(f["kev"] and f["status"] != "false_positive" for f in findings)
    confirmed = any(f["status"] == "confirmed" for f in findings)
    if kev:
        score += 10
    if confirmed:
        score += 5
    score = min(100, score)
    if score >= 70:
        level, color = "Critique", "#dc2626"
    elif score >= 45:
        level, color = "Élevé", "#ea580c"
    elif score >= 20:
        level, color = "Moyen", "#d97706"
    elif score > 0:
        level, color = "Faible", "#0284c7"
    else:
        level, color = "Nul", "#16a34a"
    return {
        "score": score,
        "level": level,
        "color": color,
        "formula": "Somme pondérée des findings (critique=25, élevée=10, moyenne=4, faible=1, hors faux positifs) + 10 si CISA KEV + 5 si preuve confirmée, plafonnée à 100.",
        "kev": kev,
        "confirmed": confirmed,
    }


def collect_report_data(db: Session, title: str, actor: str = "system", report_id: str | None = None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    hosts = db.query(Host).order_by(Host.ip).all()
    host_ips = {h.id: h.ip for h in hosts}
    findings_db = db.query(Finding).order_by(Finding.cvss_score.desc()).all()
    alerts = db.query(Alert).filter(Alert.status == "open").all()
    backups = db.query(ConfigBackup).order_by(ConfigBackup.created_at.desc()).all()
    recommendations = db.query(Recommendation).order_by(Recommendation.priority, Recommendation.created_at.desc()).all()
    services = db.query(Service).all()
    scan_tools = sorted({row.tool for row in db.query(ScanResult).all() if row.tool})
    audit_entries = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(15).all()
    diffs = db.query(ConfigDiff).all()

    findings = [
        {
            "id": f.id,
            "ip": host_ips.get(f.host_id, "—"),
            "cve_id": f.cve_id,
            "title": f.title,
            "description": (f.description or "")[:1200],
            "severity": f.severity,
            "severity_label": SEVERITY_LABELS.get(f.severity, f.severity),
            "cvss_score": f.cvss_score,
            "epss_score": f.epss_score,
            "kev": bool(f.kev),
            "status": f.status,
            "status_label": STATUS_LABELS.get(f.status, f.status),
            "source": f.source,
            "detected_version": f.detected_version,
            "recommended_fix": f.recommended_fix,
            "verified_by": f.verified_by,
            "evidence_basis": (f.evidence or {}).get("basis", "preuve non détaillée"),
        }
        for f in findings_db
    ]
    severity_counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEVERITY_ORDER}
    status_counts = {st: sum(1 for f in findings if f["status"] == st) for st in STATUS_LABELS}
    risk = compute_risk(findings)
    ports_by_host: dict[str, list[str]] = {}
    for s in services:
        if s.state == "open":
            ports_by_host.setdefault(host_ips.get(s.host_id, "?"), []).append(str(s.port))

    from backend.tools.registry import tool_registry

    tool_status = tool_registry.status()

    key_points: list[str] = []
    if risk["kev"]:
        key_points.append("Au moins un finding correspond à une vulnérabilité du catalogue CISA KEV (exploitation connue) : prioriser immédiatement.")
    if severity_counts["critical"]:
        key_points.append(f"{severity_counts['critical']} finding(s) critique(s) à traiter en priorité P1.")
    if status_counts.get("potential"):
        key_points.append(
            f"{status_counts['potential']} finding(s) potentiels reposent sur une correspondance version/bannière : à confirmer par un outil dédié avant toute remédiation définitive."
        )
    if not hosts:
        key_points.append("Aucun équipement n'a encore été découvert : l'inventaire est vide, aucune conclusion réseau ne peut être tirée.")
    if not key_points:
        key_points.append("Aucun risque majeur enregistré à cette date dans le périmètre autorisé.")

    return {
        "key_points": key_points,
        "app_name": APP_NAME,
        "classification": CLASSIFICATION,
        "report_id": report_id or "—",
        "title": title,
        "generated_at": now.isoformat(),
        "generated_at_human": _human_date(now),
        "generated_by": actor,
        "mode": policy_guard.mode,
        "passive_only": get_settings().passive_only,
        "authorized": [str(n) for n in get_settings().authorized_cidrs()],
        "risk": risk,
        "severity_counts": severity_counts,
        "severity_labels": SEVERITY_LABELS,
        "status_counts": status_counts,
        "summary": {
            "hosts": len(hosts),
            "services": len(services),
            "findings": len(findings),
            "alerts": len(alerts),
            "backups": len(backups),
            "backups_ok": sum(1 for b in backups if b.status == "ok"),
            "recommendations": len(recommendations),
            "tool_invocations": db.query(ToolInvocation).count(),
            "config_diffs": len(diffs),
            "config_anomalies": sum(len(d.anomalies or []) for d in diffs),
        },
        "tools_used": scan_tools,
        "hosts": [
            {
                "ip": h.ip,
                "mac": h.mac,
                "hostname": h.hostname,
                "vendor": h.vendor,
                "os_guess": h.os_guess,
                "status": h.status,
                "source": h.discovery_source,
                "ports": ", ".join(sorted(ports_by_host.get(h.ip, []), key=lambda p: int(p))) or "—",
                "last_seen": h.last_seen.isoformat() if h.last_seen else None,
            }
            for h in hosts
        ],
        "findings": findings,
        "alerts": [
            {"rule_id": a.rule_id, "severity": a.severity, "severity_label": SEVERITY_LABELS.get(a.severity, a.severity), "description": a.description}
            for a in alerts
        ],
        "backups": [
            {
                "id": b.id,
                "ip": host_ips.get(b.host_id, "—"),
                "vendor_adapter": b.vendor_adapter,
                "protocol": b.protocol,
                "status": b.status,
                "byte_size": b.byte_size,
                "sha256": b.sha256,
                "created_at": b.created_at.isoformat() if b.created_at else None,
            }
            for b in backups
        ],
        "config_anomalies": [
            {"type": item.get("type"), "severity": item.get("severity"), "line": item.get("line"), "backup_id": d.backup_id}
            for d in diffs
            for item in (d.anomalies or [])
        ][:20],
        "recommendations": [
            {
                "priority": r.priority,
                "title": r.title,
                "severity": r.severity,
                "solution": r.solution,
                "potential_impact": r.potential_impact,
                "rollback_procedure": r.rollback_procedure,
                "approved": r.approved,
                "sources": r.sources,
            }
            for r in recommendations
        ],
        "tools": [
            {"name": t["name"], "binary": t["binary"], "category": t["category"], "available": t["available"], "reason": t["reason"]}
            for t in tool_status
        ],
        "audit_trail": [
            {"created_at": e.created_at.isoformat() if e.created_at else None, "actor": e.actor, "action": e.action, "outcome": e.outcome}
            for e in audit_entries
        ],
    }


# ───────────────────────────── PDF ─────────────────────────────

PAGE_W, PAGE_H = A4
MARGIN = 18 * mm
CONTENT_W = PAGE_W - 2 * MARGIN

NAVY = colors.HexColor("#0f172a")
BLUE = colors.HexColor("#1d4ed8")
SKY = colors.HexColor("#38bdf8")
SLATE = colors.HexColor("#475569")
LIGHT = colors.HexColor("#e2e8f0")
ROW_ALT = colors.HexColor("#f1f5f9")
SEVERITY_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#0284c7"),
    "info": colors.HexColor("#64748b"),
}


def _styles() -> dict[str, ParagraphStyle]:
    return {
        "title": ParagraphStyle("TitleX", fontName="Helvetica-Bold", fontSize=26, leading=32, textColor=colors.white),
        "subtitle": ParagraphStyle("SubX", fontName="Helvetica", fontSize=12, leading=16, textColor=colors.HexColor("#cbd5e1")),
        "cover_kicker": ParagraphStyle("CoverKicker", fontName="Helvetica-Bold", fontSize=9, leading=12, textColor=SKY),
        "h1": ParagraphStyle("H1X", fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=NAVY, spaceBefore=6, spaceAfter=4),
        "h2": ParagraphStyle("H2X", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=BLUE, spaceBefore=8, spaceAfter=3),
        "body": ParagraphStyle("BodyX", fontName="Helvetica", fontSize=8.8, leading=12.5, textColor=colors.HexColor("#1e293b"), alignment=TA_LEFT),
        "small": ParagraphStyle("SmallX", fontName="Helvetica", fontSize=7.6, leading=10.5, textColor=SLATE),
        "meta": ParagraphStyle("MetaX", fontName="Helvetica", fontSize=8.4, leading=12, textColor=SLATE),
        "cell": ParagraphStyle("CellX", fontName="Helvetica", fontSize=7.3, leading=9.4, textColor=colors.HexColor("#0f172a")),
        "cell_cjk": ParagraphStyle("CellCJK", fontName="Helvetica", fontSize=7.0, leading=9.0, textColor=colors.HexColor("#0f172a"), wordWrap="CJK"),
        "cell_head": ParagraphStyle("CellHead", fontName="Helvetica-Bold", fontSize=7.4, leading=9.6, textColor=colors.white),
        "risk": ParagraphStyle("Risk", fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=colors.white),
        "risk_label": ParagraphStyle("RiskLabel", fontName="Helvetica-Bold", fontSize=9, leading=12, textColor=colors.white),
        "notoc": ParagraphStyle("NoToc", fontName="Helvetica", fontSize=8.4, leading=12, textColor=colors.HexColor("#334155")),
    }


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(_escape(text), style)


def _escape(value: Any) -> str:
    text = _fmt(value, "")
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class NumberedCanvas(canvas.Canvas):
    """Canvas that prints 'Page X / Y' and a footer on every page."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []

    def showPage(self) -> None:  # noqa: N802 - reportlab API
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total)
            super().showPage()
        super().save()

    def _draw_footer(self, total: int) -> None:
        self.saveState()
        self.setStrokeColor(LIGHT)
        self.setLineWidth(0.5)
        self.line(MARGIN, 13 * mm, PAGE_W - MARGIN, 13 * mm)
        self.setFont("Helvetica", 7.2)
        self.setFillColor(SLATE)
        self.drawString(MARGIN, 9 * mm, f"{APP_NAME} · Rapport d'audit · {CLASSIFICATION}")
        self.drawRightString(PAGE_W - MARGIN, 9 * mm, f"Page {self._pageNumber} / {total}")
        self.restoreState()


def _draw_header(canv: canvas.Canvas, doc: Any) -> None:
    canv.saveState()
    canv.setFont("Helvetica-Bold", 7.4)
    canv.setFillColor(SLATE)
    canv.drawString(MARGIN, PAGE_H - 11 * mm, APP_NAME)
    canv.drawRightString(PAGE_W - MARGIN, PAGE_H - 11 * mm, CLASSIFICATION)
    canv.setStrokeColor(LIGHT)
    canv.setLineWidth(0.5)
    canv.line(MARGIN, PAGE_H - 13 * mm, PAGE_W - MARGIN, PAGE_H - 13 * mm)
    canv.restoreState()


def _table(
    headers: list[str],
    rows: list[list[Any]],
    widths: list[float],
    st: dict[str, ParagraphStyle],
    severity_col: int | None = None,
    empty_text: str = "Aucune donnée enregistrée.",
) -> Table:
    head = [Paragraph(_escape(h), st["cell_head"]) for h in headers]
    body: list[list[Any]] = []
    severities: list[str | None] = []
    for row in rows:
        cells: list[Any] = []
        sev: str | None = None
        for idx, value in enumerate(row):
            if severity_col is not None and idx == severity_col and isinstance(value, str) and value in SEVERITY_COLORS:
                sev = value
                cells.append(Paragraph(_escape(SEVERITY_LABELS.get(value, value)), st["cell"]))
            elif isinstance(value, Paragraph):
                cells.append(value)
            else:
                cells.append(Paragraph(_escape(value), st["cell"]))
        body.append(cells)
        severities.append(sev)
    if not body:
        body = [[Paragraph(_escape(empty_text), st["small"])] + [""] * (len(headers) - 1)]
        severities = [None]
    data = [head] + body
    table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    commands: list[tuple] = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    for idx in range(1, len(data)):
        if idx % 2 == 0:
            commands.append(("BACKGROUND", (0, idx), (-1, idx), ROW_ALT))
    if severity_col is not None:
        for idx, sev in enumerate(severities, start=1):
            if sev:
                commands.append(("BACKGROUND", (severity_col, idx), (severity_col, idx), SEVERITY_COLORS[sev]))
                commands.append(("TEXTCOLOR", (severity_col, idx), (severity_col, idx), colors.white))
    table.setStyle(TableStyle(commands))
    return table


def _section_title(number: str, title: str, st: dict[str, ParagraphStyle]) -> list[Any]:
    return [
        Paragraph(f"{number}. {_escape(title)}", st["h1"]),
        HRFlowable(width="100%", thickness=1.1, color=SKY, spaceBefore=1, spaceAfter=6),
    ]


def _render_pdf(data: dict[str, Any], path: Path) -> None:
    st = _styles()
    doc = BaseDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=20 * mm,
        bottomMargin=18 * mm,
        title=data["title"],
        author=data["app_name"],
        subject="Rapport d'audit de sécurité",
    )
    frame = Frame(MARGIN, 18 * mm, CONTENT_W, PAGE_H - 38 * mm, id="main")
    doc.addPageTemplates(
        [
            PageTemplate(id="cover", frames=[Frame(MARGIN, 18 * mm, CONTENT_W, PAGE_H - 36 * mm, id="cover")], onPage=lambda c, d: None),
            PageTemplate(id="body", frames=[frame], onPage=_draw_header),
        ]
    )

    risk = data["risk"]
    s = data["summary"]
    elements: list[Any] = []

    # ── Cover ──
    elements.append(Spacer(1, 30 * mm))
    cover = Table(
        [
            [Paragraph("RAPPORT D'AUDIT DE SÉCURITÉ", st["cover_kicker"])],
            [Paragraph(_escape(data["title"]), st["title"])],
            [Paragraph("Infrastructures réseau autorisées · Analyse fondée sur des données réelles", st["subtitle"])],
        ],
        colWidths=[CONTENT_W],
    )
    cover.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                ("LEFTPADDING", (0, 0), (-1, -1), 16),
                ("RIGHTPADDING", (0, 0), (-1, -1), 16),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
            ]
        )
    )
    elements.append(cover)
    elements.append(Spacer(1, 8 * mm))

    meta_rows = [
        ["Identifiant du rapport", data["report_id"]],
        ["Date de génération", data["generated_at_human"]],
        ["Généré par", data["generated_by"]],
        ["Mode d'exploitation", f"{data['mode']} (passif uniquement : {'oui' if data['passive_only'] else 'non'})"],
        ["Périmètre autorisé", ", ".join(data["authorized"])],
        ["Classification", f"{data['classification']} · Ne pas diffuser sans autorisation"],
    ]
    meta = Table([[Paragraph(_escape(k), st["cell_head"]), Paragraph(_escape(v), st["cell"])] for k, v in meta_rows], colWidths=[50 * mm, CONTENT_W - 50 * mm])
    meta.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e8eefc")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    elements.append(meta)
    elements.append(Spacer(1, 10 * mm))
    elements.append(
        _p(
            "Ce rapport a été produit automatiquement à partir de la base de données locale de la plateforme. "
            "Il ne contient aucune donnée fictive : chaque vulnérabilité indique son statut de vérification et sa base de preuve, "
            "et les outils indisponibles sont explicitement déclarés. Toute action corrective doit être validée par un humain.",
            st["small"],
        )
    )

    # ── Executive summary (same page flow) ──
    elements.append(PageBreak())
    elements += _section_title("1", "Synthèse exécutive", st)

    risk_box = Table(
        [
            [
                Paragraph(f"INDICE DE RISQUE<br/>{risk['score']}/100", st["risk_label"]),
                Paragraph(f"{risk['level']}", st["risk"]),
            ]
        ],
        colWidths=[CONTENT_W * 0.55, CONTENT_W * 0.45],
    )
    risk_box.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(risk["color"])),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    elements.append(risk_box)
    elements.append(Spacer(1, 3 * mm))
    elements.append(_p(f"Formule : {risk['formula']}", st["small"]))
    elements.append(Spacer(1, 4 * mm))

    kpi_rows = [
        ["Équipements découverts", str(s["hosts"]), "Services ouverts", str(s["services"])],
        ["Findings enregistrés", str(s["findings"]), "Alertes ouvertes", str(s["alerts"])],
        ["Sauvegardes OK / total", f"{s['backups_ok']} / {s['backups']}", "Recommandations", str(s["recommendations"])],
        ["Exécutions d'outils journalisées", str(s["tool_invocations"]), "Anomalies de configuration", str(s["config_anomalies"])],
    ]
    kpi = Table([[Paragraph(_escape(c), st["cell"]) for c in row] for row in kpi_rows], colWidths=[42 * mm, 25 * mm, 42 * mm, CONTENT_W - 109 * mm])
    kpi.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e8eefc")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#e8eefc")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.4),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    elements.append(kpi)
    elements.append(Spacer(1, 5 * mm))

    elements.append(Paragraph("Répartition des findings par sévérité", st["h2"]))
    sev_rows = [[sev, SEVERITY_LABELS[sev], str(data["severity_counts"][sev])] for sev in SEVERITY_ORDER]
    sev_table = _table(["Sévérité", "Libellé", "Nombre"], sev_rows, [30 * mm, 55 * mm, CONTENT_W - 85 * mm], st, severity_col=0)
    elements.append(sev_table)
    elements.append(Spacer(1, 3 * mm))
    elements.append(
        _p(
            "Statuts de vérification : "
            + " · ".join(f"{STATUS_LABELS[st_k]}={count}" for st_k, count in data["status_counts"].items()),
            st["small"],
        )
    )
    elements.append(Spacer(1, 4 * mm))

    for point in data["key_points"]:
        elements.append(_p(f"• {point}", st["body"]))
    elements.append(PageBreak())

    # ── Scope / methodology ──
    elements += _section_title("2", "Périmètre et méthodologie", st)
    elements.append(_p("Périmètre d'autorisation", st["h2"]))
    for net in data["authorized"]:
        elements.append(_p(f"• {net}", st["body"]))
    elements.append(Spacer(1, 2 * mm))
    elements.append(
        _p(
            "Toute cible hors de ces plages est refusée par la politique de sécurité de la plateforme (refus journalisé). "
            "Aucune donnée n'a été collectée hors périmètre.",
            st["small"],
        )
    )
    elements.append(_p("Méthodologie appliquée", st["h2"]))
    methodology = [
        "Découverte des équipements et inventaire des services ouverts dans le périmètre autorisé.",
        "Corrélation des services détectés avec les bases CVE (NVD), le catalogue CISA KEV et les scores EPSS.",
        "Collecte et analyse des configurations des équipements (différentiel, anomalies, paramètres faibles).",
        "Évaluation des règles de détection et consolidation des alertes.",
        "Production de recommandations structurées : risque, priorité, procédure technique, impact et retour arrière.",
    ]
    for item in methodology:
        elements.append(_p(f"• {item}", st["body"]))
    elements.append(Spacer(1, 2 * mm))
    elements.append(
        _p(
            f"Outils ayant réellement produit des résultats enregistrés : {', '.join(data['tools_used']) if data['tools_used'] else 'aucun outil de scan externe n’a encore été exécuté avec succès'}. "
            "Les outils indisponibles sur l'hôte d'exécution sont déclarés en annexe A et n'ont produit aucune donnée simulée.",
            st["small"],
        )
    )

    # ── Inventory ──
    elements += _section_title("3", "Inventaire des équipements", st)
    elements.append(
        _table(
            ["IP", "MAC", "Nom", "Constructeur", "OS", "Ports ouverts", "Statut", "Source"],
            [[h["ip"], h["mac"], h["hostname"], h["vendor"], h["os_guess"], h["ports"], h["status"], h["source"]] for h in data["hosts"]],
            [24 * mm, 24 * mm, 26 * mm, 22 * mm, 22 * mm, 24 * mm, 16 * mm, CONTENT_W - 158 * mm],
            st,
            empty_text="Aucun équipement découvert dans le périmètre autorisé.",
        )
    )

    # ── Findings ──
    elements += _section_title("4", "Vulnérabilités et findings", st)
    if data["findings"]:
        elements.append(
            _p(
                "Le statut de vérification est déterminant : « Confirmée » exige une preuve d'outil vérifiable ; "
                "« Potentielle » résulte d'une correspondance version/bannière et ne prouve pas l'exploitabilité.",
                st["small"],
            )
        )
        elements.append(Spacer(1, 2 * mm))
    elements.append(
        _table(
            ["IP", "Vulnérabilité", "Sévérité", "CVSS", "EPSS", "KEV", "Statut", "Base de preuve"],
            [
                [
                    f["ip"],
                    f["title"],
                    f["severity"],
                    _fmt(f["cvss_score"]),
                    _fmt(f["epss_score"]),
                    "OUI" if f["kev"] else "Non",
                    f["status_label"],
                    f["evidence_basis"],
                ]
                for f in data["findings"]
            ],
            [20 * mm, 44 * mm, 16 * mm, 10 * mm, 10 * mm, 9 * mm, 25 * mm, CONTENT_W - 134 * mm],
            st,
            severity_col=2,
            empty_text="Aucun finding enregistré.",
        )
    )
    if data["findings"]:
        elements.append(Spacer(1, 4 * mm))
        elements.append(Paragraph("Détail des findings", st["h2"]))
        for f in data["findings"][:10]:
            block = [
                Paragraph(
                    f"<b>{_escape(f['title'])}</b> · {_escape(f['ip'])} · {_escape(SEVERITY_LABELS.get(f['severity'], f['severity']))} · statut : {_escape(f['status_label'])}",
                    st["body"],
                )
            ]
            if f["description"]:
                block.append(_p(f["description"][:500], st["small"]))
            if f["recommended_fix"]:
                block.append(_p(f"Correctif recommandé : {f['recommended_fix'][:300]}", st["small"]))
            elements.append(Spacer(1, 2 * mm))
            elements.extend(block)
            elements.append(HRFlowable(width="100%", thickness=0.3, color=LIGHT, spaceBefore=2, spaceAfter=4))

    # ── Configurations ──
    elements += _section_title("5", "Sauvegardes et audit de configuration", st)
    elements.append(
        _table(
            ["IP", "Adaptateur", "Protocole", "Statut", "Taille (o)", "SHA-256", "Date"],
            [[b["ip"], b["vendor_adapter"], b["protocol"], b["status"], str(b["byte_size"]), b["sha256"][:24] + "…", (b["created_at"] or "")[:19]] for b in data["backups"]],
            [20 * mm, 22 * mm, 15 * mm, 13 * mm, 14 * mm, 32 * mm, CONTENT_W - 116 * mm],
            st,
            empty_text="Aucune sauvegarde de configuration enregistrée.",
        )
    )
    if data["config_anomalies"]:
        elements.append(Spacer(1, 3 * mm))
        elements.append(Paragraph("Anomalies détectées dans les différentiels", st["h2"]))
        elements.append(
            _table(
                ["Type", "Sévérité", "Élément"],
                [[a["type"], a["severity"] or "info", a["line"]] for a in data["config_anomalies"]],
                [45 * mm, 20 * mm, CONTENT_W - 65 * mm],
                st,
                severity_col=1,
            )
        )

    # ── Alerts ──
    elements += _section_title("6", "Alertes ouvertes", st)
    elements.append(
        _table(
            ["Règle", "Sévérité", "Description"],
            [[a["rule_id"], a["severity"], a["description"]] for a in data["alerts"]],
            [30 * mm, 18 * mm, CONTENT_W - 48 * mm],
            st,
            severity_col=1,
            empty_text="Aucune alerte ouverte.",
        )
    )

    # ── Recommendations ──
    elements += _section_title("7", "Plan de remédiation recommandé", st)
    if data["recommendations"]:
        elements.append(
            _p(
                "Chaque action est soumise à une approbation humaine. Ne jamais appliquer un correctif sans sauvegarde préalable et procédure de retour arrière validée.",
                st["small"],
            )
        )
        elements.append(Spacer(1, 2 * mm))
    elements.append(
        _table(
            ["Prio.", "Titre", "Solution", "Impact potentiel", "Retour arrière"],
            [
                [r["priority"], r["title"], r["solution"][:260], r["potential_impact"][:180], r["rollback_procedure"][:180]]
                for r in data["recommendations"]
            ],
            [12 * mm, 34 * mm, 50 * mm, 39 * mm, CONTENT_W - 135 * mm],
            st,
            empty_text="Aucune recommandation générée.",
        )
    )
    elements.append(PageBreak())

    # ── Annexes ──
    elements += _section_title("A", "Annexe A · Disponibilité réelle des outils", st)
    elements.append(
        _table(
            ["Outil", "Binaire", "Catégorie", "Disponible", "Raison"],
            [[t["name"], t["binary"], t["category"], "OUI" if t["available"] else "NON", t["reason"] or "—"] for t in data["tools"]],
            [28 * mm, 20 * mm, 17 * mm, 15 * mm, CONTENT_W - 80 * mm],
            st,
        )
    )
    elements += _section_title("B", "Annexe B · Traçabilité (dernières actions)", st)
    elements.append(
        _table(
            ["Horodatage", "Acteur", "Action", "Résultat"],
            [[(e["created_at"] or "")[:19], e["actor"], e["action"], e["outcome"]] for e in data["audit_trail"]],
            [34 * mm, 22 * mm, 50 * mm, CONTENT_W - 106 * mm],
            st,
            empty_text="Aucune entrée d'audit.",
        )
    )
    elements += _section_title("C", "Annexe C · Limites et avertissement", st)
    for text in [
        "Rapport produit automatiquement à partir des données réellement persistées : aucune donnée n'est extrapolée.",
        "Une correspondance de version ou de bannière n'est jamais une preuve d'exploitabilité ; les statuts le reflètent.",
        "Les résultats dépendent de la disponibilité des outils sur l'hôte d'exécution (annexe A) et du périmètre autorisé.",
        "Ce document est confidentiel et destiné aux seuls responsables habilités de l'infrastructure auditée.",
        "Aucune action de remédiation n'est automatique : toute modification nécessite une approbation humaine explicite.",
    ]:
        elements.append(_p(f"• {text}", st["body"]))

    doc.build(elements, canvasmaker=NumberedCanvas)


def generate_report(
    db: Session,
    title: str = "Rapport d'audit",
    report_type: str = "audit",
    fmt: str = "html",
    actor: str = "system",
) -> dict[str, Any]:
    fmt = fmt.lower()
    if fmt not in {"html", "pdf"}:
        raise ValueError("Format must be html or pdf")
    report = Report(title=title, report_type=report_type, format=fmt, file_path="", generated_by=actor)
    db.add(report)
    db.commit()
    db.refresh(report)

    data = collect_report_data(db, title, actor=actor, report_id=report.id)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"{report.id}.{fmt}"
    if fmt == "html":
        path.write_text(jinja.get_template("audit.html.j2").render(**data), encoding="utf-8")
    else:
        _render_pdf(data, path)

    report.file_path = str(path)
    report.summary = {**data["summary"], "risk_score": data["risk"]["score"], "risk_level": data["risk"]["level"]}
    db.commit()
    event_bus.emit_sync("report.generated", {"id": report.id, "format": fmt, "title": title})
    return {"id": report.id, "title": title, "format": fmt, "file_path": str(path), "summary": report.summary}
