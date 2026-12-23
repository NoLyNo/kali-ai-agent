"""SBOM Intelligence API: import, inspect and analyze software bills of materials."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, UploadFile
from sqlalchemy.orm import Session

from backend.core.errors import NotFound, ValidationError
from backend.database.base import get_db
from backend.database.models import SBOM, SBOMFinding, SoftwareComponent, User
from backend.security.audit import record_audit
from backend.security.rbac import require_permission
from backend.security_intelligence.sbom.analyzer import analyze_sbom
from backend.security_intelligence.sbom.parser import parse_sbom

router = APIRouter(prefix="/api/v1/sbom", tags=["sbom"])

MAX_BYTES = 5 * 1024 * 1024


@router.post("/import")
async def import_sbom(
    file: UploadFile = File(...),
    host_id: str | None = Form(default=None),
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    content = await file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValidationError("SBOM larger than the 5 MB limit", {"max_bytes": MAX_BYTES})
    try:
        payload = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError("SBOM must be valid UTF-8 JSON", {"filename": file.filename}) from exc

    parsed = parse_sbom(payload)
    sbom = SBOM(
        host_id=host_id,
        name=Path(file.filename or "sbom.json").stem[:128],
        format=parsed["format"],
        spec_version=parsed["spec_version"],
        source=f"upload:{file.filename}"[:256],
        components_count=len(parsed["components"]),
        imported_by=actor.username,
    )
    db.add(sbom)
    db.commit()
    db.refresh(sbom)
    for component in parsed["components"]:
        db.add(SoftwareComponent(sbom_id=sbom.id, **component))
    db.commit()
    record_audit(db, actor.username, "sbom.import", sbom.id, details={"format": sbom.format, "components": sbom.components_count})
    return {"id": sbom.id, "name": sbom.name, "format": sbom.format, "spec_version": sbom.spec_version, "components": sbom.components_count}


@router.get("")
def list_sboms(
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    rows = db.query(SBOM).order_by(SBOM.created_at.desc()).limit(min(max(1, limit), 200)).all()
    return [
        {"id": s.id, "name": s.name, "format": s.format, "spec_version": s.spec_version, "components": s.components_count, "host_id": s.host_id, "imported_by": s.imported_by, "created_at": s.created_at}
        for s in rows
    ]


@router.get("/{sbom_id}")
def get_sbom(
    sbom_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    sbom = db.get(SBOM, sbom_id)
    if sbom is None:
        raise NotFound("SBOM not found", {"sbom_id": sbom_id})
    components = db.query(SoftwareComponent).filter(SoftwareComponent.sbom_id == sbom_id).limit(300).all()
    findings = db.query(SBOMFinding).filter(SBOMFinding.sbom_id == sbom_id).all()
    by_kind = Counter(f.kind for f in findings)
    return {
        "id": sbom.id,
        "name": sbom.name,
        "format": sbom.format,
        "spec_version": sbom.spec_version,
        "source": sbom.source,
        "host_id": sbom.host_id,
        "components_count": sbom.components_count,
        "components": [
            {"id": c.id, "name": c.name, "version": c.version, "supplier": c.supplier, "purl": c.purl, "cpe": c.cpe, "license": c.license, "type": c.component_type, "depends_on": len(c.depends_on or [])}
            for c in components
        ],
        "findings": {
            "counts": dict(by_kind),
            "items": [
                {"id": f.id, "component_id": f.component_id, "cve_id": f.cve_id, "kind": f.kind, "severity": f.severity, "details": f.details}
                for f in findings[:100]
            ],
        },
    }


@router.post("/{sbom_id}/analyze")
def analyze(
    sbom_id: str,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    result = analyze_sbom(db, sbom_id)
    record_audit(db, actor.username, "sbom.analyze", sbom_id, details={"vulnerable": result["vulnerable_findings"]})
    return result
