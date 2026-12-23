"""Authorized network scope management."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.schemas import NetworkCreate, NetworkOut
from backend.core.errors import Conflict, Forbidden, ValidationError
from backend.database.base import get_db
from backend.database.models import AuthorizedNetwork, User
from backend.database.repository import get_or_404, list_all
from backend.security.audit import record_audit
from backend.security.policy import policy_guard
from backend.security.rbac import require_permission
from backend.security.validation import validate_cidr

router = APIRouter(prefix="/api/v1/networks", tags=["networks"])


@router.get("", response_model=list[NetworkOut])
def get_networks(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, AuthorizedNetwork, limit=200)


@router.post("", response_model=NetworkOut, status_code=201)
def add_network(
    body: NetworkCreate,
    actor: User = Depends(require_permission("manage_networks")),
    db: Session = Depends(get_db),
):
    cidr = validate_cidr(body.cidr)
    if db.query(AuthorizedNetwork).filter(AuthorizedNetwork.cidr == cidr).first():
        raise Conflict("Network already authorized", {"cidr": cidr})
    if cidr not in [str(n) for n in policy_guard.settings.authorized_cidrs()]:
        # Allow adding database-scoped ranges only up to /24 to limit blast radius
        import ipaddress

        net = ipaddress.ip_network(cidr, strict=False)
        if net.prefixlen < 24:
            raise Forbidden("Database-authorized ranges must be /24 or narrower", {"cidr": cidr})
    obj = AuthorizedNetwork(cidr=cidr, name=body.name, description=body.description, created_by=actor.username)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    record_audit(db, actor.username, "network.authorize", obj.id, details={"cidr": cidr})
    return obj


@router.delete("/{network_id}", status_code=204)
def remove_network(
    network_id: str,
    actor: User = Depends(require_permission("manage_networks")),
    db: Session = Depends(get_db),
):
    obj = get_or_404(db, AuthorizedNetwork, network_id)
    cidr = obj.cidr
    db.delete(obj)
    db.commit()
    record_audit(db, actor.username, "network.revoke", network_id, details={"cidr": cidr})
