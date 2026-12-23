"""SBOM parsers: CycloneDX and SPDX (JSON), bounded and validated.

External content is untrusted data: fields are truncated, nothing is executed,
and unsupported formats are refused with the supported list.
"""

from __future__ import annotations

from typing import Any

from backend.core.errors import ValidationError

MAX_COMPONENTS = 5000
MAX_FIELD = 512
SUPPORTED = ("cyclonedx", "spdx")


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value)[:MAX_FIELD]


def detect_format(payload: dict[str, Any]) -> str:
    if "spdxVersion" in payload or payload.get("bomFormat") == "SPDX":
        return "spdx"
    if payload.get("bomFormat") == "CycloneDX" or "components" in payload:
        return "cyclonedx"
    raise ValidationError("Unsupported SBOM format", {"supported": list(SUPPORTED), "hint": "CycloneDX ou SPDX en JSON"})


def _license_cyclonedx(component: dict[str, Any]) -> str | None:
    licenses = component.get("licenses") or []
    for entry in licenses:
        if isinstance(entry, dict):
            lic = entry.get("license") or {}
            if lic.get("id"):
                return _text(lic["id"])
            if lic.get("name"):
                return _text(lic["name"])
    return None


def parse_cyclonedx(payload: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    spec_version = _text(payload.get("specVersion"), "unknown")
    components = payload.get("components") or []
    dependencies = payload.get("dependencies") or []
    dep_map: dict[str, list[str]] = {}
    for dep in dependencies:
        if isinstance(dep, dict) and dep.get("ref"):
            dep_map[_text(dep["ref"])] = [_text(d) for d in dep.get("dependsOn") or []]

    normalized: list[dict[str, Any]] = []
    for component in components:
        if not isinstance(component, dict):
            continue
        name = _text(component.get("name"))
        if not name:
            continue
        purl = _text(component.get("purl")) or None
        cpe = next((_text(c.get("value")) for c in component.get("cpe") or [] if isinstance(c, dict) and c.get("value")), None)
        normalized.append(
            {
                "name": name,
                "version": _text(component.get("version"), "unknown"),
                "supplier": _text((component.get("supplier") or {}).get("name")) or None if isinstance(component.get("supplier"), dict) else None,
                "purl": purl,
                "cpe": cpe,
                "license": _license_cyclonedx(component),
                "component_type": _text(component.get("type"), "library"),
                "depends_on": dep_map.get(_text(component.get("bom-ref")), [])[:50],
            }
        )
    return spec_version, normalized


def parse_spdx(payload: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    spec_version = _text(payload.get("spdxVersion"), "unknown")
    packages = payload.get("packages") or []
    relationships = payload.get("relationships") or []
    dep_map: dict[str, list[str]] = {}
    for rel in relationships:
        if isinstance(rel, dict) and rel.get("relationshipType") == "DEPENDS_ON":
            dep_map.setdefault(_text(rel.get("spdxElementId")), []).append(_text(rel.get("relatedSpdxElement")))

    normalized: list[dict[str, Any]] = []
    for package in packages:
        if not isinstance(package, dict):
            continue
        name = _text(package.get("name"))
        if not name:
            continue
        purl = None
        cpe = None
        for ref in package.get("externalRefs") or []:
            if not isinstance(ref, dict):
                continue
            locator = _text(ref.get("referenceLocator"))
            ref_type = _text(ref.get("referenceType")).lower()
            if "purl" in ref_type:
                purl = locator
            elif "cpe" in ref_type:
                cpe = locator
        normalized.append(
            {
                "name": name,
                "version": _text(package.get("versionInfo"), "unknown"),
                "supplier": _text(package.get("supplier")).removeprefix("Organization: ") or None,
                "purl": purl,
                "cpe": cpe,
                "license": _text(package.get("licenseDeclared"), "") or None,
                "component_type": _text(package.get("primaryPackagePurpose"), "library").lower(),
                "depends_on": dep_map.get(_text(package.get("SPDXID")), [])[:50],
            }
        )
    return spec_version, normalized


def parse_sbom(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationError("SBOM must be a JSON object", {"got": type(payload).__name__})
    fmt = detect_format(payload)
    spec_version, components = parse_cyclonedx(payload) if fmt == "cyclonedx" else parse_spdx(payload)
    if len(components) > MAX_COMPONENTS:
        raise ValidationError("SBOM too large", {"components": len(components), "max": MAX_COMPONENTS})
    if not components:
        raise ValidationError("SBOM contains no usable component", {"format": fmt})
    # Deduplicate on (name, version): keep the first, merge dependencies.
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for component in components:
        key = (component["name"].lower(), component["version"].lower())
        if key in seen:
            seen[key]["depends_on"] = sorted(set(seen[key]["depends_on"]) | set(component["depends_on"]))[:50]
        else:
            seen[key] = component
    return {"format": fmt, "spec_version": spec_version, "components": list(seen.values())}
