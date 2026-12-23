"""Strict input validation for network targets, identifiers and tool arguments."""

from __future__ import annotations

import ipaddress
import re

from backend.core.errors import ValidationError

IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
PORT_RE = re.compile(r"^[1-9]\d{0,4}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-:/@ ]{1,128}$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9\-]+)*$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

SHELL_METACHARS = set(";|&$`><\n\r\0\\!*?()[]{}\"'")


def validate_ip(value: str) -> str:
    if not isinstance(value, str) or not IPV4_RE.match(value) and not _is_ipv6(value):
        raise ValidationError("Invalid IP address", {"value": str(value)})
    return value


def _is_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
        return True
    except ValueError:
        return False


def validate_cidr(value: str) -> str:
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValidationError("Invalid CIDR range", {"value": value}) from exc
    if net.prefixlen < 8:
        raise ValidationError("CIDR prefix too broad (minimum /8)", {"value": value})
    return str(net)


def validate_port(value: int | str) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("Invalid port", {"value": str(value)}) from exc
    if port < 1 or port > 65535:
        raise ValidationError("Port out of range", {"value": port})
    return port


def validate_port_list(value: str) -> str:
    """Validate an argument such as '22,80,443' or '1-1024'."""
    for part in value.split(","):
        part = part.strip()
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2:
                raise ValidationError("Invalid port range", {"value": value})
            a, b = validate_port(bounds[0]), validate_port(bounds[1])
            if a > b or (b - a) > 4096:
                raise ValidationError("Invalid or excessive port range", {"value": value})
        else:
            validate_port(part)
    return value


def validate_hostname(value: str) -> str:
    if not isinstance(value, str) or len(value) > 253 or not HOSTNAME_RE.match(value):
        raise ValidationError("Invalid hostname", {"value": str(value)[:128]})
    return value


def assert_no_shell_metachars(value: str, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError("Expected string", {"field": field})
    bad = SHELL_METACHARS.intersection(value)
    if bad:
        raise ValidationError(f"Forbidden characters in {field}", {"field": field, "characters": sorted(bad)})
    return value


def validate_cve_id(value: str) -> str:
    if not CVE_RE.match(value):
        raise ValidationError("Invalid CVE identifier", {"value": value})
    return value.upper()
