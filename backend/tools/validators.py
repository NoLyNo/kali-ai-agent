"""Strict, declarative validators for every tool argument.

Every validator returns a list of argv tokens (never a shell string).
"""

from __future__ import annotations

import ipaddress
from typing import Any, Callable

from backend.core.errors import ValidationError
from backend.security.validation import (
    assert_no_shell_metachars,
    validate_cidr,
    validate_hostname,
    validate_port,
    validate_port_list,
)


def target_ip(value: Any) -> list[str]:
    if not isinstance(value, str):
        raise ValidationError("Target must be a string", {"value": str(value)})
    out: list[str] = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        assert_no_shell_metachars(part, "target")
        try:
            ipaddress.ip_address(part)
        except ValueError:
            raise ValidationError("Target must be a valid IP address", {"value": part})
        out.append(part)
    if not out:
        raise ValidationError("Empty target")
    for ip in out:
        validate_cidr(ip)
    return out


def target_cidr(value: Any) -> list[str]:
    if not isinstance(value, str):
        raise ValidationError("Target must be a string")
    assert_no_shell_metachars(value, "target")
    return [validate_cidr(value)]


def target_endpoint(value: Any) -> list[str]:
    """Validate host:port or bare host."""
    if not isinstance(value, str):
        raise ValidationError("Endpoint must be a string")
    assert_no_shell_metachars(value, "target")
    if ":" in value:
        host, port = value.rsplit(":", 1)
        validate_port(port)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            validate_hostname(host)
        return [f"{host}:{port}"]
    try:
        ipaddress.ip_address(value)
    except ValueError:
        validate_hostname(value)
    return [value]


def port_spec(value: Any) -> list[str]:
    if not isinstance(value, (str, int)):
        raise ValidationError("Invalid port specification")
    return [validate_port_list(str(value))]


def single_port(value: Any) -> list[str]:
    return [str(validate_port(value))]


def positive_int(max_value: int = 86400) -> Callable[[Any], list[str]]:
    def _validator(value: Any) -> list[str]:
        try:
            n = int(value)
        except (TypeError, ValueError) as exc:
            raise ValidationError("Expected positive integer", {"value": str(value)}) from exc
        if n < 1 or n > max_value:
            raise ValidationError("Integer out of bounds", {"value": n, "max": max_value})
        return [str(n)]

    return _validator


def choice(options: tuple[str, ...]) -> Callable[[Any], list[str]]:
    def _validator(value: Any) -> list[str]:
        if value not in options:
            raise ValidationError("Invalid choice", {"value": str(value), "allowed": list(options)})
        return [str(value)]

    return _validator


def bare_flag(value: Any) -> list[str]:
    if value is not True and value is not False and value is not None:
        raise ValidationError("Expected boolean flag", {"value": str(value)})
    return [] if not value else ["--enabled"]


def safe_text(max_len: int = 128) -> Callable[[Any], list[str]]:
    def _validator(value: Any) -> list[str]:
        if not isinstance(value, str):
            raise ValidationError("Expected text")
        assert_no_shell_metachars(value, "text")
        if len(value) > max_len:
            raise ValidationError("Text too long", {"max": max_len})
        return [value]

    return _validator
