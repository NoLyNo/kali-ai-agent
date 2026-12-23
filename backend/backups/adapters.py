"""Vendor-specific configuration collection adapters.

Each vendor has its own fixed, read-only command — never a generic or LLM-generated command.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.core.errors import ToolUnavailable, ValidationError


@dataclass(frozen=True)
class VendorAdapter:
    vendor: str
    display_name: str
    commands: dict[str, str]
    identifier_hints: tuple[str, ...] = field(default_factory=tuple)
    supports_ssh: bool = True
    supports_snmp: bool = False
    security_patterns: tuple[str, ...] = field(default_factory=tuple)
    # (must-match regex, severity, label): reported when the hardening directive is ABSENT
    required_settings: tuple[tuple[str, str, str], ...] = field(default_factory=tuple)


ADAPTERS: dict[str, VendorAdapter] = {
    "cisco_ios": VendorAdapter(
        vendor="cisco_ios",
        display_name="Cisco IOS / IOS-XE",
        commands={"running-config": "show running-config", "startup-config": "show startup-config"},
        identifier_hints=("cisco", "ios"),
        security_patterns=(
            r"(?im)^\s*enable password\s+\S+",
            r"(?im)^\s*no service password-encryption",
            r"(?im)^\s*snmp-server community\s+(public|private)\b",
            r"(?im)^\s*(line vty \S+|line con 0)[\s\S]{0,120}?\bno login\b",
            r"(?im)^\s*access-list\s+\S+\s+permit\s+ip\s+any\s+any",
            r"(?im)^\s*transport input\s+(telnet|all)\b",
            r"(?im)^\s*exec-timeout\s+0\s+0\b",
            r"(?im)^\s*ip http server\s*$",
        ),
        required_settings=(
            (r"(?im)^\s*ip ssh version 2\s*$", "low", "SSHv2 non imposé explicitement (ip ssh version 2)"),
            (r"(?im)^\s*aaa new-model\s*$", "medium", "AAA non activé (aaa new-model)"),
            (r"(?im)^\s*logging (host )?\d", "medium", "Aucun serveur syslog configuré"),
            (r"(?im)^\s*ntp (server|peer) ", "medium", "Aucune source NTP configurée"),
            (r"(?im)^\s*service password-encryption\s*$", "low", "Chiffrement réversible des mots de passe non activé"),
        ),
    ),
    "cisco_asa": VendorAdapter(
        vendor="cisco_asa",
        display_name="Cisco ASA / FTD",
        commands={"running-config": "show running-config"},
        identifier_hints=("asa", "adaptive security appliance"),
        security_patterns=(
            r"(?im)^\s*telnet \S+ \S+",
            r"(?im)^\s*snmp-server community\s+(public|private)\b",
            r"(?im)^\s*access-list\s+\S+\s+extended\s+permit\s+ip\s+any\s+any",
        ),
    ),
    "juniper_junos": VendorAdapter(
        vendor="juniper_junos",
        display_name="Juniper Junos OS",
        commands={"running-config": "show configuration | display set", "startup-config": "show configuration | display set"},
        identifier_hints=("juniper", "junos"),
        security_patterns=(
            r"(?im)^\s*set system services telnet",
            r"(?im)^\s*set snmp community public",
            r"(?im)^\s*set system login user \S+ authentication plain-text-password",
        ),
    ),
    "mikrotik_routeros": VendorAdapter(
        vendor="mikrotik_routeros",
        display_name="MikroTik RouterOS",
        commands={"running-config": "/export hide-sensitive", "startup-config": "/export hide-sensitive"},
        identifier_hints=("mikrotik", "routeros"),
        security_patterns=(
            r"(?im)^\s*/ip service set .*telnet.*disabled=no",
            r"(?im)^\s*/ip ssh set .*version=1",
            r"(?im)^\s*/snmp set .*community=(public|private)",
        ),
    ),
    "fortinet_fortios": VendorAdapter(
        vendor="fortinet_fortios",
        display_name="Fortinet FortiOS",
        commands={"running-config": "show full-configuration"},
        identifier_hints=("fortinet", "fortios", "fortigate"),
        security_patterns=(
            r'(?im)^\s*set status\s+"?enable"?[\s\S]{0,80}?set service\s+"?TELNET"?',
            r'(?im)^\s*set password\s+"?[A-Za-z0-9]{1,12}"?',
        ),
    ),
    "hp_procurve": VendorAdapter(
        vendor="hp_procurve",
        display_name="HPE Aruba / ProCurve",
        commands={"running-config": "show running-config"},
        identifier_hints=("procurve", "aruba", "hewlett-packard"),
        security_patterns=(
            r"(?im)^\s*telnet-server enabled",
            r"(?im)^\s*snmp-server community\s+(public|private)",
        ),
    ),
    "linux_openssh": VendorAdapter(
        vendor="linux_openssh",
        display_name="Linux / OpenSSH host",
        commands={"running-config": "cat /etc/ssh/sshd_config"},
        identifier_hints=("linux", "ubuntu", "debian", "kali", "openssh"),
        security_patterns=(
            r"(?im)^\s*PermitRootLogin\s+yes",
            r"(?im)^\s*PasswordAuthentication\s+yes",
            r"(?im)^\s*Protocol\s+1",
        ),
        required_settings=(
            (r"(?im)^\s*PermitRootLogin\s+no", "high", "PermitRootLogin doit être désactivé"),
            (r"(?im)^\s*PasswordAuthentication\s+no", "low", "Préférer l'authentification par clé (PasswordAuthentication no)"),
        ),
    ),
    "generic": VendorAdapter(
        vendor="generic",
        display_name="Générique (aucune commande présumée)",
        commands={},
        security_patterns=(),
    ),
}


def get_adapter(vendor: str, os_guess: str | None = None, product: str | None = None) -> VendorAdapter:
    if vendor and vendor != "auto":
        if vendor not in ADAPTERS:
            raise ValidationError("Unknown vendor adapter", {"vendor": vendor, "available": sorted(ADAPTERS)})
        return ADAPTERS[vendor]
    haystack = " ".join(filter(None, (os_guess, product))).lower()
    for adapter in ADAPTERS.values():
        if adapter.vendor == "generic":
            continue
        if any(hint in haystack for hint in adapter.identifier_hints):
            return adapter
    return ADAPTERS["generic"]


def adapter_command(adapter: VendorAdapter, config_type: str) -> str:
    cmd = adapter.commands.get(config_type)
    if not cmd:
        raise ToolUnavailable(
            f"Vendor '{adapter.vendor}' has no safe read-only command for '{config_type}'",
            {"vendor": adapter.vendor, "config_type": config_type},
        )
    return cmd
