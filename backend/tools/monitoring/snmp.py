"""SNMP read-only adapter: fixed standard MIB OIDs.

Legacy mode uses a v2c community from the environment. With a `credential_id`,
SNMPv3 credentials are read from the encrypted store and passed through a
temporary net-snmp config file (0600) - secrets never appear on the command line.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from typing import Any

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.validators import safe_text, target_ip

STANDARD_OIDS = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
}


def _write_snmp_config(credential: dict[str, Any]) -> str:
    lines = [
        f"defSecurityName {credential['username']}",
        f"defSecurityLevel {credential.get('security_level', 'authPriv')}",
        f"defAuthType {credential.get('auth_protocol', 'SHA')}",
        f"defAuthPassphrase {credential['auth_password']}",
    ]
    if credential.get("priv_password"):
        lines += [f"defPrivType {credential.get('priv_protocol', 'AES')}", f"defPrivPassphrase {credential['priv_password']}"]
    fd, path = tempfile.mkstemp(prefix="snmp-", suffix=".conf")
    if os.name != "nt":
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return path


def snmp_system_info(target: str, credential_id: str | None = None) -> dict[str, Any]:
    binary = shutil.which("snmpget")
    if binary is None:
        return {"summary": "snmpget not installed", "error": "snmpget binary missing", "source": "snmp"}

    env = None
    config_path: str | None = None
    if credential_id:
        from backend.database.base import get_session_factory
        from backend.equipment.credentials import resolve_credential

        db = get_session_factory()()
        try:
            credential = resolve_credential(db, credential_id)
        finally:
            db.close()
        config_path = _write_snmp_config(credential)
        env = {**os.environ, "SNMPCONFIG": config_path}
        argv = [
            binary, "-v", "3", "-l", credential.get("security_level", "authPriv"),
            "-u", credential["username"], "-On", target, *STANDARD_OIDS.values(),
        ]
    else:
        community = os.environ.get("SNMP_COMMUNITY", "")
        if not community:
            return {"summary": "SNMP community not configured", "error": "SNMP_COMMUNITY environment variable missing", "source": "snmp"}
        argv = [binary, "-v", os.environ.get("SNMP_VERSION", "2c"), "-c", community, "-On", target, *STANDARD_OIDS.values()]

    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=8, shell=False, check=False, env=env)
    finally:
        if config_path:
            try:
                os.unlink(config_path)
            except OSError:
                pass

    parsed: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        for key, oid in STANDARD_OIDS.items():
            if line.strip().startswith("." + oid) or oid in line:
                parsed[key] = line.split("=", 1)[-1].strip()
    return {
        "summary": f"SNMP system info for {target} ({len(parsed)} OIDs, {'v3' if credential_id else 'v2c'})",
        "source": "snmp",
        "return_code": proc.returncode,
        "parsed": parsed,
        "error": proc.stderr[:300] if proc.returncode != 0 else "",
    }


SPEC = ToolSpec(
    name="snmp",
    binary="snmpget",
    category="passive",
    passive=True,
    requires_root=False,
    description="Read-only SNMP system MIB query (v2c legacy or SNMPv3 via encrypted credential)",
    version_args=("--version",),
    builtin=snmp_system_info,
    args={
        "target": ArgRule(target_ip, required=True, is_target=True),
        "credential_id": ArgRule(safe_text(32), default=None),
    },
)
