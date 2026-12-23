"""YARA-based static analysis of suspicious samples (real engine when available).

yara-python is optional: if it is not installed the module reports itself
unavailable with a clear reason - it never pretends to have scanned anything.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

RULES_SOURCE = r"""
rule Reverse_Shell_Bash
{
    meta:
        description = "Bash reverse shell using /dev/tcp"
        severity = "high"
    strings:
        $a = "/dev/tcp/" ascii
        $b = "bash -i" ascii
            $c = "exec 5<>" ascii
    condition:
        $a and ($b or $c)
}

rule PHP_Webshell
{
    meta:
        description = "PHP webshell constructs"
        severity = "critical"
    strings:
        $a = "eval($_POST" ascii nocase
        $b = "eval($_REQUEST" ascii nocase
        $c = "system($_GET" ascii nocase
        $d = "passthru($_" ascii nocase
    condition:
        any of them
}

rule Credential_Dumping_Indicators
{
    meta:
        description = "Credential dumping tool indicators"
        severity = "critical"
    strings:
        $a = "sekurlsa::logonpasswords" ascii nocase
        $b = "lsadump::sam" ascii nocase
        $c = "mimikatz" ascii nocase
    condition:
        any of them
}

rule Crypto_Miner_Indicators
{
    meta:
        description = "Crypto-mining indicators"
        severity = "medium"
    strings:
        $a = "stratum+tcp://" ascii
        $b = "xmrig" ascii nocase
        $c = "minerd" ascii nocase
    condition:
        any of them
}

rule Suspicious_Persistence
{
    meta:
        description = "Common persistence mechanisms"
        severity = "medium"
    strings:
        $a = "crontab -e" ascii
        $b = "schtasks /create" ascii nocase
        $c = "reg add" ascii nocase
        $d = "authorized_keys" ascii
    condition:
        2 of them
}
"""


class YaraEngine:
    def __init__(self) -> None:
        self._rules = None
        self._error = ""
        self._version = ""
        try:
            import yara  # type: ignore

            self._version = getattr(yara, "__version__", "unknown")
            self._rules = yara.compile(source=RULES_SOURCE)
        except ImportError:
            self._error = "yara-python n'est pas installé (pip install yara-python)"
        except Exception as exc:  # noqa: BLE001 - compilation error reported honestly
            self._error = f"Compilation des règles YARA impossible : {exc}"

    @property
    def available(self) -> bool:
        return self._rules is not None

    def status(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "engine_version": self._version if self.available else None,
            "rule_count": 5 if self.available else 0,
            "rules": ["Reverse_Shell_Bash", "PHP_Webshell", "Credential_Dumping_Indicators", "Crypto_Miner_Indicators", "Suspicious_Persistence"] if self.available else [],
            "reason": self._error,
        }

    def scan_bytes(self, content: bytes) -> dict[str, Any]:
        if self._rules is None:
            raise RuntimeError(self._error or "YARA indisponible")
        matches = self._rules.match(data=content)
        return {
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content),
            "matched": bool(matches),
            "matches": [
                {
                    "rule": m.rule,
                    "meta": dict(m.meta),
                    "strings": sorted({s.identifier for s in m.strings}),
                }
                for m in matches
            ],
        }

    def scan_file(self, path: str | Path) -> dict[str, Any]:
        return self.scan_bytes(Path(path).read_bytes())


yara_engine = YaraEngine()
