"""Distribution backport detection.

Linux vendors (Ubuntu, Debian, Kali, RHEL…) often keep an old upstream version
number while backporting the security fix. A version match must therefore never
become CONFIRMED on a distribution package without a verifiable proof.
"""

from __future__ import annotations

import re

DISTRO_MARKERS = ("ubuntu", "debian", "kali", "el", "fc", "suse", "mdk", "rpm", "deb")
PACKAGE_VERSION_RE = re.compile(r"^\d[\w.+~]*[-+][\w.+~]*$")  # e.g. 8.9p1-3ubuntu0.1


def is_distro_version(version: str | None) -> bool:
    if not version:
        return False
    lowered = version.lower()
    if any(marker in lowered for marker in DISTRO_MARKERS):
        return True
    return bool(PACKAGE_VERSION_RE.match(version))


def backport_note(version: str | None, os_guess: str | None = None) -> str | None:
    """Return an explicit warning when the version looks like a distro package."""
    if not is_distro_version(version):
        return None
    os_hint = f" ({os_guess})" if os_guess else ""
    return (
        f"Version de distribution{os_hint} : le constructeur a peut-être rétroporté le correctif. "
        f"'{version}' ne prouve pas la vulnérabilité - vérifier le bulletin de la distribution "
        "(changelog du paquet) avant toute conclusion."
    )
