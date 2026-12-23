"""Built-in Python tools that perform real local/passive measurement.

These are used when Kali binaries are unavailable; they never invent data.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import socket
import subprocess
import time
from typing import Any

import psutil

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")


def local_host_inventory() -> dict[str, Any]:
    vm = psutil.virtual_memory()
    interfaces = []
    for name, addrs in psutil.net_if_addrs().items():
        ipv4 = [a.address for a in addrs if a.family == socket.AF_INET]
        macs = [a.address for a in addrs if a.family == getattr(psutil.AF_LINK, "value", -1)]
        stats = psutil.net_if_stats().get(name)
        interfaces.append(
            {
                "name": name,
                "ipv4": ipv4,
                "mac": macs[0].lower().replace("-", ":") if macs else None,
                "is_up": bool(stats.isup) if stats else None,
                "speed_mbps": stats.speed if stats else None,
            }
        )
    return {
        "summary": f"Local host {platform.node()} ({platform.system()})",
        "os": platform.platform(),
        "cpu_count": psutil.cpu_count(),
        "memory_total_bytes": vm.total,
        "memory_available_bytes": vm.available,
        "interfaces": interfaces,
        "source": "psutil",
    }


def _prefix_from_netmask(netmask: str | None) -> int | None:
    if not netmask:
        return None
    try:
        return ipaddress.ip_network(f"0.0.0.0/{netmask}").prefixlen
    except ValueError:
        pass
    try:
        exploded = ipaddress.IPv6Address(netmask).exploded
        return sum(bin(int(part, 16)).count("1") for part in exploded.split(":"))
    except ValueError:
        return None


def _guess_interface_type(name: str, ipv4: list[dict[str, Any]]) -> str:
    lowered = name.lower()
    if lowered.startswith("lo") or any(entry["address"].startswith("127.") for entry in ipv4):
        return "loopback"
    if any(token in lowered for token in ("wi-fi", "wifi", "wlan", "wl")):
        return "wifi"
    if any(token in lowered for token in ("vbox", "vmnet", "vmware", "hyper", "vethernet", "virtual", "docker", "br-", "tap", "tun")):
        return "virtual"
    if any(token in lowered for token in ("eth", "en", "ethernet")):
        return "ethernet"
    return "unknown"


def _read_routes() -> tuple[str | None, list[dict[str, Any]]]:
    """Default gateway and routing table via fixed, read-only OS commands."""
    routes: list[dict[str, Any]] = []
    gateway: str | None = None
    try:
        if os.name == "nt":
            proc = subprocess.run(["route", "print", "-4"], capture_output=True, text=True, timeout=8, shell=False, check=False)
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and all(p.count(".") == 3 for p in parts[:4]):
                    destination, mask, gw, interface = parts[:4]
                    try:
                        network = ipaddress.ip_network(f"{destination}/{mask}", strict=False)
                    except ValueError:
                        continue
                    connected = gw == interface or gw == "On-link"
                    if network.prefixlen == 0:
                        gateway = gw
                    routes.append({"destination": str(network), "gateway": None if connected else gw, "device": interface, "connected": connected})
        else:
            proc = subprocess.run(["ip", "-4", "route"], capture_output=True, text=True, timeout=8, shell=False, check=False)
            for line in proc.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                if parts[0] == "default":
                    gateway = parts[parts.index("via") + 1] if "via" in parts else None
                    device = parts[parts.index("dev") + 1] if "dev" in parts else None
                    routes.append({"destination": "0.0.0.0/0", "gateway": gateway, "device": device, "connected": False})
                elif "/" in parts[0]:
                    device = parts[parts.index("dev") + 1] if "dev" in parts else None
                    routes.append({"destination": parts[0], "gateway": None, "device": device, "connected": True})
    except (OSError, subprocess.TimeoutExpired):
        return None, []
    return gateway, routes[:50]


def local_network_facts() -> dict[str, Any]:
    """Interfaces (IPv4/IPv6 with prefixes), default gateway and routing table (read-only)."""
    interfaces = []
    for name, addrs in psutil.net_if_addrs().items():
        stats = psutil.net_if_stats().get(name)
        ipv4: list[dict[str, Any]] = []
        ipv6: list[dict[str, Any]] = []
        mac = None
        for addr in addrs:
            if addr.family == socket.AF_INET:
                ipv4.append({"address": addr.address, "netmask": addr.netmask, "prefix": _prefix_from_netmask(addr.netmask)})
            elif addr.family == socket.AF_INET6:
                ipv6.append({"address": addr.address.split("%")[0], "netmask": addr.netmask, "prefix": _prefix_from_netmask(addr.netmask)})
            elif addr.family == getattr(psutil, "AF_LINK", None):
                mac = addr.address.lower().replace("-", ":")
        interfaces.append(
            {
                "name": name,
                "type": _guess_interface_type(name, ipv4),
                "is_up": bool(stats.isup) if stats else None,
                "speed_mbps": stats.speed if stats else None,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "mac": mac,
            }
        )
    gateway, routes = _read_routes()
    return {
        "summary": f"Local network facts ({len(interfaces)} interfaces, gateway={gateway or 'inconnue'})",
        "interfaces": interfaces,
        "default_gateway": gateway,
        "routes": routes,
        "source": "psutil + table de routage locale (lecture seule)",
        "type_heuristic": "Le type d'interface est déduit du nom et des adresses (heuristique).",
    }


def local_arp_table() -> dict[str, Any]:
    """Read the real OS ARP/neighbor cache (passive discovery)."""
    entries: list[dict[str, Any]] = []
    if os.name == "nt":
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=6, shell=False)
        for line in proc.stdout.splitlines():
            ip = IPV4_RE.search(line)
            mac = MAC_RE.search(line)
            if ip and mac:
                entries.append(
                    {
                        "ip": ip.group(0),
                        "mac": mac.group(0).lower().replace("-", ":"),
                        "status": "up",
                        "discovery_source": "local_arp_table",
                        "services": [],
                    }
                )
    else:
        arp_file = "/proc/net/arp"
        if os.path.exists(arp_file):
            with open(arp_file, encoding="utf-8") as handle:
                next(handle, None)
                for line in handle:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                        entries.append(
                            {
                                "ip": parts[0],
                                "mac": parts[3].lower(),
                                "status": "up",
                                "discovery_source": "local_arp_table",
                                "services": [],
                            }
                        )
    return {"summary": f"{len(entries)} ARP entries", "hosts": entries, "source": "os_arp_cache"}


def local_tcp_probe(target: str, port: int, timeout_ms: int = 1000, banner: bool = False) -> dict[str, Any]:
    """Real TCP connect probe on an authorized target."""
    ipaddress.ip_address(target)
    started = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(max(0.05, min(timeout_ms / 1000.0, 5.0)))
    try:
        sock.connect((target, port))
        latency = (time.monotonic() - started) * 1000
        banner_text = None
        if banner:
            try:
                sock.settimeout(0.4)
                data = sock.recv(512)
                banner_text = data.decode("utf-8", errors="replace").strip()[:500] or None
            except (socket.timeout, OSError):
                banner_text = None
        return {
            "summary": f"{target}:{port} open ({latency:.1f} ms)",
            "ip": target,
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "latency_ms": round(latency, 2),
            "banner": banner_text,
            "services": [
                {
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "name": None,
                    "product": None,
                    "version": None,
                    "banner": banner_text,
                    "evidence": {"source": "local_tcp_probe", "latency_ms": round(latency, 2)},
                }
            ],
            "source": "socket.connect",
        }
    except (ConnectionRefusedError, socket.timeout, OSError) as exc:
        return {
            "summary": f"{target}:{port} closed/unreachable ({type(exc).__name__})",
            "ip": target,
            "port": port,
            "protocol": "tcp",
            "state": "closed",
            "error": str(exc),
            "services": [],
            "source": "socket.connect",
        }
    finally:
        sock.close()


def local_icmp_latency(target: str, count: int = 1, timeout_ms: int = 1000) -> dict[str, Any]:
    """Measure real latency via system ping (fixed argv, no shell)."""
    ipaddress.ip_address(target)
    if os.name == "nt":
        argv = ["ping", "-n", str(count), "-w", str(timeout_ms), target]
    else:
        argv = ["ping", "-c", str(count), "-W", str(max(1, timeout_ms // 1000)), target]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=5, shell=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"reachable": False, "error": str(exc), "method": "ping"}
    text = proc.stdout + proc.stderr
    # Locale-independent: Windows may answer "time=1ms", "temps<1ms", "Zeit=...", etc.
    latencies: list[float] = []
    for match in re.finditer(r"(?:time|temps|zeit|tiempo)\s*([=<])\s*([\d.]+)\s*ms", text, re.IGNORECASE):
        value = float(match.group(2))
        latencies.append(min(value, 0.5) if match.group(1) == "<" else value)
    reachable = proc.returncode == 0
    return {
        "reachable": reachable,
        "latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "packet_loss_pct": 100.0 if not reachable else 0.0,
        "method": "ping",
        "details": {"return_code": proc.returncode, "samples": len(latencies)},
    }
