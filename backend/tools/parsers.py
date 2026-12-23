"""Real output parsers for supported Kali tools (no fabricated results)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+(open|closed|filtered|open\|filtered)\s+(\S+)(?:\s+(.*))?$")


def parse_nmap_xml(text: str) -> dict[str, Any]:
    """Parse nmap -oX - output into hosts/services."""
    if "<nmaprun" not in text:
        return {"format": "unknown", "hosts": []}
    root = ET.fromstring(text)
    hosts: list[dict[str, Any]] = []
    for host_el in root.findall("host"):
        address = None
        mac = None
        for addr in host_el.findall("address"):
            if addr.get("addrtype") == "ipv4":
                address = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr")
        status_el = host_el.find("status")
        hostnames = [h.get("name") for h in host_el.findall("hostnames/hostname") if h.get("name")]
        os_node = host_el.find("os/osmatch")
        ports: list[dict[str, Any]] = []
        for port_el in host_el.findall("ports/port"):
            state = port_el.find("state")
            service = port_el.find("service")
            if state is None or state.get("state") != "open":
                continue
            ports.append(
                {
                    "port": int(port_el.get("portid", "0")),
                    "protocol": port_el.get("protocol", "tcp"),
                    "state": state.get("state"),
                    "name": service.get("name") if service is not None else None,
                    "product": service.get("product") if service is not None else None,
                    "version": service.get("version") if service is not None else None,
                    "cpe": service.get("cpe") if service is not None else None,
                    "banner": service.get("tunnel") if service is not None else None,
                    "evidence": {"source": "nmap_xml", "method": service.get("method") if service is not None else None},
                }
            )
        if address:
            hosts.append(
                {
                    "ip": address,
                    "mac": mac,
                    "hostname": hostnames[0] if hostnames else None,
                    "status": status_el.get("state") if status_el is not None else "up",
                    "os_guess": os_node.get("name") if os_node is not None else None,
                    "vendor": None,
                    "device_type": "host",
                    "discovery_source": "nmap",
                    "services": ports,
                }
            )
    return {"format": "nmap_xml", "hosts": hosts}


def parse_nmap_text(text: str) -> dict[str, Any]:
    """Parse nmap normal (-oN) output."""
    hosts: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^Host is up \(([\d.]+)s latency\)\.", line)
        ip_match = re.match(r"^Nmap scan report for (?:.+ \((\d{1,3}(?:\.\d{1,3}){3})\)|(\d{1,3}(?:\.\d{1,3}){3}))$", line)
        mac_match = re.match(r"^MAC Address: ([0-9A-Fa-f:]{17})(?: \((.+)\))?", line)
        if ip_match:
            current = {
                "ip": ip_match.group(1) or ip_match.group(2),
                "mac": None,
                "vendor": None,
                "hostname": None,
                "status": "up",
                "services": [],
                "discovery_source": "nmap",
            }
            hosts.append(current)
        elif current and mac_match:
            current["mac"] = mac_match.group(1).lower()
            current["vendor"] = mac_match.group(2)
        elif current:
            pm = PORT_RE.match(line)
            if pm:
                extra = pm.group(5) or ""
                current["services"].append(
                    {
                        "port": int(pm.group(1)),
                        "protocol": pm.group(2),
                        "state": pm.group(3),
                        "name": pm.group(4),
                        "product": None,
                        "version": None,
                        "banner": extra[:500] or None,
                        "evidence": {"source": "nmap_text"},
                    }
                )
    return {"format": "nmap_text", "hosts": hosts}


def parse_arp_scan(text: str) -> dict[str, Any]:
    hosts: list[dict[str, Any]] = []
    for line in text.splitlines():
        ip = IPV4_RE.search(line)
        mac = MAC_RE.search(line)
        if ip and mac and "ARP" not in line[:16]:
            vendor = line[mac.end():].strip(" \t()") or None
            hosts.append(
                {
                    "ip": ip.group(0),
                    "mac": mac.group(0).lower().replace("-", ":"),
                    "vendor": vendor,
                    "status": "up",
                    "discovery_source": "arp-scan",
                    "services": [],
                }
            )
    return {"format": "arp-scan", "hosts": hosts}


def parse_netdiscover(text: str) -> dict[str, Any]:
    hosts: list[dict[str, Any]] = []
    for line in text.splitlines():
        ip = IPV4_RE.search(line)
        mac = MAC_RE.search(line)
        if ip and mac:
            hosts.append(
                {
                    "ip": ip.group(0),
                    "mac": mac.group(0).lower().replace("-", ":"),
                    "vendor": None,
                    "status": "up",
                    "discovery_source": "netdiscover",
                    "services": [],
                }
            )
    return {"format": "netdiscover", "hosts": hosts}


def parse_fping(text: str) -> dict[str, Any]:
    hosts: list[dict[str, Any]] = []
    for line in text.splitlines():
        ip = IPV4_RE.search(line)
        if not ip:
            continue
        alive = "is alive" in line
        hosts.append(
            {
                "ip": ip.group(0),
                "status": "up" if alive else "down",
                "discovery_source": "fping",
                "services": [],
            }
        )
    return {"format": "fping", "hosts": hosts}


def parse_traceroute(text: str) -> dict[str, Any]:
    hops: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if m:
            ips = IPV4_RE.findall(m.group(2))
            hops.append({"hop": int(m.group(1)), "ips": ips, "raw": m.group(2).strip()})
    return {"format": "traceroute", "hops": hops}


def parse_nikto(text: str) -> dict[str, Any]:
    items = []
    for line in text.splitlines():
        m = re.match(r"^\+\s+(.+)$", line)
        if m and ":" in m.group(1):
            items.append({"detail": m.group(1).strip()[:500], "source": "nikto"})
    return {"format": "nikto", "findings": items}


def parse_whatweb(text: str) -> dict[str, Any]:
    technologies = []
    for line in text.splitlines():
        if "[" in line and "]" in line:
            technologies.append(line.strip()[:300])
    return {"format": "whatweb", "technologies": technologies}


def parse_testssl(text: str) -> dict[str, Any]:
    findings = []
    for line in text.splitlines():
        m = re.match(r"^([A-Z_]+)\s+(OK|WARN|FAIL|INFO)\s+(.+)$", line.strip())
        if m:
            findings.append({"check": m.group(1), "result": m.group(2), "detail": m.group(3)[:500]})
    return {"format": "testssl.sh", "findings": findings}


def parse_lynis(text: str) -> dict[str, Any]:
    findings = []
    for line in text.splitlines():
        m = re.match(r"^\s*\[\s*([A-Z]+)\s*\]\s+(\S+)\s*:\s*(.+)$", line)
        if m:
            findings.append({"severity": m.group(1), "test_id": m.group(2), "detail": m.group(3)[:500]})
    return {"format": "lynis", "findings": findings}


def parse_json_lines(text: str) -> dict[str, Any]:
    """Parse Zeek/Suricata JSON-lines / EVE JSON output."""
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return {"format": "json_lines", "records": records}
