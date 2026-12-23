"""Phase 3 (backend/auth/RBAC/networks) and Phase 4 (controlled tools) validation."""

from __future__ import annotations

import pytest

from backend.core.errors import PolicyDenied, ValidationError
from backend.security.policy import PolicyGuard
from backend.security.validation import assert_no_shell_metachars, validate_cidr, validate_port_list
from backend.tools.parsers import parse_arp_scan, parse_nmap_xml
from backend.tools.registry import tool_registry

SAMPLE_NMAP_XML = """<?xml version="1.0" ?>
<nmaprun>
  <host><status state="up"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="open"/>
      <service name="http" product="nginx" version="1.18.0" method="probed"/>
    </port></ports>
  </host>
</nmaprun>
"""


def test_health_and_admin_bootstrap(client):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_auth_required_and_login(client, auth_headers):
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/auth/me", headers=auth_headers).json()["username"] == "admin"
    bad = client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert bad.status_code == 401


def test_rbac_denies_viewer_user_management(client, admin_token):
    from tests.helpers import create_user

    create_user("viewer1", "viewer")
    token = client.post("/api/v1/auth/login", json={"username": "viewer1", "password": "ViewerPassword123!"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/users", headers=headers).status_code == 403
    admin_resp = client.get("/api/v1/users", headers={"Authorization": f"Bearer {admin_token}"})
    assert admin_resp.status_code == 200, admin_resp.text


def test_authorized_network_crud_and_cidr_validation(client, auth_headers):
    assert client.post("/api/v1/networks", json={"cidr": "not-a-cidr"}, headers=auth_headers).status_code == 422
    resp = client.post("/api/v1/networks", json={"cidr": "127.0.0.0/24", "name": "loopback lab"}, headers=auth_headers)
    assert resp.status_code == 201, resp.text
    assert any(n["cidr"] == "127.0.0.0/24" for n in client.get("/api/v1/networks", headers=auth_headers).json())
    net_id = resp.json()["id"]
    assert client.delete(f"/api/v1/networks/{net_id}", headers=auth_headers).status_code == 204


def test_nmap_xml_parser_reads_real_portid():
    from backend.tools.parsers import parse_nmap_xml

    xml = (
        '<?xml version="1.0"?><nmaprun>'
        '<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>'
        '<service name="https" product="nginx" version="1.25"/></port></ports></host>'
        "</nmaprun>"
    )
    parsed = parse_nmap_xml(xml)
    assert parsed["format"] == "nmap_xml"
    service = parsed["hosts"][0]["services"][0]
    assert service["port"] == 443
    assert service["state"] == "open"
    assert service["name"] == "https"
    assert service["product"] == "nginx"


def test_tool_registry_detect_reports_real_availability(client, auth_headers):
    data = client.get("/api/v1/system/tools", headers=auth_headers).json()["tools"]
    names = {t["name"] for t in data}
    assert {"nmap", "tshark", "local_arp_table", "local_tcp_probe"}.issubset(names)
    nmap = next(t for t in data if t["name"] == "nmap")
    # Availability must be honest on every platform: available only if the binary was
    # really found, and unavailability always states a reason (never faked).
    if nmap["available"]:
        assert nmap["installed"] is True
    else:
        assert nmap["reason"]
    assert any(t["available"] for t in data if t["binary"] == "builtin")
    assert next(t for t in data if t["name"] == "local_arp_table")["available"] is True


def test_policy_denies_unauthorized_target_and_arbitrary_args():
    guard = PolicyGuard()
    with pytest.raises(PolicyDenied):
        guard.assert_target_authorized("8.8.8.8")
    guard.assert_target_authorized("127.0.0.1")
    with pytest.raises(ValidationError):
        assert_no_shell_metachars("127.0.0.1; rm -rf /", "target")
    assert validate_cidr("192.168.1.0/24") == "192.168.1.0/24"
    assert validate_port_list("22,80,443") == "22,80,443"
    with pytest.raises(ValidationError):
        validate_port_list("1-99999")


def test_executor_rejects_unknown_tool_and_invalid_arguments():
    with pytest.raises(Exception):
        tool_registry.get("bash")
    res = tool_registry.execute("local_tcp_probe", {"target": "127.0.0.1; echo pwn", "port": 80})
    assert res.status == "error" and "Forbidden characters" in res.error
    res2 = tool_registry.execute("local_tcp_probe", {"target": "8.8.8.8", "port": 80})
    assert res2.status == "denied"
    res3 = tool_registry.execute("local_tcp_probe", {"target": "127.0.0.1", "port": 80, "evil": 1})
    assert res3.status == "error"


def test_executor_real_local_tcp_probe():
    import socket

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        result = tool_registry.execute("local_tcp_probe", {"target": "127.0.0.1", "port": port})
        assert result.status == "ok"
        assert result.parsed["state"] == "open"
        assert result.parsed["port"] == port
    finally:
        srv.close()


def test_parsers_extract_real_fields():
    parsed = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert parsed["hosts"][0]["ip"] == "127.0.0.1"
    assert parsed["hosts"][0]["services"][0]["version"] == "1.18.0"
    arp = parse_arp_scan("192.168.1.10\t00:11:22:33:44:55\tCisco Systems")
    assert arp["hosts"][0]["mac"] == "00:11:22:33:44:55"
