import json

from security_analyst.tools import block_ip, cve_search, ip_reputation, port_scan, safe_invoke, severity_score, whois_lookup


def payload(tool, args):
    return json.loads(safe_invoke(tool, args))


def test_private_ip_reputation_does_not_invent_public_score():
    data = payload(ip_reputation, {"ip_address": "192.168.45.12"})
    assert data["status"] == "success"
    assert data["data"]["threat_score"] is None


def test_investigation_tools_return_standard_json():
    cases = [
        (port_scan, {"host": "192.168.45.12", "port_range": "1-443"}),
        (whois_lookup, {"domain_or_ip": "192.168.45.12"}),
        (cve_search, {"software": "nginx", "version": "1.18.0"}),
        (severity_score, {"indicators": ["CVE CVSS 9.8", "network scan"]}),
        (block_ip, {"ip_address": "192.168.45.12", "reason": "Confirmed malicious scanning", "duration_hours": 24}),
    ]
    for tool, args in cases:
        response = payload(tool, args)
        assert response["status"] == "success"
        assert "data" in response


def test_validation_error_is_standard_json():
    response = payload(ip_reputation, {"ip_address": "bad"})
    assert response["status"] == "error"
    assert response["error"]["code"] == "INVALID_INPUT"


def test_port_scan_exposes_software_for_followup_cve_search():
    response = payload(port_scan, {"host": "192.168.45.12", "port_range": "1-443"})
    names = {(item["software"], item["version"]) for item in response["data"]["open_ports"]}
    assert ("nginx", "1.18.0") in names
