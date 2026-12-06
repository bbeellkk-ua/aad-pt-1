import pytest
from pydantic import ValidationError

from security_analyst.schemas import BlockIpInput, CveSearchInput, IpReputationInput, PortScanInput, SeverityInput, WhoisInput


def test_valid_private_ip_is_accepted():
    assert IpReputationInput(ip_address="192.168.45.12").ip_address == "192.168.45.12"


@pytest.mark.parametrize("value", ["999.1.1.1", "not-an-ip", ""])
def test_invalid_ip_is_rejected(value):
    with pytest.raises(ValidationError):
        IpReputationInput(ip_address=value)


def test_port_range_is_normalized():
    assert PortScanInput(host="example.com", port_range="80-443").port_range == "80-443"


@pytest.mark.parametrize("value", ["0-10", "22-70000", "100-1", "1-2048", "all"])
def test_invalid_port_range_is_rejected(value):
    with pytest.raises(ValidationError):
        PortScanInput(host="example.com", port_range=value)


def test_bad_whois_target_is_rejected():
    with pytest.raises(ValidationError):
        WhoisInput(domain_or_ip="localhost")


def test_cve_schema_rejects_empty_software():
    with pytest.raises(ValidationError):
        CveSearchInput(software="", version="1.0")


def test_severity_requires_indicators():
    with pytest.raises(ValidationError):
        SeverityInput(indicators=[])


@pytest.mark.parametrize("hours", [0, 721])
def test_block_duration_is_bounded(hours):
    with pytest.raises(ValidationError):
        BlockIpInput(ip_address="8.8.8.8", reason="Confirmed malicious traffic", duration_hours=hours)
