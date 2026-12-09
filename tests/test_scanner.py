from datetime import datetime

import nmap
import pytest

from scanner import nmap_scanner
from scanner.target_validator import validate_target


TARGET = "192.168.56.102"


class FakeHost(dict):
    def __init__(self, protocols=None, state="up", hostname="lab-target", osmatch=None):
        super().__init__(protocols or {})
        self._state = state
        self._hostname = hostname
        self._osmatch = osmatch or []

    def all_protocols(self):
        return list(self.keys())

    def state(self):
        return self._state

    def hostname(self):
        return self._hostname

    def get(self, key, default=None):
        if key == "osmatch":
            return self._osmatch
        return super().get(key, default)


class FakeScanner:
    def __init__(self, hosts=None, host_data=None, error=None):
        self._hosts = hosts or []
        self._host_data = host_data or {}
        self._error = error
        self.calls = []

    def scan(self, **kwargs):
        self.calls.append(kwargs)
        if self._error:
            raise self._error

    def all_hosts(self):
        return self._hosts

    def __getitem__(self, target):
        return self._host_data[target]


def test_validate_target_accepts_authorized_lab_ip():
    assert validate_target(TARGET) is True


def test_validate_target_rejects_external_and_invalid_ips():
    assert validate_target("8.8.8.8") is False
    assert validate_target("192.168.56.999") is False
    assert validate_target("192.168.56.102;whoami") is False


def test_scan_target_uses_static_arguments_timeout_and_returns_metadata(monkeypatch):
    host = FakeHost(
        protocols={
            "tcp": {
                22: {
                    "state": "open",
                    "name": "ssh",
                    "product": "OpenSSH",
                    "version": "9.0",
                    "extrainfo": "protocol 2.0",
                },
                70000: {"name": "invalid"},
                23: {
                    "state": "filtered",
                    "name": "telnet",
                    "product": "Telnet service",
                    "version": "1.0",
                },
                25: {
                    "state": "closed",
                    "name": "smtp",
                    "product": "SMTP service",
                    "version": "1.0",
                },
                53: {
                    "state": "open|filtered",
                    "name": "domain",
                    "product": "DNS service",
                    "version": "1.0",
                },
            }
        },
        osmatch=[{"name": "Linux", "accuracy": "98", "osclass": []}],
    )
    scanner = FakeScanner(hosts=[TARGET], host_data={TARGET: host})
    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", lambda: scanner)

    result = nmap_scanner.scan_target(TARGET, timeout_seconds=45)

    assert scanner.calls == [{
        "hosts": TARGET,
        "arguments": "-sV -O -T3",
        "timeout": 45,
    }]
    assert result["status"] == "up"
    assert result["ports"] == [{
        "port": 22,
        "protocol": "tcp",
        "state": "open",
        "service": "ssh",
        "product": "OpenSSH",
        "version": "9.0",
        "extra_info": "protocol 2.0",
    }]
    assert result["os_detection"][0]["name"] == "Linux"
    assert isinstance(datetime.fromisoformat(result["scan_started_at"]), datetime)
    assert isinstance(datetime.fromisoformat(result["scan_ended_at"]), datetime)
    assert result["duration_seconds"] >= 0


def test_scan_target_returns_not_detected_when_host_is_absent(monkeypatch):
    scanner = FakeScanner()
    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", lambda: scanner)

    result = nmap_scanner.scan_target(TARGET)

    assert result["status"] == "not_detected"
    assert result["ports"] == []
    assert result["os_detection"] == []
    assert "scan_started_at" in result
    assert "scan_ended_at" in result


def test_scan_target_handles_host_with_no_open_ports(monkeypatch):
    scanner = FakeScanner(
        hosts=[TARGET],
        host_data={TARGET: FakeHost(protocols={"tcp": {}})},
    )
    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", lambda: scanner)

    result = nmap_scanner.scan_target(TARGET)

    assert result["status"] == "up"
    assert result["ports"] == []


def test_scan_target_excludes_closed_filtered_and_ambiguous_ports(monkeypatch):
    host = FakeHost(protocols={
        "tcp": {
            21: {"state": "open", "name": "ftp"},
            22: {"state": "filtered", "name": "ssh"},
            23: {"state": "closed", "name": "telnet"},
            24: {"state": "open|filtered", "name": "unknown"},
        },
    })
    scanner = FakeScanner(hosts=[TARGET], host_data={TARGET: host})
    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", lambda: scanner)

    result = nmap_scanner.scan_target(TARGET)

    assert [port["port"] for port in result["ports"]] == [21]
    assert result["ports"][0]["state"] == "open"


def test_scan_target_converts_nmap_timeout_to_clear_runtime_error(monkeypatch):
    scanner = FakeScanner(error=nmap.PortScannerTimeout("timed out"))
    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", lambda: scanner)

    with pytest.raises(RuntimeError, match="timed out after 30 seconds"):
        nmap_scanner.scan_target(TARGET, timeout_seconds=30)


def test_scan_target_converts_nmap_error_to_runtime_error(monkeypatch):
    scanner = FakeScanner(error=nmap.PortScannerError("bad XML"))
    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", lambda: scanner)

    with pytest.raises(RuntimeError, match="Nmap scanning failed"):
        nmap_scanner.scan_target(TARGET)


@pytest.mark.parametrize("timeout", [0, -1, True, 1.5, "30"])
def test_scan_target_rejects_invalid_timeout(timeout):
    with pytest.raises(ValueError, match="timeout"):
        nmap_scanner.scan_target(TARGET, timeout_seconds=timeout)


def test_scan_target_rejects_out_of_scope_target_before_scanning(monkeypatch):
    def unexpected_scanner():
        pytest.fail("Nmap must not be initialized for an out-of-scope target")

    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", unexpected_scanner)

    with pytest.raises(ValueError, match="outside the authorized lab network"):
        nmap_scanner.scan_target("8.8.8.8")


def test_scan_target_reports_missing_nmap_binary(monkeypatch):
    def missing_binary():
        raise OSError("nmap was not found")

    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", missing_binary)

    with pytest.raises(RuntimeError, match="Nmap could not start"):
        nmap_scanner.scan_target(TARGET)
