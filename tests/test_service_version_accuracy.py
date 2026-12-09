from unittest.mock import patch

import pytest

from backend.services.vulnerability_service import assess_detected_services


@pytest.mark.parametrize(
    "product,version,expected_cpe",
    [
        (
            "Apache httpd",
            "2.4.62-1ubuntu4.15",
            "cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*",
        ),
        (
            "vsftpd",
            "3.0.3 (Ubuntu)",
            "cpe:2.3:a:vsftpd_project:vsftpd:3.0.3:*:*:*:*:*:*:*",
        ),
        (
            "ProFTPD",
            "1.3.1+deb12u1",
            "cpe:2.3:a:proftpd:proftpd:1.3.1:*:*:*:*:*:*:*",
        ),
    ],
)
def test_distribution_suffixed_versions_are_reviewed(product, version, expected_cpe):
    cve = {"cve_id": "CVE-TEST-PACKAGE-SUFFIX"}
    ports = [{
        "port": 443,
        "protocol": "tcp",
        "product": product,
        "service": "unknown",
        "version": version,
    }]

    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe",
        return_value=[cve],
    ) as mock_search:
        results = assess_detected_services(ports)

    mock_search.assert_called_once_with(expected_cpe)
    assert results[0]["status"] == "REVIEW_REQUIRED"
    assert results[0]["potential_matches"] == []
    assert results[0]["needs_review"] == [cve]
    assert "package suffix" in results[0]["reason"]


@pytest.mark.parametrize(
    "product,version",
    [
        ("Apache httpd", "Apache 2.4.62 (Debian)"),
        ("vsftpd", "3.0.x (Ubuntu)"),
        ("ProFTPD", "unknown"),
    ],
)
def test_unrecognized_supported_product_version_is_not_queried(product, version):
    ports = [{
        "port": 443,
        "protocol": "tcp",
        "product": product,
        "service": "unknown",
        "version": version,
    }]

    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe"
    ) as mock_search:
        results = assess_detected_services(ports)

    mock_search.assert_not_called()
    assert results[0]["status"] == "REVIEW_REQUIRED"
    assert results[0]["potential_matches"] == []
    assert "could not be safely normalized" in results[0]["reason"]


def test_nvd_lookup_error_is_recorded_as_service_error(monkeypatch):
    def fail_lookup(_cpe):
        raise RuntimeError("network failure")

    monkeypatch.setattr(
        "backend.services.vulnerability_service.search_cves_by_cpe",
        fail_lookup,
    )

    results = assess_detected_services([{
        "port": 80,
        "protocol": "tcp",
        "product": "Apache httpd",
        "service": "http",
        "version": "2.4.62",
    }])

    assert len(results) == 1
    assert results[0]["status"] == "ERROR"
    assert results[0]["potential_matches"] == []
    assert "Assessment failed" in results[0]["reason"]
