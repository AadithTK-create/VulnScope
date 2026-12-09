from unittest.mock import patch

from backend.services.vulnerability_service import (
    assess_detected_services,
    extract_openssh_version
)


def test_extract_openssh_distribution_version():
    result = extract_openssh_version("4.7p1 Debian 8ubuntu1")

    assert result == ("4.7p1", True)


def test_openssh_distribution_version_requires_review():
    fake_cve = {
        "cve_id": "CVE-TEST-001",
        "cvss_score": 9.8
    }

    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe",
        return_value=[fake_cve]
    ) as mock_search:

        result = assess_detected_services([
            {
                "port": 22,
                "protocol": "tcp",
                "service": "ssh",
                "product": "OpenSSH",
                "version": "4.7p1 Debian 8ubuntu1"
            }
        ])

    assert len(result) == 1
    assert result[0]["status"] == "REVIEW_REQUIRED"
    assert result[0]["potential_matches"] == []
    assert result[0]["needs_review"] == [fake_cve]

    searched_cpe = mock_search.call_args.args[0]
    assert "openbsd:openssh:4.7p1:" in searched_cpe


def test_openssh_clean_version_uses_generic_matcher():
    fake_cve = {
        "cve_id": "CVE-TEST-002",
        "cvss_score": 7.5
    }

    with (
        patch(
            "backend.services.vulnerability_service.search_cves_by_cpe",
            return_value=[fake_cve]
        ),
        patch(
            "backend.services.vulnerability_service.assess_product_cve",
            return_value="MATCH"
        ) as mock_matcher
    ):

        result = assess_detected_services([
            {
                "port": 22,
                "protocol": "tcp",
                "service": "ssh",
                "product": "OpenSSH",
                "version": "9.8"
            }
        ])

    mock_matcher.assert_called_once()
    assert result[0]["status"] == "ASSESSED"
    assert result[0]["potential_matches"] == [fake_cve]


def test_unrecognized_openssh_banner_is_not_queried_as_a_cpe():
    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe"
    ) as mock_search:
        result = assess_detected_services([
            {
                "port": 22,
                "protocol": "tcp",
                "service": "ssh",
                "product": "OpenSSH",
                "version": "OpenSSH_9.8p1 Debian",
            }
        ])

    mock_search.assert_not_called()
    assert result[0]["status"] == "REVIEW_REQUIRED"
    assert result[0]["potential_matches"] == []
    assert "could not be safely normalized" in result[0]["reason"]
