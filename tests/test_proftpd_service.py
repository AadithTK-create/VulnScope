from unittest.mock import patch

from backend.services.vulnerability_service import (
    assess_detected_services
)


def test_proftpd_uses_correct_cpe():
    fake_cve = {
        "cve_id": "CVE-TEST-005",
        "cvss_score": 8.0
    }

    with (
        patch(
            "backend.services.vulnerability_service.search_cves_by_cpe",
            return_value=[fake_cve]
        ) as mock_search,
        patch(
            "backend.services.vulnerability_service.assess_product_cve",
            return_value="MATCH"
        )
    ):
        assess_detected_services([
            {
                "port": 2121,
                "protocol": "tcp",
                "service": "ftp",
                "product": "ProFTPD",
                "version": "1.3.1"
            }
        ])

    assert mock_search.call_args.args[0] == (
        "cpe:2.3:a:proftpd:proftpd:"
        "1.3.1:*:*:*:*:*:*:*"
    )


def test_proftpd_matching_results_are_potential_matches():
    fake_cve = {
        "cve_id": "CVE-TEST-006",
        "cvss_score": 8.0
    }

    with (
        patch(
            "backend.services.vulnerability_service.search_cves_by_cpe",
            return_value=[fake_cve]
        ),
        patch(
            "backend.services.vulnerability_service.assess_product_cve",
            return_value="MATCH"
        )
    ):
        result = assess_detected_services([
            {
                "port": 2121,
                "protocol": "tcp",
                "service": "ftp",
                "product": "ProFTPD",
                "version": "1.3.1"
            }
        ])

    assert result[0]["status"] == "ASSESSED"
    assert result[0]["potential_matches"] == [fake_cve]
    assert result[0]["needs_review"] == []