from unittest.mock import patch

from backend.services.vulnerability_service import (
    assess_detected_services
)


def test_vsftpd_uses_correct_cpe():
    fake_cve = {
        "cve_id": "CVE-TEST-003",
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
        result = assess_detected_services([
            {
                "port": 21,
                "protocol": "tcp",
                "service": "ftp",
                "product": "vsftpd",
                "version": "2.3.4"
            }
        ])

    searched_cpe = mock_search.call_args.args[0]

    assert searched_cpe == (
        "cpe:2.3:a:vsftpd_project:vsftpd:"
        "2.3.4:*:*:*:*:*:*:*"
    )


def test_vsftpd_matching_results_are_potential_matches():
    fake_cve = {
        "cve_id": "CVE-TEST-004",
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
                "port": 21,
                "protocol": "tcp",
                "service": "ftp",
                "product": "vsftpd",
                "version": "2.3.4"
            }
        ])

    assert result[0]["status"] == "ASSESSED"
    assert result[0]["potential_matches"] == [fake_cve]
    assert result[0]["needs_review"] == []


def test_vsftpd_2011_backdoor_requires_build_origin_verification():
    backdoor_cve = {
        "cve_id": "CVE-2011-2523",
        "cvss_score": 9.8,
        "description": (
            "vsftpd 2.3.4 downloaded between 20110630 and 20110703 "
            "contains a backdoor."
        ),
    }

    with (
        patch(
            "backend.services.vulnerability_service.search_cves_by_cpe",
            return_value=[backdoor_cve],
        ),
        patch(
            "backend.services.vulnerability_service.assess_product_cve",
            return_value="MATCH",
        ),
    ):
        results = assess_detected_services([{
            "port": 21,
            "protocol": "tcp",
            "service": "ftp",
            "product": "vsftpd",
            "version": "2.3.4",
        }])

    assert results[0]["potential_matches"] == []
    assert results[0]["verification_required"] == []
    assert results[0]["needs_review"] == [backdoor_cve]
