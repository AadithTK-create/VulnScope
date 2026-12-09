import json
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.services.vulnerability_service import assess_detected_services


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "nvd_regression_cases.json"
FIXTURE_DATA = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = {case["cve_id"]: case for case in FIXTURE_DATA["cases"]}


def make_cve(record):
    return {
        "cve_id": record["cve_id"],
        "configurations": [{
            "operator": "OR",
            "nodes": [{
                "operator": "OR",
                "cpeMatch": [record["cpe_match"]],
            }],
        }],
    }


@pytest.mark.parametrize(
    "cve_id,product,service,matched_version,unmatched_version,expected_cpe",
    [
        (
            "CVE-2021-41773",
            "Apache httpd",
            "http",
            "2.4.49",
            "2.4.48",
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        ),
        (
            "CVE-2023-48795",
            "OpenSSH",
            "ssh",
            "9.5p1",
            "9.6",
            "cpe:2.3:a:openbsd:openssh:9.5p1:*:*:*:*:*:*:*",
        ),
        (
            "CVE-2015-3306",
            "ProFTPD",
            "ftp",
            "1.3.5",
            "1.3.6",
            "cpe:2.3:a:proftpd:proftpd:1.3.5:*:*:*:*:*:*:*",
        ),
        (
            "CVE-2023-21880",
            "MySQL",
            "mysql",
            "8.0.31",
            "8.0.32",
            "cpe:2.3:a:oracle:mysql:8.0.31:*:*:*:*:*:*:*",
        ),
    ],
)
def test_nvd_fixture_matches_and_rejects_version_boundaries(
    cve_id,
    product,
    service,
    matched_version,
    unmatched_version,
    expected_cpe,
):
    cve = make_cve(CASES[cve_id])

    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe",
        return_value=[cve],
    ) as mock_search:
        matched = assess_detected_services([{
            "port": 443,
            "protocol": "tcp",
            "product": product,
            "service": service,
            "version": matched_version,
        }])

    mock_search.assert_called_once_with(expected_cpe)
    assert matched[0]["potential_matches"] == [cve]
    assert matched[0]["verification_required"] == [cve]

    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe",
        return_value=[cve],
    ):
        unmatched = assess_detected_services([{
            "port": 443,
            "protocol": "tcp",
            "product": product,
            "service": service,
            "version": unmatched_version,
        }])

    assert unmatched[0]["potential_matches"] == []
    assert unmatched[0]["needs_review"] == []


def test_nvd_vsftpd_backdoor_version_goes_to_build_origin_review():
    cve = make_cve(CASES["CVE-2011-2523"])

    with (
        patch(
            "backend.services.vulnerability_service.search_cves_by_cpe",
            return_value=[cve],
        ),
        patch(
            "backend.services.vulnerability_service.assess_product_cve",
            return_value="MATCH",
        ),
    ):
        result = assess_detected_services([{
            "port": 21,
            "protocol": "tcp",
            "product": "vsftpd",
            "service": "ftp",
            "version": "2.3.4",
        }])

    assert result[0]["potential_matches"] == []
    assert result[0]["verification_required"] == []
    assert result[0]["needs_review"] == [cve]
