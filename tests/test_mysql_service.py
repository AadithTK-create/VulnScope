from unittest.mock import patch

from backend.services.vulnerability_service import (
    assess_detected_services,
    extract_mysql_version,
    identify_product,
)


def make_mysql_cve(version="8.0.36"):
    return {
        "cve": {"id": "CVE-TEST-MYSQL"},
        "configurations": [{
            "nodes": [{
                "operator": "OR",
                "cpeMatch": [{
                    "vulnerable": True,
                    "criteria": (
                        "cpe:2.3:a:oracle:mysql:"
                        f"{version}:*:*:*:*:*:*:*"
                    ),
                }],
            }],
        }],
    }


def test_mysql_product_is_recognized():
    assert identify_product("MySQL") == "mysql"
    assert identify_product("MySQL Community Server") == "mysql"


def test_mysql_client_and_tool_products_are_not_matched_as_server():
    for product in (
        "MySQL Router",
        "MySQL Connector/J",
        "MySQL Workbench",
        "MySQL Shell",
        "MySQL Proxy",
        "MySQL Cluster",
        "MySQL Client",
    ):
        assert identify_product(product) is None


def test_mysql_upstream_version_is_extracted():
    assert extract_mysql_version("5.0.51a") == ("5.0.51a", False)


def test_mysql_distribution_revision_is_marked_uncertain():
    assert extract_mysql_version("5.0.51a-3ubuntu5") == ("5.0.51a", True)


def test_mysql_known_upstream_version_is_assessed_and_requires_verification():
    ports = [{
        "port": 3306,
        "protocol": "tcp",
        "product": "MySQL",
        "service": "mysql",
        "version": "8.0.36",
    }]

    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe",
        return_value=[make_mysql_cve()],
    ) as mock_search:
        results = assess_detected_services(ports)

    mock_search.assert_called_once_with(
        "cpe:2.3:a:oracle:mysql:8.0.36:*:*:*:*:*:*:*"
    )
    assert len(results[0]["potential_matches"]) == 1
    assert len(results[0]["verification_required"]) == 1
    assert results[0]["confirmed_vulnerabilities"] == []


def test_mysql_distribution_revision_stays_in_review():
    ports = [{
        "port": 3306,
        "protocol": "tcp",
        "product": "MySQL",
        "service": "mysql",
        "version": "5.0.51a-3ubuntu5",
    }]

    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe",
        return_value=[make_mysql_cve("5.0.51a")],
    ) as mock_search:
        results = assess_detected_services(ports)

    mock_search.assert_called_once_with(
        "cpe:2.3:a:oracle:mysql:5.0.51a:*:*:*:*:*:*:*"
    )
    assert results[0]["status"] == "REVIEW_REQUIRED"
    assert results[0]["potential_matches"] == []
    assert results[0]["needs_review"] == [make_mysql_cve("5.0.51a")]


def test_unrecognized_mysql_banner_is_not_queried_as_a_cpe():
    ports = [{
        "port": 3306,
        "protocol": "tcp",
        "product": "MySQL",
        "service": "mysql",
        "version": "8.0.36 (Ubuntu)",
    }]

    with patch(
        "backend.services.vulnerability_service.search_cves_by_cpe"
    ) as mock_search:
        results = assess_detected_services(ports)

    mock_search.assert_not_called()
    assert results[0]["status"] == "REVIEW_REQUIRED"
    assert "could not be safely normalized" in results[0]["reason"]
    assert results[0]["potential_matches"] == []
