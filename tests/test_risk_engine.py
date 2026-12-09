
from backend.services.risk_engine import (
    classify_severity,
    generate_risk_assessment
)


def test_critical_severity():
    assert classify_severity(9.8) == "CRITICAL"


def test_high_severity():
    assert classify_severity(8.0) == "HIGH"


def test_medium_severity():
    assert classify_severity(5.5) == "MEDIUM"


def test_low_severity():
    assert classify_severity(2.5) == "LOW"


def test_no_severity():
    assert classify_severity(0.0) == "NONE"


def test_unknown_severity():
    assert classify_severity(None) == "UNKNOWN"


def test_malformed_cvss_scores_are_unknown():
    for score in ("not-a-score", float("nan"), float("inf"), -0.1, 10.1, True):
        assert classify_severity(score) == "UNKNOWN"


def test_risk_assessment_ignores_malformed_scores():
    result = generate_risk_assessment([
        {
            "product": "Unknown service",
            "potential_matches": [
                {"cve_id": "CVE-TEST-201", "cvss_score": "bad"},
                {"cve_id": "CVE-TEST-202", "cvss_score": 9.0},
            ],
        }
    ])

    assert result["overall_risk_score"] == 9.0
    assert result["overall_severity"] == "CRITICAL"
    assert result["severity_counts"]["UNKNOWN"] == 1
    assert result["severity_counts"]["CRITICAL"] == 1


def test_risk_assessment_calculation():

    sample_assessments = [
        {
            "product": "Apache httpd",
            "version": "2.2.8",
            "port": 80,
            "potential_matches": [
                {"cve_id": "CVE-TEST-001", "cvss_score": 9.8},
                {"cve_id": "CVE-TEST-002", "cvss_score": 7.5},
                {"cve_id": "CVE-TEST-003", "cvss_score": 5.5},
                {"cve_id": "CVE-TEST-004", "cvss_score": 2.5}
            ],
            "needs_review": [
                {"cve_id": "CVE-TEST-005"}
            ]
        }
    ]

    result = generate_risk_assessment(sample_assessments)

    assert result["overall_risk_score"] == 9.8
    assert result["overall_severity"] == "CRITICAL"
    assert result["total_potential_matches"] == 4
    assert result["total_needs_review"] == 1


def test_severity_counts():

    sample_assessments = [
        {
            "product": "Apache httpd",
            "version": "2.2.8",
            "port": 80,
            "potential_matches": [
                {"cve_id": "CVE-TEST-001", "cvss_score": 9.8},
                {"cve_id": "CVE-TEST-002", "cvss_score": 7.5},
                {"cve_id": "CVE-TEST-003", "cvss_score": 5.5},
                {"cve_id": "CVE-TEST-004", "cvss_score": 2.5}
            ],
            "needs_review": []
        }
    ]

    result = generate_risk_assessment(sample_assessments)

    assert result["severity_counts"]["CRITICAL"] == 1
    assert result["severity_counts"]["HIGH"] == 1
    assert result["severity_counts"]["MEDIUM"] == 1
    assert result["severity_counts"]["LOW"] == 1


def test_risk_assessment_aggregates_verification_and_confirmation_fields():
    assessments = [
        {
            "product": "Apache httpd",
            "version": "2.2.8",
            "port": 80,
            "potential_matches": [{"cve_id": "CVE-TEST-101", "cvss_score": 9.1}],
            "needs_review": [{"cve_id": "CVE-TEST-102"}],
            "verification_required": [
                {"cve_id": "CVE-TEST-101"},
                {"cve_id": "CVE-TEST-103"},
            ],
            "confirmed_vulnerabilities": [{"cve_id": "CVE-TEST-104"}],
        }
    ]

    result = generate_risk_assessment(assessments)

    assert result["total_verification_required"] == 2
    assert result["total_confirmed_vulnerabilities"] == 1
    assert result["service_results"][0]["verification_required"] == 2
    assert result["service_results"][0]["confirmed_vulnerabilities"] == 1
