
from backend.services.vulnerability_matcher import (
    MATCH,
    NO_MATCH,
    REVIEW,
    assess_product_cve
)


VENDOR = "openbsd"
PRODUCT = "openssh"


def make_cve(criteria, vulnerable=True):
    return {
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": vulnerable,
                                "criteria": criteria
                            }
                        ]
                    }
                ]
            }
        ]
    }


def test_openssh_exact_version_matches():
    cve = make_cve(
        "cpe:2.3:a:openbsd:openssh:4.7p1:*:*:*:*:*:*:*"
    )

    result = assess_product_cve(
        "4.7p1",
        cve,
        VENDOR,
        PRODUCT
    )

    assert result == MATCH


def test_openssh_different_exact_version_does_not_match():
    cve = make_cve(
        "cpe:2.3:a:openbsd:openssh:4.7p1:*:*:*:*:*:*:*"
    )

    result = assess_product_cve(
        "4.8p1",
        cve,
        VENDOR,
        PRODUCT
    )

    assert result == NO_MATCH


def test_openssh_version_range_matches():
    cve = make_cve(
        "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    )

    cve["configurations"][0]["nodes"][0]["cpeMatch"][0][
        "versionEndIncluding"
    ] = "4.7p1"

    result = assess_product_cve(
        "4.7p1",
        cve,
        VENDOR,
        PRODUCT
    )

    assert result == MATCH


def test_openssh_wrong_vendor_requires_review():
    cve = make_cve(
        "cpe:2.3:a:other_vendor:openssh:4.7p1:*:*:*:*:*:*:*"
    )

    result = assess_product_cve(
        "4.7p1",
        cve,
        VENDOR,
        PRODUCT
    )

    assert result == REVIEW


def test_openssh_environmental_cpe_requires_review():
    cve = make_cve(
        "cpe:2.3:a:openbsd:openssh:4.7p1:*:*:*:*:*:*:*",
        vulnerable=False
    )

    result = assess_product_cve(
        "4.7p1",
        cve,
        VENDOR,
        PRODUCT
    )

    assert result == REVIEW


def test_openssh_invalid_version_requires_review():
    cve = make_cve(
        "cpe:2.3:a:openbsd:openssh:4.7p1:*:*:*:*:*:*:*"
    )

    result = assess_product_cve(
        "invalid-version",
        cve,
        VENDOR,
        PRODUCT
    )

    assert result == REVIEW
