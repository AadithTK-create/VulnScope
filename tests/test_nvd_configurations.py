
from backend.services.vulnerability_matcher import (
    MATCH,
    NO_MATCH,
    REVIEW,
    assess_product_cve,
)


VENDOR = "openbsd"
PRODUCT = "openssh"
VERSION = "4.7p1"


def make_cpe(vendor, product, version="*", vulnerable=True):
    return {
        "vulnerable": vulnerable,
        "criteria": (
            f"cpe:2.3:a:{vendor}:{product}:"
            f"{version}:*:*:*:*:*:*:*"
        ),
    }


def make_node(cpe_matches, operator="OR", negate=False):
    return {
        "operator": operator,
        "negate": negate,
        "cpeMatch": cpe_matches,
    }


def make_cve(nodes, operator="AND", negate=False):
    return {
        "configurations": [
            {
                "operator": operator,
                "negate": negate,
                "nodes": nodes,
            }
        ]
    }


def test_configuration_or_matches_target_product():
    cve = make_cve([
        make_node([
            make_cpe(VENDOR, PRODUCT, VERSION)
        ])
    ], operator="OR")

    assert assess_product_cve(
        VERSION, cve, VENDOR, PRODUCT
    ) == MATCH


def test_configuration_and_requires_all_conditions():
    cve = make_cve([
        make_node([
            make_cpe(VENDOR, PRODUCT, VERSION)
        ]),
        make_node([
            make_cpe("debian", "debian_linux", "8", False)
        ]),
    ], operator="AND")

    assert assess_product_cve(
        VERSION, cve, VENDOR, PRODUCT
    ) == REVIEW


def test_configuration_or_accepts_matching_alternative():
    cve = make_cve([
        make_node([
            make_cpe(VENDOR, PRODUCT, VERSION)
        ]),
        make_node([
            make_cpe("other_vendor", "other_product", "1.0")
        ]),
    ], operator="OR")

    assert assess_product_cve(
        VERSION, cve, VENDOR, PRODUCT
    ) == MATCH


def test_environmental_cpe_requires_review():
    cve = make_cve([
        make_node([
            make_cpe("debian", "debian_linux", "8", False)
        ])
    ])

    assert assess_product_cve(
        VERSION, cve, VENDOR, PRODUCT
    ) == REVIEW


def test_configuration_negate_reverses_match():
    cve = make_cve([
        make_node([
            make_cpe(VENDOR, PRODUCT, VERSION)
        ])
    ], operator="OR", negate=True)

    assert assess_product_cve(
        VERSION, cve, VENDOR, PRODUCT
    ) == NO_MATCH


def test_node_and_operator_requires_all_conditions():
    node = make_node([
        make_cpe(VENDOR, PRODUCT, VERSION),
        make_cpe("other_vendor", "other_product", "1.0"),
    ], operator="AND")

    cve = make_cve([node])

    assert assess_product_cve(
        VERSION, cve, VENDOR, PRODUCT
    ) == REVIEW


def test_node_or_operator_accepts_matching_alternative():
    node = make_node([
        make_cpe(VENDOR, PRODUCT, VERSION),
        make_cpe("other_vendor", "other_product", "1.0"),
    ], operator="OR")

    cve = make_cve([node])

    assert assess_product_cve(
        VERSION, cve, VENDOR, PRODUCT
    ) == MATCH
