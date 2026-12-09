
from backend.services.vulnerability_matcher import (
    MATCH,
    NO_MATCH,
    REVIEW,
    assess_apache_cve,
)


def make_cpe(vendor, product, version="*", vulnerable=True):
    return {
        "vulnerable": vulnerable,
        "criteria": (
            f"cpe:2.3:a:{vendor}:{product}:"
            f"{version}:*:*:*:*:*:*:*"
        ),
    }


def make_os_cpe(vendor, product, version="*", vulnerable=False):
    return {
        "vulnerable": vulnerable,
        "criteria": (
            f"cpe:2.3:o:{vendor}:{product}:"
            f"{version}:*:*:*:*:*:*:*"
        ),
    }


def make_node(cpe_matches, operator="OR"):
    return {
        "operator": operator,
        "cpeMatch": cpe_matches,
    }


def make_environment(os_family=None):
    if os_family == "linux":
        os_detection = [{
            "name": "Linux 2.6.9 - 2.6.33",
            "accuracy": "100",
            "os_classes": [{
                "vendor": "Linux",
                "osfamily": "Linux",
                "osgen": "2.6.X",
            }],
        }]

    elif os_family == "windows":
        os_detection = [{
            "name": "Microsoft Windows 10",
            "accuracy": "100",
            "os_classes": [{
                "vendor": "Microsoft",
                "osfamily": "Windows",
                "osgen": "10",
            }],
        }]

    else:
        os_detection = []

    return {
        "os_detection": os_detection,
        "ports": [{
            "port": 80,
            "product": "Apache httpd",
            "service": "http",
            "version": "2.2.8",
        }],
    }


def make_windows_only_cve():
    return {
        "configurations": [{
            "operator": "AND",
            "nodes": [
                make_node([
                    {
                        "vulnerable": True,
                        "criteria": (
                            "cpe:2.3:a:apache:http_server:"
                            "*:*:*:*:*:*:*:*"
                        ),
                        "versionStartIncluding": "2.2.0",
                        "versionEndIncluding": "2.2.14",
                    }
                ]),
                make_node([
                    make_os_cpe(
                        "microsoft",
                        "windows",
                    )
                ]),
            ],
        }]
    }


def test_linux_target_does_not_match_windows_only_vulnerability():
    result = assess_apache_cve(
        "2.2.8",
        make_windows_only_cve(),
        make_environment("linux"),
    )

    assert result == NO_MATCH


def test_windows_target_matches_windows_only_vulnerability():
    result = assess_apache_cve(
        "2.2.8",
        make_windows_only_cve(),
        make_environment("windows"),
    )

    assert result == MATCH


def test_unknown_os_requires_manual_review():
    result = assess_apache_cve(
        "2.2.8",
        make_windows_only_cve(),
        make_environment(),
    )

    assert result == REVIEW


def test_specific_windows_release_requires_manual_review():
    cve = {
        "configurations": [{
            "operator": "AND",
            "nodes": [
                make_node([
                    make_cpe(
                        "apache",
                        "http_server",
                        "*",
                    )
                ]),
                make_node([
                    make_os_cpe(
                        "microsoft",
                        "windows_10",
                        "22h2",
                    )
                ]),
            ],
        }]
    }

    result = assess_apache_cve(
        "2.2.8",
        cve,
        make_environment("windows"),
    )

    assert result == REVIEW


def test_specific_linux_distribution_requires_manual_review():
    cve = {
        "configurations": [{
            "operator": "AND",
            "nodes": [
                make_node([
                    make_cpe(
                        "apache",
                        "http_server",
                        "*",
                    )
                ]),
                make_node([
                    make_os_cpe(
                        "canonical",
                        "ubuntu_linux",
                        "18.04",
                    )
                ]),
            ],
        }]
    }

    result = assess_apache_cve(
        "2.2.8",
        cve,
        make_environment("linux"),
    )

    assert result == REVIEW


def test_missing_mod_perl_information_requires_review():
    cve = {
        "configurations": [{
            "operator": "AND",
            "nodes": [
                make_node([
                    make_cpe(
                        "apache",
                        "mod_perl",
                        "2.0",
                    )
                ]),
                make_node([
                    make_cpe(
                        "apache",
                        "http_server",
                        "2.2.8",
                        vulnerable=False,
                    )
                ]),
            ],
        }]
    }

    result = assess_apache_cve(
        "2.2.8",
        cve,
        make_environment("linux"),
    )

    assert result == REVIEW
