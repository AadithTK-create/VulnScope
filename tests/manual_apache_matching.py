
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.services.cve_service import search_cves_by_cpe
from backend.services.vulnerability_matcher import assess_apache_cve

def main():
    APACHE_CPE = "cpe:2.3:a:apache:http_server:2.2.8:*:*:*:*:*:*:*"
    APACHE_VERSION = "2.2.8"

    print("Testing improved Apache CVE matching...")

    results = search_cves_by_cpe(APACHE_CPE)

    matched = []
    not_affected = []
    needs_review = []

    for cve in results:
        status = assess_apache_cve(APACHE_VERSION, cve)

        if status == "MATCH":
            matched.append(cve)
        elif status == "NO_MATCH":
            not_affected.append(cve)
        else:
            needs_review.append(cve)

    print("\nNVD records retrieved:", len(results))
    print("Version matches:", len(matched))
    print("Not affected:", len(not_affected))
    print("Needs review:", len(needs_review))

    print("\n--- Preliminary version matches ---")

    for cve in matched:
        print(
            cve["cve_id"],
            "| Score:", cve["cvss_score"],
            "| Severity:", cve["severity"]
        )

    print("\n--- Needs manual review ---")

    for cve in needs_review:
        print(cve["cve_id"], "|", cve["severity"])

    print("\nImproved matching test completed!")
    print("\n--- Debugging suspicious CVEs ---")

    suspicious_ids = [
        "CVE-2008-0455",
        "CVE-2008-0456",
        "CVE-2008-2364"
    ]

    def print_nodes(nodes, level=0):
        for node in nodes:
            indent = "  " * level

            print(indent + "Operator:", node.get("operator"))
            print(indent + "Negate:", node.get("negate", False))

            for match in node.get("cpeMatch", []):
                print(indent + "CPE:", match.get("criteria"))
                print(indent + "Vulnerable:", match.get("vulnerable"))
                print(indent + "Start including:", match.get("versionStartIncluding"))
                print(indent + "Start excluding:", match.get("versionStartExcluding"))
                print(indent + "End including:", match.get("versionEndIncluding"))
                print(indent + "End excluding:", match.get("versionEndExcluding"))

            print_nodes(node.get("children", []), level + 1)


    for cve in results:
        if cve["cve_id"] in suspicious_ids:
            print("\nCVE:", cve["cve_id"])

            for configuration in cve.get("configurations", []):
                print_nodes(configuration.get("nodes", []))

if __name__ == "__main__":
    main()
