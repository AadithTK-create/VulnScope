
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.services.cve_service import search_cve

def main():
    print("Testing VulnScope NVD configuration extraction...")

    results = search_cve("Apache HTTP Server")

    print("\nCVEs found:", len(results))

    if results:
        first_cve = results[0]

        print("\nCVE ID:", first_cve["cve_id"])
        print("CVSS Score:", first_cve["cvss_score"])
        print("Severity:", first_cve["severity"])

        configurations = first_cve.get("configurations", [])

        print("Configuration data available:", bool(configurations))
        print("Number of configurations:", len(configurations))

        if configurations:
            print("\nConfiguration extraction successful!")
        else:
            print("\nNo configuration data in this CVE record.")

    else:
        print("No CVE results returned.")

if __name__ == "__main__":
    main()
