
import requests

CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

APACHE_CPE = "cpe:2.3:a:apache:http_server:2.2.8:*:*:*:*:*:*:*"

params = {
    "cpeName": APACHE_CPE,
    "resultsPerPage": 20
}


def print_configurations(configurations):
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                print("CPE criteria:", match.get("criteria"))
                print("Vulnerable:", match.get("vulnerable"))
                print("Start including:", match.get("versionStartIncluding"))
                print("Start excluding:", match.get("versionStartExcluding"))
                print("End including:", match.get("versionEndIncluding"))
                print("End excluding:", match.get("versionEndExcluding"))


def main():
    print("Checking Apache 2.2.8 CVE applicability...")

    try:
        response = requests.get(
            CVE_API_URL,
            params=params,
            timeout=30
        )

        response.raise_for_status()
        data = response.json()

        print("Total CVEs:", data.get("totalResults", 0))

        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})

            print("\n" + "=" * 60)
            print("CVE ID:", cve.get("id"))

            metrics = cve.get("metrics", {})
            for metric_type in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                metric_list = metrics.get(metric_type, [])

                if metric_list:
                    cvss = metric_list[0].get("cvssData", {})
                    print("CVSS Score:", cvss.get("baseScore"))
                    print("Severity:", cvss.get("baseSeverity"))
                    break

            print("Applicability criteria:")
            print_configurations(cve.get("configurations", []))

    except requests.RequestException as error:
        print("NVD API error:", error)

if __name__ == "__main__":
    main()
