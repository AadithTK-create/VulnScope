import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner.nmap_scanner import scan_target


TARGET = "192.168.56.102"


if __name__ == "__main__":
    print("Starting VulnScope Nmap Scanner...")
    print("Target:", TARGET)

    try:
        results = scan_target(TARGET)

        print("\nScan Status:", results["status"])
        print("Target:", results["target"])
        print("Hostname:", results["hostname"])

        print("\nDetected Ports and Services:")

        for port in results["ports"]:
            print(
                f"Port: {port['port']} | "
                f"Service: {port['service']} | "
                f"Version: {port['product']} {port['version']}"
            )

        print("\nVulnScope scan completed!")

    except Exception as error:
        print("\nScan failed:", error)
