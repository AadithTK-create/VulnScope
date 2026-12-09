
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner.nmap_scanner import scan_target
from backend.database import save_scan, check_database

TARGET = "192.168.56.102"


if __name__ == "__main__":

    print("Checking MongoDB connection...")

    if not check_database():
        print("MongoDB is not connected!")
        raise SystemExit(1)

    print("MongoDB connected!")

    print("\nStarting Nmap scan...")

    scan_results = scan_target(TARGET)

    print("Scan completed!")

    print("\nSaving results to MongoDB...")

    scan_id = save_scan(scan_results)

    print("Scan saved successfully!")
    print("MongoDB Scan ID:", scan_id)
