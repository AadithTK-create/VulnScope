
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.database import scans_collection
from backend.reporting.pdf_report import generate_pdf_report


def main():
    # Retrieve the latest scan from MongoDB
    scan_data = scans_collection.find_one(
        {},
        sort=[("_id", -1)]
    )

    if scan_data is None:
        print("No saved scans found in MongoDB.")
        return

    # Generate the PDF report
    output_path = "reports/VulnScope_Security_Report.pdf"

    pdf_path = generate_pdf_report(
        scan_data,
        output_path
    )

    print("PDF report generated successfully!")
    print("Target:", scan_data.get("target"))
    print("Report location:", pdf_path)


if __name__ == "__main__":
    main()
