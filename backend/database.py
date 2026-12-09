
import os
import logging

from pymongo import MongoClient
from pymongo.errors import PyMongoError
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()


# MongoDB connection
MONGO_URL = os.getenv("MONGO_URL", "mongodb://localhost:27017/")
logger = logging.getLogger("vulnscope.database")

client = MongoClient(
    MONGO_URL,
    serverSelectionTimeoutMS=3000
)

db = client["vulnscope_db"]
scans_collection = db["scans"]


# Check MongoDB connection
def check_database():
    try:
        client.admin.command("ping")
        return True

    except PyMongoError:
        logger.exception("MongoDB connection check failed")
        return False


# Save complete scan results
def save_scan(scan_data: dict) -> str:
    """
    Save Nmap, OS detection, vulnerability and risk assessment results.
    """

    document = {
        "target": scan_data["target"],
        "status": scan_data["status"],
        "hostname": scan_data.get("hostname", ""),

        # Operating system detection
        "os_detection": scan_data.get("os_detection", []),

        # Network scan results
        "ports": scan_data.get("ports", []),

        # Vulnerability assessment
        "vulnerability_assessments": scan_data.get(
            "vulnerability_assessments", []
        ),

        # Risk assessment
        "risk_assessment": scan_data.get(
            "risk_assessment", {}
        ),

        # Scan timestamp
        "created_at": datetime.now(timezone.utc),
        "scan_started_at": scan_data.get("scan_started_at"),
        "scan_ended_at": scan_data.get("scan_ended_at"),
        "duration_seconds": scan_data.get("duration_seconds"),
    }

    result = scans_collection.insert_one(document)

    return str(result.inserted_id)
