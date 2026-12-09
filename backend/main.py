
import logging
import asyncio
import json
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, IPvAnyAddress
from bson import ObjectId
from pathlib import Path
from pymongo.errors import PyMongoError

from backend.database import (
    check_database,
    scans_collection,
    save_scan
)

from scanner.nmap_scanner import ScanTimeoutError, scan_target

from backend.services.vulnerability_service import (
    assess_detected_services
)

from backend.services.risk_engine import (
    generate_risk_assessment
)

from backend.reporting.pdf_report import (
    generate_pdf_report
)


# Initialize FastAPI
app = FastAPI(
    title="VulnScope API",
    description="Automated Network Vulnerability Assessment System",
    version="1.0.0"
)

logger = logging.getLogger("vulnscope.api")


# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


# Scan request model
class ScanRequest(BaseModel):
    target: IPvAnyAddress


# Home endpoint
@app.get("/")
def home():
    return {
        "project": "VulnScope",
        "message": "VulnScope backend is running",
        "status": "online"
    }


# Health endpoint
@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "VulnScope API"
    }


# MongoDB connection status
@app.get("/database-status")
def database_status():
    connected = check_database()

    return {
        "database": "MongoDB",
        "connection": "connected" if connected else "disconnected",
        "status": "healthy" if connected else "error"
    }


# Get scan history
@app.get("/scans")
def get_scan_history(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    target: IPvAnyAddress | None = None,
    status: str | None = None,
):
    """Return newest scan records with optional target and status filters."""

    filters = {}
    if target is not None:
        filters["target"] = str(target)
    if status:
        filters["status"] = status.strip()

    try:
        total_scans = scans_collection.count_documents(filters)
        cursor = (
            scans_collection.find(filters)
            .sort([("created_at", -1), ("_id", -1)])
            .skip(offset)
            .limit(limit)
        )
        scans = list(cursor)
    except PyMongoError as error:
        logger.exception("Could not retrieve scan history")
        raise HTTPException(
            status_code=503,
            detail="Scan history is temporarily unavailable.",
        ) from error

    for scan in scans:
        scan["_id"] = str(scan["_id"])

    return {
        "total_scans": total_scans,
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(scans) < total_scans,
        "scans": scans,
    }


@app.get("/events/scans")
async def scan_event_stream():
    """Push newly saved assessments to connected dashboards using SSE."""

    async def events():
        latest_id = None
        database_online = True
        try:
            latest = await asyncio.to_thread(
                scans_collection.find_one,
                {},
                {"_id": 1},
                sort=[("created_at", -1), ("_id", -1)],
            )
            latest_id = str(latest["_id"]) if latest else None
        except PyMongoError:
            database_online = False
            logger.warning("Could not initialize live scan event stream from MongoDB")

        yield 'event: connected\ndata: {"status":"connected"}\n\n'
        if not database_online:
            yield 'event: backend_status\ndata: {"database":"offline"}\n\n'
        heartbeat_at = asyncio.get_running_loop().time()
        while True:
            await asyncio.sleep(2)
            try:
                latest = await asyncio.to_thread(
                    scans_collection.find_one,
                    {},
                    {"_id": 1, "target": 1, "created_at": 1},
                    sort=[("created_at", -1), ("_id", -1)],
                )
                if not database_online:
                    yield 'event: backend_status\ndata: {"database":"connected"}\n\n'
                    database_online = True
                current_id = str(latest["_id"]) if latest else None
                if current_id and current_id != latest_id:
                    latest_id = current_id
                    payload = {
                        "scan_id": current_id,
                        "target": latest.get("target"),
                        "created_at": latest.get("created_at").isoformat() if latest.get("created_at") else None,
                    }
                    yield f"event: scan_saved\ndata: {json.dumps(payload)}\n\n"
            except PyMongoError:
                logger.warning("MongoDB unavailable while watching live scan events")
                if database_online:
                    yield 'event: backend_status\ndata: {"database":"offline"}\n\n'
                    database_online = False

            now = asyncio.get_running_loop().time()
            if now - heartbeat_at >= 15:
                yield ": keep-alive\n\n"
                heartbeat_at = now

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    """Retrieve one saved scan by its MongoDB identifier."""

    if not ObjectId.is_valid(scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID.")

    try:
        scan = scans_collection.find_one({"_id": ObjectId(scan_id)})
    except PyMongoError as error:
        logger.exception("Could not retrieve scan %s", scan_id)
        raise HTTPException(
            status_code=503,
            detail="Scan storage is temporarily unavailable.",
        ) from error
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    scan["_id"] = str(scan["_id"])
    return scan


# Download PDF report for a saved scan
@app.get("/scans/{scan_id}/report")
def download_scan_report(scan_id: str):

    # Validate MongoDB ObjectId
    if not ObjectId.is_valid(scan_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid scan ID."
        )

    # Retrieve scan from MongoDB
    try:
        scan_data = scans_collection.find_one({
            "_id": ObjectId(scan_id)
        })
    except PyMongoError as error:
        logger.exception("Could not load report data for scan %s", scan_id)
        raise HTTPException(
            status_code=503,
            detail="Scan storage is temporarily unavailable.",
        ) from error

    if scan_data is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found."
        )

    try:
        # Create reports directory
        reports_dir = Path("reports")
        reports_dir.mkdir(parents=True, exist_ok=True)

        # Generate PDF filename
        output_path = (
            reports_dir / f"VulnScope_{scan_id}.pdf"
        )

        # Generate PDF report
        pdf_path = generate_pdf_report(
            scan_data,
            str(output_path)
        )

        # Return downloadable PDF
        return FileResponse(
            path=pdf_path,
            media_type="application/pdf",
            filename=f"VulnScope_Report_{scan_id}.pdf"
        )

    except Exception as error:
        logger.exception("PDF report generation failed for scan %s", scan_id)
        raise HTTPException(
            status_code=500,
            detail="PDF report generation failed.",
        ) from error


# Start vulnerability scan
@app.post("/scan")
def start_scan(request: ScanRequest):

    target = str(request.target)

    try:
        # Step 1: Run Nmap scan
        scan_results = scan_target(target)

        # Step 2: Extract OS detection information
        os_detection = scan_results.get(
            "os_detection",
            []
        )

        # Step 3: Assess detected vulnerabilities
        vulnerability_results = assess_detected_services(
            scan_results["ports"],
            os_detection
        )

        # Step 4: Generate risk assessment
        risk_results = generate_risk_assessment(
            vulnerability_results
        )

        # Step 5: Prepare complete scan results
        complete_results = {
            **scan_results,
            "os_detection": os_detection,
            "vulnerability_assessments": vulnerability_results,
            "risk_assessment": risk_results
        }

        # Step 6: Save results in MongoDB
        scan_id = save_scan(complete_results)

        # Step 7: Return results
        return {
            "message": "Scan completed successfully",
            "scan_id": scan_id,
            "results": complete_results
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except ScanTimeoutError as error:
        logger.warning("Authorized scan timed out for %s", target)
        raise HTTPException(
            status_code=504,
            detail="The scan exceeded its configured time limit.",
        ) from error

    except PyMongoError as error:
        logger.exception("Could not persist scan results for %s", target)
        raise HTTPException(
            status_code=503,
            detail="Scan storage is temporarily unavailable.",
        ) from error

    except RuntimeError as error:
        logger.exception("Scan service failed for %s", target)
        raise HTTPException(
            status_code=500,
            detail="The scan could not be completed.",
        ) from error

    except Exception as error:
        logger.exception("Unexpected scan failure for %s", target)
        raise HTTPException(
            status_code=500,
            detail="The scan could not be completed.",
        ) from error
