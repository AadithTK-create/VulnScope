from datetime import datetime, timezone

from bson import ObjectId
from fastapi import HTTPException
import pytest
from pymongo.errors import PyMongoError

from backend import main


class FakeCursor:
    def __init__(self, documents):
        self.documents = list(documents)

    def sort(self, fields):
        for name, direction in reversed(fields):
            self.documents.sort(
                key=lambda item: item.get(name),
                reverse=direction < 0,
            )
        return self

    def skip(self, amount):
        self.documents = self.documents[amount:]
        return self

    def limit(self, amount):
        self.documents = self.documents[:amount]
        return self

    def __iter__(self):
        return iter(self.documents)


class FakeCollection:
    def __init__(self, documents):
        self.documents = documents

    def _matches(self, document, filters):
        return all(document.get(key) == value for key, value in filters.items())

    def count_documents(self, filters):
        return sum(self._matches(doc, filters) for doc in self.documents)

    def find(self, filters):
        return FakeCursor([
            dict(doc) for doc in self.documents if self._matches(doc, filters)
        ])

    def find_one(self, filters):
        for document in self.documents:
            if self._matches(document, filters):
                return dict(document)
        return None


def make_collection(monkeypatch):
    now = datetime(2026, 11, 17, tzinfo=timezone.utc)
    documents = [
        {"_id": ObjectId("673f00000000000000000001"), "target": "192.168.56.102", "status": "up", "created_at": now},
        {"_id": ObjectId("673f00000000000000000002"), "target": "192.168.56.103", "status": "not_detected", "created_at": now},
        {"_id": ObjectId("673f00000000000000000003"), "target": "192.168.56.102", "status": "up", "created_at": now},
    ]
    collection = FakeCollection(documents)
    monkeypatch.setattr(main, "scans_collection", collection)
    return collection


def test_scan_history_is_paginated_and_sorted_newest_first(monkeypatch):
    make_collection(monkeypatch)

    body = main.get_scan_history(limit=2, offset=1, target=None, status=None)

    assert body["total_scans"] == 3
    assert body["limit"] == 2
    assert body["offset"] == 1
    assert body["has_more"] is False
    assert [scan["_id"] for scan in body["scans"]] == [
        "673f00000000000000000002",
        "673f00000000000000000001",
    ]


def test_scan_history_filters_by_target_and_status(monkeypatch):
    make_collection(monkeypatch)

    body = main.get_scan_history(
        limit=20,
        offset=0,
        target="192.168.56.102",
        status="up",
    )

    assert body["total_scans"] == 2
    assert len(body["scans"]) == 2
    assert all(scan["target"] == "192.168.56.102" for scan in body["scans"])


def test_scan_history_openapi_documents_query_constraints():
    schema = main.app.openapi()
    parameters = schema["paths"]["/scans"]["get"]["parameters"]
    limit = next(parameter for parameter in parameters if parameter["name"] == "limit")
    offset = next(parameter for parameter in parameters if parameter["name"] == "offset")

    assert limit["schema"]["minimum"] == 1
    assert limit["schema"]["maximum"] == 100
    assert offset["schema"]["minimum"] == 0


def test_get_scan_returns_saved_record_with_string_id(monkeypatch):
    make_collection(monkeypatch)
    collection = main.scans_collection
    collection.documents[0]["risk_assessment"] = {
        "total_verification_required": 2,
        "total_confirmed_vulnerabilities": 1,
        "service_results": [{
            "port": 80,
            "verification_required": 2,
            "confirmed_vulnerabilities": 1,
        }],
    }

    scan = main.get_scan("673f00000000000000000001")

    assert scan["_id"] == "673f00000000000000000001"
    assert scan["target"] == "192.168.56.102"
    assert scan["risk_assessment"]["total_verification_required"] == 2
    assert scan["risk_assessment"]["total_confirmed_vulnerabilities"] == 1
    assert scan["risk_assessment"]["service_results"][0]["verification_required"] == 2
    assert scan["risk_assessment"]["service_results"][0]["confirmed_vulnerabilities"] == 1


@pytest.mark.parametrize(
    "scan_id, expected_status, expected_detail",
    [
        ("not-an-object-id", 400, "Invalid scan ID."),
        ("673f00000000000000000099", 404, "Scan not found."),
    ],
)
def test_get_scan_returns_clear_errors(monkeypatch, scan_id, expected_status, expected_detail):
    make_collection(monkeypatch)

    with pytest.raises(HTTPException) as error:
        main.get_scan(scan_id)

    assert error.value.status_code == expected_status
    assert error.value.detail == expected_detail


def test_scan_endpoint_returns_consistent_success_response(monkeypatch):
    monkeypatch.setattr(main, "scan_target", lambda target: {
        "target": target,
        "status": "up",
        "ports": [],
        "os_detection": [],
    })
    monkeypatch.setattr(main, "assess_detected_services", lambda ports, os_detection: [])
    risk_assessment = {
        "overall_severity": "UNKNOWN",
        "total_verification_required": 2,
        "total_confirmed_vulnerabilities": 1,
    }
    saved = {}
    monkeypatch.setattr(main, "generate_risk_assessment", lambda assessments: risk_assessment)
    monkeypatch.setattr(main, "save_scan", lambda scan: saved.update(scan) or "saved-scan-id")

    response = main.start_scan(main.ScanRequest(target="192.168.56.102"))

    assert response["message"] == "Scan completed successfully"
    assert response["scan_id"] == "saved-scan-id"
    assert response["results"]["target"] == "192.168.56.102"
    assert response["results"]["risk_assessment"] == risk_assessment
    assert saved["risk_assessment"] == risk_assessment


def test_scan_endpoint_rejects_out_of_scope_targets(monkeypatch):
    monkeypatch.setattr(
        main,
        "scan_target",
        lambda target: (_ for _ in ()).throw(ValueError("Target is outside the authorized lab network.")),
    )

    with pytest.raises(HTTPException) as error:
        main.start_scan(main.ScanRequest(target="8.8.8.8"))

    assert error.value.status_code == 400
    assert "outside the authorized lab network" in error.value.detail


def test_scan_endpoint_maps_timeout_to_gateway_timeout(monkeypatch):
    from scanner.nmap_scanner import ScanTimeoutError

    monkeypatch.setattr(
        main,
        "save_scan",
        lambda scan: pytest.fail("A timed-out scan must not be persisted"),
    )
    monkeypatch.setattr(
        main,
        "scan_target",
        lambda target: (_ for _ in ()).throw(ScanTimeoutError("private timeout detail")),
    )

    with pytest.raises(HTTPException) as error:
        main.start_scan(main.ScanRequest(target="192.168.56.102"))

    assert error.value.status_code == 504
    assert error.value.detail == "The scan exceeded its configured time limit."


def test_scan_endpoint_does_not_return_internal_error_details(monkeypatch):
    monkeypatch.setattr(
        main,
        "scan_target",
        lambda target: (_ for _ in ()).throw(RuntimeError("private filesystem path")),
    )

    with pytest.raises(HTTPException) as error:
        main.start_scan(main.ScanRequest(target="192.168.56.102"))

    assert error.value.status_code == 500
    assert error.value.detail == "The scan could not be completed."
    assert "filesystem" not in error.value.detail


def test_scan_endpoint_returns_service_unavailable_when_database_save_fails(monkeypatch):
    monkeypatch.setattr(main, "scan_target", lambda target: {
        "target": target,
        "status": "up",
        "ports": [],
        "os_detection": [],
    })
    monkeypatch.setattr(main, "assess_detected_services", lambda ports, os_detection: [])
    monkeypatch.setattr(main, "generate_risk_assessment", lambda assessments: {})
    monkeypatch.setattr(
        main,
        "save_scan",
        lambda scan: (_ for _ in ()).throw(
            PyMongoError("private database connection detail")
        ),
    )

    with pytest.raises(HTTPException) as error:
        main.start_scan(main.ScanRequest(target="192.168.56.102"))

    assert error.value.status_code == 503
    assert error.value.detail == "Scan storage is temporarily unavailable."
    assert "private database" not in error.value.detail


def test_database_status_reports_disconnected_without_exposing_details(monkeypatch):
    monkeypatch.setattr(main, "check_database", lambda: False)

    response = main.database_status()

    assert response == {
        "database": "MongoDB",
        "connection": "disconnected",
        "status": "error",
    }


def test_scan_history_returns_service_unavailable_when_database_fails(monkeypatch):
    class UnavailableCollection:
        def count_documents(self, filters):
            raise PyMongoError("private database connection detail")

    monkeypatch.setattr(main, "scans_collection", UnavailableCollection())

    with pytest.raises(HTTPException) as error:
        main.get_scan_history(limit=20, offset=0, target=None, status=None)

    assert error.value.status_code == 503
    assert error.value.detail == "Scan history is temporarily unavailable."


@pytest.mark.parametrize(
    "endpoint, expected_detail",
    [
        (main.get_scan, "Scan storage is temporarily unavailable."),
        (main.download_scan_report, "Scan storage is temporarily unavailable."),
    ],
)
def test_scan_detail_and_report_return_service_unavailable_when_database_fails(
    monkeypatch, endpoint, expected_detail
):
    class UnavailableCollection:
        def find_one(self, filters):
            raise PyMongoError("private database connection detail")

    monkeypatch.setattr(main, "scans_collection", UnavailableCollection())

    with pytest.raises(HTTPException) as error:
        endpoint("673f00000000000000000001")

    assert error.value.status_code == 503
    assert error.value.detail == expected_detail
    assert "private database" not in error.value.detail


def test_report_endpoint_returns_downloadable_pdf(tmp_path, monkeypatch):
    scan_id = "673f00000000000000000001"
    collection = FakeCollection([
        {"_id": ObjectId(scan_id), "target": "192.168.56.102", "status": "up"}
    ])
    monkeypatch.setattr(main, "scans_collection", collection)
    report_path = tmp_path / "report.pdf"
    report_path.write_bytes(b"%PDF-1.4\n%%EOF")
    monkeypatch.setattr(
        main,
        "generate_pdf_report",
        lambda scan, output_path: str(report_path),
    )

    response = main.download_scan_report(scan_id)

    assert response.media_type == "application/pdf"
    assert response.filename == f"VulnScope_Report_{scan_id}.pdf"
    assert response.path == str(report_path)
