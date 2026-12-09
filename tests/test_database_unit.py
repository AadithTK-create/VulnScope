from types import SimpleNamespace

from backend import database


def test_save_scan_persists_scan_timing_and_assessment_data(monkeypatch):
    captured = {}

    def insert_one(document):
        captured.update(document)
        return SimpleNamespace(inserted_id="scan-id-123")

    monkeypatch.setattr(database.scans_collection, "insert_one", insert_one)

    scan_data = {
        "target": "192.168.56.102",
        "status": "up",
        "hostname": "lab-target",
        "os_detection": [],
        "ports": [{"port": 22, "protocol": "tcp"}],
        "vulnerability_assessments": [{"potential_matches": []}],
        "risk_assessment": {
            "total_verification_required": 2,
            "total_confirmed_vulnerabilities": 1,
            "service_results": [{
                "port": 80,
                "verification_required": 2,
                "confirmed_vulnerabilities": 1,
            }],
        },
        "scan_started_at": "2026-11-17T09:00:00+00:00",
        "scan_ended_at": "2026-11-17T09:00:12+00:00",
        "duration_seconds": 12.0,
    }

    result = database.save_scan(scan_data)

    assert result == "scan-id-123"
    assert captured["scan_started_at"] == scan_data["scan_started_at"]
    assert captured["scan_ended_at"] == scan_data["scan_ended_at"]
    assert captured["duration_seconds"] == 12.0
    assert captured["risk_assessment"] == scan_data["risk_assessment"]
    assert captured["risk_assessment"]["total_verification_required"] == 2
    assert captured["risk_assessment"]["total_confirmed_vulnerabilities"] == 1
    assert captured["risk_assessment"]["service_results"][0]["verification_required"] == 2
    assert captured["risk_assessment"]["service_results"][0]["confirmed_vulnerabilities"] == 1
    assert captured["created_at"].tzinfo is not None


def test_save_scan_keeps_legacy_callers_compatible(monkeypatch):
    captured = {}

    def insert_one(document):
        captured.update(document)
        return SimpleNamespace(inserted_id="legacy-scan")

    monkeypatch.setattr(database.scans_collection, "insert_one", insert_one)

    database.save_scan({"target": "192.168.56.102", "status": "up"})

    assert captured["scan_started_at"] is None
    assert captured["scan_ended_at"] is None
    assert captured["duration_seconds"] is None
