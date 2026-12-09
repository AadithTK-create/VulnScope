from datetime import datetime, timezone
import time

import nmap

from scanner.target_validator import validate_target


SCAN_TIMEOUT_SECONDS = 300
NMAP_ARGUMENTS = "-sV -O -T3"


class ScanTimeoutError(RuntimeError):
    """Raised when Nmap exceeds the configured scan time limit."""


def _empty_result(target, status, started_at, ended_at, duration_seconds):
    return {
        "target": target,
        "status": status,
        "hostname": "",
        "os_detection": [],
        "ports": [],
        "scan_started_at": started_at,
        "scan_ended_at": ended_at,
        "duration_seconds": duration_seconds,
    }


def scan_target(target: str, timeout_seconds: int = SCAN_TIMEOUT_SECONDS) -> dict:
    """Scan one explicitly authorized lab IP with a bounded runtime."""

    target_text = str(target).strip()
    if not validate_target(target_text):
        raise ValueError("Target is outside the authorized lab network.")

    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        raise ValueError("Scan timeout must be an integer number of seconds.")
    if timeout_seconds <= 0:
        raise ValueError("Scan timeout must be greater than zero.")

    started_at = datetime.now(timezone.utc)
    started_clock = time.perf_counter()

    try:
        scanner = nmap.PortScanner()
        scanner.scan(
            hosts=target_text,
            arguments=NMAP_ARGUMENTS,
            timeout=timeout_seconds,
        )
    except nmap.PortScannerTimeout as error:
        raise ScanTimeoutError(
            f"Nmap scan timed out after {timeout_seconds} seconds."
        ) from error
    except nmap.PortScannerError as error:
        raise RuntimeError(f"Nmap scanning failed: {error}") from error
    except OSError as error:
        raise RuntimeError(
            "Nmap could not start. Confirm that Nmap is installed and available on PATH."
        ) from error

    ended_at = datetime.now(timezone.utc)
    duration_seconds = round(time.perf_counter() - started_clock, 3)

    if target_text not in scanner.all_hosts():
        return _empty_result(
            target_text,
            "not_detected",
            started_at.isoformat(),
            ended_at.isoformat(),
            duration_seconds,
        )

    host = scanner[target_text]
    ports = []

    for protocol in host.all_protocols():
        protocol_ports = host[protocol]
        for port in sorted(protocol_ports):
            service = protocol_ports[port]
            try:
                port_number = int(port)
            except (TypeError, ValueError):
                continue

            if not 1 <= port_number <= 65535:
                continue

            state = str(service.get("state") or "unknown").strip().lower()
            # Vulnerability assessment is about reachable services. Do not
            # treat filtered, closed, or ambiguous states as exposed ports.
            if state != "open":
                continue

            ports.append({
                "port": port_number,
                "protocol": str(protocol),
                "state": state,
                "service": str(service.get("name") or "unknown"),
                "product": str(service.get("product") or ""),
                "version": str(service.get("version") or ""),
                "extra_info": str(service.get("extrainfo") or ""),
            })

    os_detection = []
    for os_match in host.get("osmatch", []):
        os_detection.append({
            "name": str(os_match.get("name") or ""),
            "accuracy": os_match.get("accuracy", ""),
            "os_classes": os_match.get("osclass", []),
        })

    return {
        "target": target_text,
        "status": str(host.state() or "unknown"),
        "hostname": str(host.hostname() or ""),
        "os_detection": os_detection,
        "ports": ports,
        "scan_started_at": started_at.isoformat(),
        "scan_ended_at": ended_at.isoformat(),
        "duration_seconds": duration_seconds,
    }
