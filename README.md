# VulnScope

VulnScope is a local vulnerability assessment dashboard for authorized lab targets. It combines Nmap service detection, NVD CVE lookup, conservative version matching, risk summaries, MongoDB scan history, and downloadable PDF reports.

> A CVE or version match is a lead for investigation. It does not prove that a vulnerability is present or exploitable. Findings are reported as potential, verification-required, or review-required; only independent validation can establish confirmation.

## Features

- IPv4/IPv6 target validation and bounded Nmap scans.
- Service and version identification for supported products, including Apache HTTP Server, OpenSSH, vsftpd, ProFTPD, and MySQL.
- NVD lookups with retries, pagination, caching, and CVSS extraction.
- Separate potential-match, review, verification-required, and confirmed fields.
- MongoDB-backed scan history with filtering and pagination.
- Responsive dashboard with rounded glass panels, beveled icon tiles, search, severity filters, sorting, scan details, PDF downloads, and interactive CSS 3D depth effects with reduced-motion support.
- PDF reports with scan metadata, services, risk distribution, finding status, recommendations, and limitations.

## Architecture

```mermaid
flowchart LR
  UI[Dashboard<br/>HTML, CSS, JavaScript] --> API[FastAPI]
  API --> Scanner[Nmap scanner]
  API --> Assess[Vulnerability assessment]
  Assess --> NVD[NVD CVE API]
  Assess --> Risk[Risk engine]
  API --> DB[(MongoDB scans)]
  API --> PDF[PDF report generator]
```

See [the detailed architecture and trust boundaries](documentation/architecture.md) for the full scan and reporting flow.

## Requirements

- Windows 11 or Linux with Python 3.10+.
- Nmap installed and available on `PATH`.
- MongoDB running locally or a MongoDB URI.
- Internet access for NVD queries.
- Node.js is optional; the dashboard is dependency-free JavaScript.
- For demonstrations, use an isolated lab such as the project’s VirtualBox/Kali/Metasploitable setup.

## Setup on Windows PowerShell

From the project directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` when MongoDB is not using the local default or when adding an optional NVD API key. Environment variables set in the current shell are also honored. VulnScope reads `MONGO_URL` and `NVD_API_KEY`; do not commit `.env`.

Confirm Nmap and MongoDB are available:

```powershell
nmap --version
```

Start the API in one PowerShell window:

```powershell
.\.venv\Scripts\Activate.ps1
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Start the static dashboard in a second window:

```powershell
python -m http.server 5173 --bind 127.0.0.1 --directory frontend
```

Open <http://127.0.0.1:5173>. **Do not open `frontend/index.html` directly from File Explorer**: a `file://` page has a restricted browser origin and cannot call the local API. API documentation is at <http://127.0.0.1:8000/docs>. The API and frontend bind to loopback for local development.


### Linux / Kali

Create and activate a virtual environment with `python3 -m venv .venv` and `source .venv/bin/activate`, then install `python -m pip install -r requirements.txt`. Install Nmap and MongoDB using the operating system’s package instructions, configure `MONGO_URL` and optional `NVD_API_KEY`, and run the same Uvicorn and static-server commands using `python`/`python3` as appropriate. Keep the assessment target inside an isolated, authorized lab.

## Responsible use

Only scan systems for which you have explicit authorization. The Metasploitable address in the progress notes is historical lab context and may change; verify the current isolated lab address before use. Do not expose this development API to public networks. Nmap scanning can disrupt fragile systems, and CVE matching can produce false positives or miss backported fixes. Review results manually before taking action.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | API status |
| GET | `/health` | API health |
| GET | `/database-status` | MongoDB availability |
| GET | `/events/scans` | Live scan updates using Server-Sent Events |
| POST | `/scan` | Scan a valid IP target and store results |
| GET | `/scans?limit=20&offset=0&target=&status=` | Filtered, paginated scan history |
| GET | `/scans/{scan_id}` | Retrieve one saved scan |
| GET | `/scans/{scan_id}/report` | Generate/download a PDF report |

## Demo material

![VulnScope dashboard with saved lab scan history](documentation/assets/dashboard-current.png)

![VulnScope saved assessment details with service and finding summaries](documentation/assets/assessment-current.png)

The screenshots show the local application using saved lab data. The separate [illustrative dashboard preview](documentation/assets/vulnscope-dashboard-preview.svg) shows the layout concept and is not a captured application screenshot.

- [Sanitized sample assessment report](documentation/samples/vulnscope-sanitized-report.pdf). Its lab target, scan ID, and hostname have been replaced; service and CVE details remain to demonstrate the report format.
- The dashboard is available at `http://127.0.0.1:5173` while the local frontend and API servers are running. Use an existing authorized lab scan for demonstrations.

## Tests

Run the project test suite from the repository root (pytest is configured to collect only `tests/`):

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The automated suite uses saved NVD configuration fixtures and mocks; it does not contact live targets, MongoDB, or NVD. Run it with the command above for the current result. Coverage includes positive and negative version-boundary cases across Apache, OpenSSH, vsftpd, ProFTPD, and MySQL, plus scanner timeouts, missing hosts, no-open-port results, scope rejection, malformed CVSS scores, and database failure responses across scan saving, history, details, and report retrieval. The fixture source is the NVD CVE API 2.0, retrieved 2026-11-17. A `pip-audit -r requirements.txt` review on 2026-11-17 found no known vulnerabilities in the pinned requirements.

## Project layout

```text
backend/       FastAPI routes, database, services, PDF reports
frontend/      Static dashboard
scanner/       Nmap integration and target validation
reports/       Generated PDF reports (ignored by Git)
tests/         Automated tests and manual integration scripts (`manual_*.py`)
```

## Known limitations

- Distribution package suffixes can conceal security backports; those matches require review.
- Apache, vsftpd, and ProFTPD package-suffixed or unrecognized version banners remain in manual review rather than being treated as upstream versions.
- MySQL banners that cannot be safely normalized remain in manual review without an NVD CPE lookup.
- OS-specific release, distribution, or CPE update/edition requirements remain in manual review when the scan inventory cannot verify them.
- The vsftpd 2.3.4 backdoor CVE requires verification of build origin; a version match alone is sent to manual review.
- NVD records and CPE applicability data may be incomplete or ambiguous.
- The frontend is a local development dashboard, not an authenticated multi-user product.
- A confirmed vulnerability requires independent technical verification beyond version matching.
