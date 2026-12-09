# VulnScope architecture

VulnScope is a local assessment workflow for targets the operator is authorized to scan. The dashboard sends requests to a loopback-only FastAPI service. The service validates the target against the configured scope before invoking Nmap.

## Component diagram

```mermaid
flowchart LR
    Operator[Operator]
    Browser[Dashboard<br/>HTML, CSS, JavaScript]
    API[FastAPI<br/>backend/main.py]
    Validator[Target validator<br/>scanner/target_validator.py]
    Nmap[Nmap scanner<br/>scanner/nmap_scanner.py]
    Assessment[Vulnerability assessment<br/>backend/services/vulnerability_service.py]
    Registry[Product registry and CPE mapping]
    NVD[NVD CVE API<br/>backend/services/cve_service.py]
    Matcher[Version and applicability matcher<br/>backend/services/vulnerability_matcher.py]
    Risk[CVSS risk summaries<br/>backend/services/risk_engine.py]
    Mongo[(MongoDB<br/>scan history)]
    PDF[PDF report generator<br/>backend/reporting/pdf_report.py]

    Operator --> Browser
    Browser <-->|HTTP on loopback| API
    API --> Validator
    Validator -->|In-scope target only| Nmap
    Nmap -->|Ports, services, versions| Assessment
    Assessment --> Registry
    Registry -->|CPE queries| NVD
    NVD --> Matcher
    Matcher --> Risk
    Risk -->|Assessment result| Mongo
    API -->|History and saved details| Mongo
    API -->|Saved scan record| PDF
    PDF -->|Download| Browser
```

## Scan and reporting flow

1. The dashboard submits a target IP to `POST /scan`.
2. The API validates the address and configured scope before starting Nmap.
3. The scanner returns discovered ports, service names, product names, and version banners.
4. The assessment service maps supported products to CPEs and retrieves CVE data from NVD.
5. The matcher evaluates product and version criteria. Uncertain package versions, missing information, or unsupported applicability details are routed to review where appropriate.
6. The risk engine summarizes CVSS severity and keeps potential, review-required, verification-required, and confirmed counts distinct.
7. The completed record is stored in MongoDB and made available through scan history and individual scan retrieval.
8. The report endpoint builds a PDF from a saved scan record.

## Trust boundaries and interpretation

- Keep the API bound to loopback during local development; do not expose the development server to public networks.
- Only scan systems that the operator owns or has explicit authorization to assess. The configured scope is enforced by the backend, not just by the dashboard.
- Nmap output and NVD records are external inputs. A product/version match is an investigative lead, not proof that a vulnerability is present or exploitable.
- Distribution backports, configuration prerequisites, and incomplete service banners can make version-only conclusions unreliable. VulnScope therefore preserves review and verification states instead of labeling matches as confirmed.
- MongoDB stores assessment history locally. The optional NVD API key and database URI belong in environment configuration and must not be committed.

## Main API paths

| Method | Path | Role in the workflow |
| --- | --- | --- |
| `GET` | `/health` | Check API availability |
| `GET` | `/database-status` | Check MongoDB availability |
| `GET` | `/events/scans` | Stream newly saved scans with Server-Sent Events |
| `POST` | `/scan` | Validate and run an authorized assessment |
| `GET` | `/scans` | Browse paginated and filtered history |
| `GET` | `/scans/{scan_id}` | Retrieve one saved assessment |
| `GET` | `/scans/{scan_id}/report` | Generate and download its PDF report |
