# VulnScope portfolio brief

## 90-second demonstration

1. Explain that the app is restricted to an authorized lab network and that a version match is not proof of exploitability.
2. Open the local dashboard at `http://127.0.0.1:5173` and show API/database health and recent scan history.
3. Open a saved scan and walk through detected ports, service versions, severity counts, and the potential/review/verification status labels.
4. Search and filter findings by severity, sort by CVSS or CVE identifier, then download its PDF report.
5. Show the API schema at `http://127.0.0.1:8000/docs` and explain how scan records are persisted in MongoDB.

Use an existing saved lab scan for the demonstration. Do not start a new scan unless the isolated target is available and authorized at demonstration time.

The sanitized sample report is at `documentation/samples/vulnscope-sanitized-report.pdf`.

Current local application screenshots are `documentation/assets/dashboard-current.png` and `documentation/assets/assessment-current.png`.

The dashboard uses the requested midnight navy (#0B1220), powder blue (#B8D8F0), and phosphor green (#39FF14) palette. Its Relay-inspired motion adds a folding brand ring, a tilted glass scan-stream panel with live API/database state, and blur-to-focus card entrances. Rounded surfaces, layered shadows, pointer-based 3D tilt, and page transitions use CSS and lightweight pointer handlers; reduced-motion preferences disable the effects.

## Validation snapshot — 18 November 2026

- The complete automated suite passed: **110 tests**. Its NVD fixtures and mocks do not contact live targets, MongoDB, or NVD. Python compilation and frontend JavaScript syntax checks also passed.
- On 17 November, a live dashboard workflow was exercised against the authorized lab target `192.168.56.102`: scan, saved history, assessment details, and PDF report download all succeeded. That is a historical result; a live API/MongoDB check was not available in the current audit environment.
- That live result showed 23 detected services, 108 potential matches requiring verification, and 0 confirmed vulnerabilities. Potential matches are not proof of exploitability.
- Scanner timeout, target-scope, missing-host, and no-open-port behavior, along with database failure responses, are covered by automated mocked tests. A live database outage was not induced during this verification.

## Architecture explanation

The static browser dashboard calls a FastAPI service. The API validates scan targets against the configured lab scope, calls Nmap with bounded execution time, and passes discovered services to the vulnerability assessment layer. Product identification and CPE construction drive NVD CVE lookups; the matcher conservatively separates potential matches and records needing review. The risk engine summarizes CVSS severity. MongoDB stores the scan document, and the reportlab-based PDF generator creates a downloadable report from that saved record.

## Technical challenges and decisions

- **Version matching uncertainty:** Product/version ranges can overstate applicability, and Linux package revisions can include backported fixes. VulnScope sends uncertain package banners and unsupported CPE prerequisites to review, uses a specific build-origin review for the vsftpd 2.3.4 backdoor CVE, and keeps positive/negative version-range regression fixtures sourced from NVD records.
- **External data reliability:** NVD calls have rate limits and transient failures. The CVE service uses retries, backoff, pagination, caching, and CVSS extraction.
- **Scan reliability:** Nmap execution is bounded by a timeout; scanner failures, invalid ports, and empty results are handled explicitly. Scan start/end timestamps and duration are stored.
- **Report readability:** Findings may span many pages. The PDF uses wrapped cells, repeated table headings, page numbering, explicit empty states, recommendations, and limitations.
- **Local development security:** CORS is limited to the two local dashboard origins, and database/NVD credentials are configured through environment variables.

## Technology stack

Python, FastAPI, Pydantic, Nmap, NVD CVE API, MongoDB/PyMongo, ReportLab, plain HTML/CSS/JavaScript, and pytest.

## Interview questions

### How does the system decide whether a CVE applies?

It identifies a supported product, queries NVD using a CPE, and evaluates the returned configuration/version criteria. The result is conservative: a potential match or review state is not a confirmed vulnerability. Distribution backports and unknown environment prerequisites are reasons to require manual verification.

### Why not label every version range match as vulnerable?

Version strings can be ambiguous and distributions may backport fixes without changing the upstream version. The evidence available from service banners is not sufficient to prove exploitability, so the system keeps matching and confirmation separate.

### How are network and API failures handled?

Nmap has a bounded runtime and the API returns stable generic errors for operational failures. NVD requests retry transient failures with backoff and caching. MongoDB errors are logged server-side while API responses avoid exposing internal exception text.

### What would you improve next?

Add authenticated deployment controls and role-based access, persist background scan jobs for long-running targets, improve test isolation from live NVD availability, and expand product/version matching only alongside representative regression fixtures.

## CV bullet draft

**VulnScope — Authorized Network Vulnerability Assessment Dashboard:** Built a FastAPI and Nmap workflow with NVD CVE enrichment, conservative version matching, CVSS risk summaries, MongoDB scan history, and downloadable PDF reports; added scan timeouts, lab-scope validation, responsive dashboard filters, and automated tests.

Adjust the wording to match the work you personally completed and the environment you can demonstrate.
