from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.services.risk_engine import classify_severity


NAVY = colors.HexColor("#1F3D2B")
BLUE = colors.HexColor("#E8DCC4")
LIGHT_BLUE = colors.HexColor("#F6F1E7")
PURPLE = colors.HexColor("#8B5CF6")
LIGHT_PURPLE = colors.HexColor("#F0EAFE")
MID_GREY = colors.HexColor("#706B5E")
GRID = colors.HexColor("#CDBFA5")


def _plain_text(value, fallback="N/A"):
    if value is None or value == "":
        return fallback
    return str(value)


def _paragraph(value, style, fallback="N/A"):
    text = escape(_plain_text(value, fallback))
    return Paragraph(text.replace("\n", "<br/>"), style)


def _format_datetime(value):
    if isinstance(value, datetime):
        return value.isoformat(sep=" ", timespec="seconds")
    return _plain_text(value)


def _format_duration(scan_data):
    duration = scan_data.get("duration_seconds")
    if duration is not None:
        try:
            return f"{float(duration):.1f} seconds"
        except (TypeError, ValueError):
            return _plain_text(duration)

    started = scan_data.get("started_at") or scan_data.get("scan_started_at")
    ended = scan_data.get("ended_at") or scan_data.get("scan_ended_at")
    if isinstance(started, datetime) and isinstance(ended, datetime):
        return f"{max(0, (ended - started).total_seconds()):.1f} seconds"
    return "Not recorded"


def _page_chrome(canvas, document):
    canvas.saveState()
    page_width, page_height = A4
    canvas.setStrokeColor(GRID)
    canvas.setLineWidth(0.5)
    canvas.line(15 * mm, page_height - 12 * mm, page_width - 15 * mm, page_height - 12 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MID_GREY)
    canvas.drawString(15 * mm, page_height - 9 * mm, "VulnScope | Security Assessment")
    canvas.line(15 * mm, 12 * mm, page_width - 15 * mm, 12 * mm)
    canvas.drawString(15 * mm, 8 * mm, "Authorized assessment only | Preliminary findings require verification")
    canvas.drawRightString(page_width - 15 * mm, 8 * mm, f"Page {document.page}")
    canvas.restoreState()


def _finding_identity(assessment, cve):
    return (
        str(assessment.get("port") or ""),
        str(assessment.get("product") or ""),
        str(assessment.get("version") or ""),
        str(cve.get("cve_id") or ""),
    )


def _add_finding_section(
    story, title, finding_key, empty_message, assessments, styles,
    excluded_findings=None,
):
    cell_style = styles["TableCell"]
    description_style = styles["DescriptionCell"]
    heading = Paragraph(escape(title), styles["TableSection"])
    headers = [
        "Port",
        "Product",
        "Version",
        "CVE ID",
        "CVSS",
        "Severity",
        "Description",
    ]
    rows = [[heading] + [""] * (len(headers) - 1), headers]
    excluded_findings = excluded_findings or set()

    for assessment in assessments:
        findings = assessment.get(finding_key, []) or []
        for cve in findings:
            if _finding_identity(assessment, cve) in excluded_findings:
                continue
            score = cve.get("cvss_score")
            rows.append([
                _paragraph(assessment.get("port"), cell_style),
                _paragraph(assessment.get("product"), cell_style),
                _paragraph(assessment.get("version"), cell_style),
                _paragraph(cve.get("cve_id"), cell_style),
                _paragraph(score if score is not None else "N/A", cell_style),
                _paragraph(classify_severity(score), cell_style),
                _paragraph(cve.get("description"), description_style, "No description available."),
            ])

    if len(rows) == 2:
        story.extend([
            Paragraph(escape(title), styles["Heading"]),
            Paragraph(escape(empty_message), styles["Body"]),
            Spacer(1, 2 * mm),
        ])
        return

    table = Table(
        rows,
        colWidths=[13 * mm, 23 * mm, 24 * mm, 25 * mm, 13 * mm, 20 * mm, 62 * mm],
        repeatRows=2,
        splitByRow=1,
    )
    table.setStyle(TableStyle([
        ("SPAN", (0, 0), (-1, 0)),
        ("BACKGROUND", (0, 0), (-1, 0), BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), NAVY),
        ("BACKGROUND", (0, 1), (-1, 1), NAVY),
        ("TEXTCOLOR", (0, 1), (-1, 1), colors.white),
        ("GRID", (0, 1), (-1, -1), 0.35, GRID),
        ("ROWBACKGROUNDS", (0, 2), (-1, -1), [colors.white, LIGHT_BLUE]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([table, Spacer(1, 5 * mm)])


def _top_priority_findings(assessments, limit=8):
    """Return the highest-CVSS potential matches for a concise action list."""

    candidates = []
    for assessment in assessments:
        for cve in assessment.get("potential_matches", []) or []:
            score = cve.get("cvss_score")
            try:
                numeric_score = float(score) if score is not None else None
            except (TypeError, ValueError):
                numeric_score = None
            candidates.append((
                numeric_score,
                assessment,
                cve,
            ))

    def sort_key(item):
        score, assessment, cve = item
        try:
            port = int(assessment.get("port"))
        except (TypeError, ValueError):
            port = 65536
        return (
            score is None,
            -(score if score is not None else 0),
            port,
            str(cve.get("cve_id") or ""),
        )

    candidates.sort(key=sort_key)

    # When scores tie, show one CVE per detected service before listing
    # additional CVEs from a service already represented in the shortlist.
    score_groups = {}
    for candidate in candidates:
        score_groups.setdefault(candidate[0], []).append(candidate)

    ordered_scores = sorted(
        score_groups,
        key=lambda score: (score is None, -(score if score is not None else 0)),
    )
    prioritized = []
    for score in ordered_scores:
        service_groups = {}
        for candidate in score_groups[score]:
            assessment = candidate[1]
            service_key = (
                str(assessment.get("port") or ""),
                str(assessment.get("product") or ""),
                str(assessment.get("version") or ""),
            )
            service_groups.setdefault(service_key, []).append(candidate)

        service_keys = list(service_groups)
        while any(service_groups.values()):
            for service_key in service_keys:
                if service_groups[service_key]:
                    prioritized.append(service_groups[service_key].pop(0))

    return prioritized[:limit]


def _add_priority_section(story, assessments, styles):
    """Place a readable, CVSS-ranked shortlist before detailed CVE tables."""

    story.append(Paragraph("4. Prioritized Findings to Validate", styles["Heading"]))
    story.append(Paragraph(
        "CVSS tiers: P1 Critical (9.0+), P2 High (7.0-8.9), "
        "P3 Medium (4.0-6.9), P4 Low (0.1-3.9), and P5 None (0); "
        "unknown scores need review. "
        "Rows are ordered by score, with tied scores balanced across services. "
        "This triage is not proof that a vulnerability is present. "
        "First check whether the service is reachable in the relevant network, "
        "then confirm the installed build against vendor or distribution advisories.",
        styles["Body"],
    ))

    top_findings = _top_priority_findings(assessments)
    if not top_findings:
        story.append(Paragraph(
            "No scored potential matches are available to rank.", styles["Body"]
        ))
        story.append(Spacer(1, 2 * mm))
        return

    rows = [["Tier", "Port", "Product / version", "CVE", "CVSS", "Next check"]]
    priority_labels = {
        "CRITICAL": "P1",
        "HIGH": "P2",
        "MEDIUM": "P3",
        "LOW": "P4",
        "NONE": "P5",
        "UNKNOWN": "Review",
    }
    for score, assessment, cve in top_findings:
        severity = classify_severity(score)
        product_version = " / ".join(filter(None, [
            str(assessment.get("product") or "Unknown"),
            str(assessment.get("version") or "Version unknown"),
        ]))
        rows.append([
            _paragraph(priority_labels.get(severity, "Review"), styles["PriorityCell"]),
            _paragraph(assessment.get("port"), styles["PriorityCell"], "-"),
            _paragraph(product_version, styles["PriorityCell"]),
            _paragraph(cve.get("cve_id"), styles["PriorityCell"]),
            _paragraph(f"{score:.1f}" if score is not None else "N/A", styles["PriorityCell"]),
            _paragraph("Verify service exposure and installed build.", styles["PriorityCell"]),
        ])

    priority_table = Table(
        rows,
        colWidths=[12 * mm, 13 * mm, 45 * mm, 28 * mm, 14 * mm, 68 * mm],
        repeatRows=1,
        splitByRow=1,
    )
    priority_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (0, -1), LIGHT_PURPLE),
        ("TEXTCOLOR", (0, 1), (0, -1), PURPLE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.35, GRID),
        ("ROWBACKGROUNDS", (1, 1), (-1, -1), [BLUE, LIGHT_BLUE]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([priority_table, Spacer(1, 3 * mm)])

    note = (
        "Status guide: Potential matches are version/CPE leads. In this report, "
        "verification-required findings are the potential matches awaiting "
        "independent technical confirmation. Manual-review findings are less "
        "certain and need applicability checks. Confirmed findings require "
        "separate technical evidence."
    )
    note_table = Table([[Paragraph(escape(note), styles["Body"])]], colWidths=[180 * mm])
    note_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_PURPLE),
        ("BOX", (0, 0), (-1, -1), 0.6, PURPLE),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([note_table, Spacer(1, 3 * mm)])


def generate_pdf_report(scan_data: dict, output_path: str) -> str:
    """Create a paginated, detailed report for a saved VulnScope scan."""

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    document = SimpleDocTemplate(
        str(output_file),
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="VulnScope Security Assessment Report",
        author="VulnScope",
    )

    base_styles = getSampleStyleSheet()
    styles = {
        "Title": ParagraphStyle(
            "VulnScopeTitle", parent=base_styles["Title"], alignment=TA_CENTER,
            textColor=NAVY, fontSize=20, leading=24, spaceAfter=5 * mm,
        ),
        "Subtitle": ParagraphStyle(
            "VulnScopeSubtitle", parent=base_styles["BodyText"], alignment=TA_CENTER,
            textColor=MID_GREY, fontSize=9, leading=12, spaceAfter=5 * mm,
        ),
        "Heading": ParagraphStyle(
            "VulnScopeHeading", parent=base_styles["Heading2"], textColor=NAVY,
            fontSize=13, leading=16, spaceBefore=2.5 * mm, spaceAfter=1 * mm,
            keepWithNext=True,
        ),
        "Body": ParagraphStyle(
            "VulnScopeBody", parent=base_styles["BodyText"], fontSize=9,
            leading=12, spaceAfter=1 * mm,
        ),
        "TableCell": ParagraphStyle(
            "VulnScopeTableCell", parent=base_styles["BodyText"], fontSize=6.8,
            leading=8.2, wordWrap="CJK",
        ),
        "PriorityCell": ParagraphStyle(
            "VulnScopePriorityCell", parent=base_styles["BodyText"], fontSize=7.2,
            leading=9, wordWrap="CJK",
        ),
        "DescriptionCell": ParagraphStyle(
            "VulnScopeDescriptionCell", parent=base_styles["BodyText"], fontSize=6.8,
            leading=8.2, wordWrap="CJK",
        ),
        "TableSection": ParagraphStyle(
            "VulnScopeTableSection", parent=base_styles["BodyText"], fontSize=9,
            leading=11, textColor=NAVY, fontName="Helvetica-Bold",
        ),
    }

    story = [
        Paragraph("VulnScope Security Assessment Report", styles["Title"]),
        Paragraph(
            f"Generated {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M %Z')}",
            styles["Subtitle"],
        ),
    ]

    scan_id = scan_data.get("_id", scan_data.get("scan_id"))
    scan_info = [
        ["Target", _plain_text(scan_data.get("target"))],
        ["Scan ID", _plain_text(scan_id)],
        ["Scan date", _format_datetime(scan_data.get("created_at"))],
        ["Duration", _format_duration(scan_data)],
        ["Status", _plain_text(scan_data.get("status"))],
        ["Hostname", _plain_text(scan_data.get("hostname"))],
    ]

    story.append(Paragraph("1. Scan Information", styles["Heading"]))
    info_table = Table(scan_info, colWidths=[35 * mm, 145 * mm], hAlign="LEFT")
    info_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), BLUE),
        ("TEXTCOLOR", (0, 0), (0, -1), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(info_table)

    ports = scan_data.get("ports", []) or []
    story.append(Paragraph("2. Detected Network Services", styles["Heading"]))
    port_rows = [["Port", "Protocol", "Service", "Product", "Version"]]
    for item in ports:
        port_rows.append([
            _paragraph(item.get("port"), styles["TableCell"], "-"),
            _paragraph(item.get("protocol"), styles["TableCell"], "-"),
            _paragraph(item.get("service"), styles["TableCell"], "-"),
            _paragraph(item.get("product"), styles["TableCell"], "-"),
            _paragraph(item.get("version"), styles["TableCell"], "-"),
        ])
    if len(port_rows) == 1:
        port_rows.append([_paragraph("No services detected", styles["TableCell"])] + [""] * 4)
    port_table = Table(
        port_rows,
        colWidths=[16 * mm, 22 * mm, 32 * mm, 48 * mm, 62 * mm],
        repeatRows=1,
        splitByRow=1,
    )
    port_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, GRID),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BLUE]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(port_table)

    risk = scan_data.get("risk_assessment", {}) or {}
    story.append(Paragraph("3. Risk Assessment Summary", styles["Heading"]))
    severity_counts = risk.get("severity_counts", {}) or {}
    risk_rows = [
        ["Metric", "Result", "Metric", "Result"],
        ["Overall severity", _plain_text(risk.get("overall_severity"), "UNKNOWN"),
         "Highest CVSS score", _plain_text(risk.get("overall_risk_score"))],
        ["Potential matches", _plain_text(risk.get("total_potential_matches"), "0"),
         "Needs review", _plain_text(risk.get("total_needs_review"), "0")],
        ["Verification required", _plain_text(risk.get("total_verification_required"), "0"),
         "Confirmed vulnerabilities", _plain_text(risk.get("total_confirmed_vulnerabilities"), "0")],
        ["Critical / High", f"{severity_counts.get('CRITICAL', 0)} / {severity_counts.get('HIGH', 0)}",
         "Medium / Low / None", f"{severity_counts.get('MEDIUM', 0)} / {severity_counts.get('LOW', 0)} / {severity_counts.get('NONE', 0)}"],
    ]
    risk_table = Table(risk_rows, colWidths=[42 * mm, 48 * mm, 42 * mm, 48 * mm])
    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (0, -1), BLUE),
        ("BACKGROUND", (2, 1), (2, -1), BLUE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 1), (2, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(risk_table)

    assessments = scan_data.get("vulnerability_assessments", []) or []
    _add_priority_section(story, assessments, styles)

    _add_finding_section(
        story, "5. Confirmed Vulnerabilities", "confirmed_vulnerabilities",
        "No confirmed vulnerabilities.", assessments, styles,
    )
    _add_finding_section(
        story, "6. Potential Matches Requiring Verification", "verification_required",
        "No potential matches require technical verification.", assessments, styles,
    )

    verification_signatures = {
        _finding_identity(assessment, cve)
        for assessment in assessments
        for cve in (assessment.get("verification_required", []) or [])
    }
    potential_count = sum(
        len(assessment.get("potential_matches", []) or [])
        for assessment in assessments
    )
    additional_potentials = sum(
        1
        for assessment in assessments
        for cve in (assessment.get("potential_matches", []) or [])
        if _finding_identity(assessment, cve) not in verification_signatures
    )
    if additional_potentials:
        _add_finding_section(
            story, "7. Additional Potential CVE Matches", "potential_matches",
            "No additional potential CVE matches.", assessments, styles,
            excluded_findings=verification_signatures,
        )
    elif potential_count:
        story.extend([
            Paragraph("7. Potential CVE Matches", styles["Heading"]),
            Paragraph(
                "All potential matches are listed in the verification-required section above; "
                "the report omits a duplicate table.",
                styles["Body"],
            ),
            Spacer(1, 2 * mm),
        ])
    else:
        story.extend([
            Paragraph("7. Potential CVE Matches", styles["Heading"]),
            Paragraph("No potential CVE matches.", styles["Body"]),
            Spacer(1, 2 * mm),
        ])

    _add_finding_section(
        story, "8. Findings Requiring Manual Review", "needs_review",
        "No findings require manual review.", assessments, styles,
    )

    story.append(Paragraph("9. Security Recommendations", styles["Heading"]))
    recommendations = [
        "Prioritize investigation using CVSS severity together with exposure and business impact.",
        "Check each potential match against vendor advisories, the installed build, and the host configuration.",
        "Review distribution package revisions for security backports before deciding that a CVE applies.",
        "After confirming applicability, update affected software and disable services that are not required.",
        "Repeat an authorized scan after remediation and compare the results.",
    ]
    for index, recommendation in enumerate(recommendations, start=1):
        story.append(Paragraph(f"{index}. {escape(recommendation)}", styles["Body"]))

    story.append(Paragraph("10. Assessment Limitations", styles["Heading"]))
    note = risk.get("assessment_note") or (
        "Findings are based on detected service information and NVD records. "
        "A product, version, or CPE match is preliminary and does not prove "
        "that a vulnerability is present or exploitable. Confirmed status "
        "requires separate technical evidence."
    )
    story.append(Paragraph(escape(str(note)), styles["Body"]))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph(
        "This report is intended for authorized security assessments of systems "
        "that the operator owns or has permission to assess.",
        styles["Body"],
    ))

    document.build(story, onFirstPage=_page_chrome, onLaterPages=_page_chrome)
    return str(output_file)
