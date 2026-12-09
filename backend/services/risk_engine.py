
import math


def _normalize_score(score):
    """Return a valid CVSS base score, or None for malformed input."""

    if isinstance(score, bool) or score is None:
        return None

    try:
        normalized = float(score)
    except (TypeError, ValueError, OverflowError):
        return None

    if not math.isfinite(normalized) or not 0 <= normalized <= 10:
        return None
    return normalized


def classify_severity(score):
    """
    Classify risk using CVSS base score.
    """

    score = _normalize_score(score)
    if score is None:
        return "UNKNOWN"

    if score == 0:
        return "NONE"

    if score >= 9.0:
        return "CRITICAL"

    if score >= 7.0:
        return "HIGH"

    if score >= 4.0:
        return "MEDIUM"

    return "LOW"


def generate_risk_assessment(vulnerability_assessments: list) -> dict:
    """
    Generate an overall risk assessment from vulnerability results.

    Potential matches are preliminary assessments,
    not proof of exploitability.

    Verification-required findings need additional technical
    validation before they can be considered confirmed.
    """

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "NONE": 0,
        "UNKNOWN": 0
    }

    service_results = []

    total_potential_matches = 0
    total_needs_review = 0
    total_verification_required = 0
    total_confirmed_vulnerabilities = 0

    highest_score = None

    for assessment in vulnerability_assessments:

        potential_matches = assessment.get(
            "potential_matches", []
        )

        needs_review = assessment.get(
            "needs_review", []
        )

        verification_required = assessment.get(
            "verification_required", []
        )

        confirmed_vulnerabilities = assessment.get(
            "confirmed_vulnerabilities", []
        )

        total_potential_matches += len(potential_matches)
        total_needs_review += len(needs_review)

        total_verification_required += len(
            verification_required
        )

        total_confirmed_vulnerabilities += len(
            confirmed_vulnerabilities
        )

        service_highest_score = None

        for cve in potential_matches:

            score = _normalize_score(cve.get("cvss_score"))

            # Always derive severity from the CVSS score.
            severity = classify_severity(score)

            # Update severity counts.
            severity_counts[severity] += 1

            # Track highest service CVSS score.
            if score is not None:

                if (
                    service_highest_score is None
                    or score > service_highest_score
                ):
                    service_highest_score = score

                # Track highest overall CVSS score.
                if (
                    highest_score is None
                    or score > highest_score
                ):
                    highest_score = score

        service_results.append({
            "product": assessment.get("product"),
            "version": assessment.get("version"),
            "port": assessment.get("port"),
            "potential_matches": len(potential_matches),
            "needs_review": len(needs_review),
            "verification_required": len(
                verification_required
            ),
            "confirmed_vulnerabilities": len(
                confirmed_vulnerabilities
            ),
            "highest_cvss_score": service_highest_score,
            "risk_severity": classify_severity(
                service_highest_score
            )
        })

    overall_severity = classify_severity(highest_score)

    return {
        "overall_risk_score": highest_score,
        "overall_severity": overall_severity,
        "total_potential_matches": total_potential_matches,
        "total_needs_review": total_needs_review,
        "total_verification_required": total_verification_required,
        "total_confirmed_vulnerabilities": (
            total_confirmed_vulnerabilities
        ),
        "severity_counts": severity_counts,
        "service_results": service_results,
        "assessment_note": (
            "Risk results are preliminary and based on NVD "
            "CVSS scores. Potential matches do not prove "
            "exploitability. Verification-required findings "
            "need additional technical validation before "
            "they can be considered confirmed vulnerabilities."
        )
    }
