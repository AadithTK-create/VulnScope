
import os
import time
from copy import deepcopy
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests
from dotenv import load_dotenv

load_dotenv()


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# API configuration
REQUEST_TIMEOUT = 30
MAX_RETRIES = 5
RESULTS_PER_PAGE = 2000

# NVD rate limits
NVD_API_KEY = os.getenv("NVD_API_KEY")
REQUEST_INTERVAL = 0.6 if NVD_API_KEY else 6.0

# Retry configuration
INITIAL_BACKOFF = 2
MAX_BACKOFF = 60

# In-memory cache
CACHE_TTL = 3600
_cache = {}
_last_request_time = 0.0


def get_description(cve):
    """Extract the English CVE description."""

    for description in cve.get("descriptions", []):
        if description.get("lang") == "en":
            return description.get("value", "")

    return "No English description available."


def classify_severity(score):
    """Classify severity using the CVSS base score."""

    if score is None:
        return "UNKNOWN"

    if score == 0:
        return "NONE"
    elif score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"


def get_cvss(cve):
    """Extract CVSS metrics from an NVD CVE record."""

    metrics = cve.get("metrics", {})

    metric_versions = [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ]

    for version in metric_versions:
        metric_list = metrics.get(version, [])

        for metric in metric_list:
            cvss_data = metric.get("cvssData", {})
            score = cvss_data.get("baseScore")

            if score is None:
                continue

            severity = (
                cvss_data.get("baseSeverity")
                or metric.get("baseSeverity")
                or classify_severity(score)
            )

            return {
                "cvss_score": score,
                "severity": severity.upper(),
                "cvss_version": version.replace(
                    "cvssMetric", "CVSS "
                ),
            }

    return {
        "cvss_score": None,
        "severity": "UNKNOWN",
        "cvss_version": None,
    }


def _get_cached_result(cache_key):
    """Return a cached result if it has not expired."""

    cached = _cache.get(cache_key)

    if cached is None:
        return None

    timestamp, result = cached

    if time.time() - timestamp > CACHE_TTL:
        del _cache[cache_key]
        return None

    return deepcopy(result)


def _save_cached_result(cache_key, result):
    """Save a result in the in-memory cache."""

    _cache[cache_key] = (
        time.time(),
        deepcopy(result),
    )


def _respect_rate_limit():
    """Wait before sending a request to NVD."""

    global _last_request_time

    elapsed = time.monotonic() - _last_request_time
    remaining = REQUEST_INTERVAL - elapsed

    if remaining > 0:
        time.sleep(remaining)

    _last_request_time = time.monotonic()


def _get_retry_after(response):
    """
    Read Retry-After as either seconds or an HTTP date.

    Return None when the header is missing or invalid.
    """

    retry_after = response.headers.get("Retry-After")

    if not retry_after:
        return None

    try:
        return max(0.0, float(retry_after))
    except (ValueError, TypeError):
        pass

    try:
        retry_datetime = parsedate_to_datetime(retry_after)

        if retry_datetime.tzinfo is None:
            retry_datetime = retry_datetime.replace(
                tzinfo=timezone.utc
            )

        current_time = datetime.now(timezone.utc)

        return max(
            0.0,
            (retry_datetime - current_time).total_seconds(),
        )

    except (TypeError, ValueError, OverflowError):
        return None


def _get_backoff_time(attempt):
    """Calculate exponential retry delay."""

    return min(
        INITIAL_BACKOFF * (2 ** attempt),
        MAX_BACKOFF,
    )


def _request_nvd(params):
    """Send an NVD request with retry and rate-limit handling."""

    headers = {
        "User-Agent": "VulnScope/1.0",
    }

    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    last_error = None

    for attempt in range(MAX_RETRIES):

        _respect_rate_limit()

        try:
            response = requests.get(
                NVD_API_URL,
                params=params,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
            )

            status_code = response.status_code

            # Temporary rate limit or server-side failure.
            if status_code == 429 or status_code >= 500:

                last_error = (
                    f"NVD returned HTTP {status_code}"
                )

                if attempt < MAX_RETRIES - 1:

                    retry_after = _get_retry_after(response)

                    if retry_after is not None:
                        wait_time = retry_after
                    else:
                        wait_time = _get_backoff_time(attempt)

                    wait_time = min(wait_time, MAX_BACKOFF)

                    time.sleep(wait_time)
                    continue

                break

            # Other HTTP errors are not normally recoverable
            # by retrying the same request.
            response.raise_for_status()

            try:
                return response.json()

            except ValueError as error:
                raise RuntimeError(
                    f"NVD returned invalid JSON: {error}"
                ) from error

        except requests.Timeout as error:
            last_error = (
                f"NVD request timed out: {error}"
            )

        except requests.ConnectionError as error:
            last_error = (
                f"Could not connect to NVD: {error}"
            )

        except requests.HTTPError as error:
            raise RuntimeError(
                f"NVD rejected the request: {error}"
            ) from error

        except requests.RequestException as error:
            last_error = str(error)

        if attempt < MAX_RETRIES - 1:
            time.sleep(_get_backoff_time(attempt))

    raise RuntimeError(
        f"NVD API request failed after {MAX_RETRIES} attempts: "
        f"{last_error}"
    )


def _search_nvd(search_params):
    """Search NVD with pagination and caching."""

    cache_key = tuple(sorted(search_params.items()))

    cached_result = _get_cached_result(cache_key)

    if cached_result is not None:
        return cached_result

    vulnerabilities = []
    start_index = 0

    while True:

        params = {
            **search_params,
            "resultsPerPage": RESULTS_PER_PAGE,
            "startIndex": start_index,
        }

        data = _request_nvd(params)

        page_results = data.get("vulnerabilities", [])

        for item in page_results:

            cve = item.get("cve", {})
            cvss = get_cvss(cve)

            vulnerabilities.append({
                "cve_id": cve.get("id"),
                "description": get_description(cve),
                "cvss_score": cvss["cvss_score"],
                "severity": cvss["severity"],
                "cvss_version": cvss["cvss_version"],
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "configurations": cve.get("configurations", []),
            })

        total_results = data.get(
            "totalResults",
            len(vulnerabilities),
        )

        start_index += len(page_results)

        if not page_results or start_index >= total_results:
            break

    _save_cached_result(cache_key, vulnerabilities)

    return vulnerabilities


def search_cve(keyword: str):
    """Search NVD for CVEs related to a keyword."""

    if not isinstance(keyword, str) or not keyword.strip():
        raise ValueError(
            "A non-empty CVE search keyword is required."
        )

    return _search_nvd({
        "keywordSearch": keyword.strip(),
    })


def search_cves_by_cpe(cpe_name: str):
    """Search NVD using an exact CPE name."""

    if not isinstance(cpe_name, str) or not cpe_name.strip():
        raise ValueError(
            "A non-empty CPE name is required."
        )

    return _search_nvd({
        "cpeName": cpe_name.strip(),
    })
