
from unittest.mock import Mock, patch

import pytest

from backend.services import cve_service


@pytest.fixture(autouse=True)
def reset_cache():
    cve_service._cache.clear()
    cve_service._last_request_time = 0.0
    yield
    cve_service._cache.clear()


@patch("backend.services.cve_service.time.sleep")
@patch("backend.services.cve_service._respect_rate_limit")
@patch("backend.services.cve_service.requests.get")
def test_retry_after_server_error(mock_get, mock_rate, mock_sleep):
    failed_response = Mock()
    failed_response.status_code = 503

    successful_response = Mock()
    successful_response.status_code = 200
    successful_response.json.return_value = {
        "totalResults": 0,
        "vulnerabilities": []
    }

    mock_get.side_effect = [
        failed_response,
        successful_response
    ]

    failed_response.headers = {}

    result = cve_service._request_nvd({"keywordSearch": "Apache"})

    assert result["totalResults"] == 0
    assert mock_get.call_count == 2


@patch("backend.services.cve_service.time.sleep")
@patch("backend.services.cve_service._respect_rate_limit")
@patch("backend.services.cve_service.requests.get")
def test_rate_limit_429_retry(mock_get, mock_rate, mock_sleep):
    failed_response = Mock()
    failed_response.status_code = 429
    failed_response.headers = {"Retry-After": "1"}

    successful_response = Mock()
    successful_response.status_code = 200
    successful_response.json.return_value = {
        "totalResults": 0,
        "vulnerabilities": []
    }

    mock_get.side_effect = [
        failed_response,
        successful_response
    ]

    result = cve_service._request_nvd({"keywordSearch": "Apache"})

    assert result["totalResults"] == 0
    assert mock_get.call_count == 2
    mock_sleep.assert_called_once_with(1.0)


@patch("backend.services.cve_service._respect_rate_limit")
@patch("backend.services.cve_service.requests.get")
def test_pagination_retrieves_all_results(mock_get, mock_rate):
    first_response = Mock()
    first_response.status_code = 200
    first_response.json.return_value = {
        "totalResults": 2,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2020-0001",
                    "descriptions": [],
                    "metrics": {},
                    "configurations": []
                }
            }
        ]
    }

    second_response = Mock()
    second_response.status_code = 200
    second_response.json.return_value = {
        "totalResults": 2,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2020-0002",
                    "descriptions": [],
                    "metrics": {},
                    "configurations": []
                }
            }
        ]
    }

    mock_get.side_effect = [
        first_response,
        second_response
    ]

    results = cve_service._search_nvd({
        "keywordSearch": "Apache"
    })

    assert len(results) == 2
    assert results[0]["cve_id"] == "CVE-2020-0001"
    assert results[1]["cve_id"] == "CVE-2020-0002"
    assert mock_get.call_count == 2


@patch("backend.services.cve_service._respect_rate_limit")
@patch("backend.services.cve_service.requests.get")
def test_cache_prevents_repeated_requests(mock_get, mock_rate):
    response = Mock()
    response.status_code = 200
    response.json.return_value = {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2020-0001",
                    "descriptions": [],
                    "metrics": {},
                    "configurations": []
                }
            }
        ]
    }

    mock_get.return_value = response

    first_result = cve_service.search_cve("Apache")
    second_result = cve_service.search_cve("Apache")

    assert first_result == second_result
    assert mock_get.call_count == 1
