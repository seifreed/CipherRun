"""Tests for CipherRun SDK error-handling robustness.

These cover bugs fixed in client.py / async_client.py:

1. ``Retry-After`` parsing must not raise on the HTTP-date form (RFC 7231
   permits delta-seconds OR HTTP-date). Previously a bare ``int(...)`` raised
   an uncaught ``ValueError`` that escaped the SDK's ``CipherRunError``
   contract.
2. ``wait_for_scan`` must raise a ``CipherRunError`` subclass (``APIError``)
   on failed/cancelled scans, not a bare ``Exception`` (its docstring claims
   ``BadRequestError``/``CipherRunError``).
3. A non-JSON error body (e.g. an HTML 500 page) must not mask the real HTTP
   status as a generic connection error.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from cipherrun.async_client import (
    AsyncCipherRunClient,
)
from cipherrun.async_client import (
    _join_url as async_join_url,
)
from cipherrun.async_client import (
    _parse_retry_after as async_parse_retry_after,
)
from cipherrun.async_client import (
    _safe_error_data as async_safe_error_data,
)
from cipherrun.client import (
    CipherRunClient,
    _join_url,
    _parse_retry_after,
    _safe_error_data,
)
from cipherrun.exceptions import APIError, CipherRunError, RateLimitError, WebSocketError
from cipherrun.models import ScanOptions, ScanStatusResponse
from cipherrun.websocket import WebSocketProgressClient, _websocket_header_kwargs


def test_parse_retry_after_accepts_delta_seconds():
    assert _parse_retry_after("10") == 10
    assert _parse_retry_after("0", default=7) == 7  # non-positive falls back
    assert _parse_retry_after("-3", default=7) == 7


def test_parse_retry_after_accepts_http_date():
    # RFC 7231 allows an HTTP-date. A bare int() would raise ValueError here.
    assert _parse_retry_after("Wed, 21 Oct 2025 07:28:00 GMT", default=5) == 5


def test_parse_retry_after_handles_missing_and_garbage():
    assert _parse_retry_after(None) == 5
    assert _parse_retry_after(None, default=9) == 9
    assert _parse_retry_after("") == 5
    assert _parse_retry_after("not-a-number") == 5
    assert async_parse_retry_after("Wed, 21 Oct 2025 07:28:00 GMT") == 5


def test_safe_error_data_returns_empty_for_invalid_json():
    response = MagicMock()
    response.content = b"<html>Internal Server Error</html>"
    response.json = MagicMock(side_effect=ValueError("not json"))
    assert _safe_error_data(response) == {}


def test_safe_error_data_parses_valid_json():
    response = MagicMock()
    response.content = b'{"message": "boom"}'
    response.json = MagicMock(return_value={"message": "boom"})
    assert _safe_error_data(response) == {"message": "boom"}


def test_safe_error_data_empty_body():
    response = MagicMock()
    response.content = b""
    response.json = MagicMock(return_value={})
    assert _safe_error_data(response) == {}


def _failed_status(status: str, error: str = "something broke") -> ScanStatusResponse:
    return ScanStatusResponse(
        scan_id="scan-1",
        status=status,
        progress=100,
        error=error if status == "failed" else None,
    )


def test_wait_for_scan_failed_raises_api_error_not_bare_exception(monkeypatch):
    client = CipherRunClient(api_key="k")
    monkeypatch.setattr(client, "get_scan_status", lambda _sid: _failed_status("failed"))
    with pytest.raises(APIError) as exc:
        client.wait_for_scan("scan-1", poll_interval=0, timeout=5)
    assert "Scan failed" in str(exc.value)
    # Must be catchable as the base CipherRunError (the SDK contract).
    with pytest.raises(CipherRunError):
        client.wait_for_scan("scan-1", poll_interval=0, timeout=5)


def test_wait_for_scan_cancelled_raises_api_error(monkeypatch):
    client = CipherRunClient(api_key="k")
    monkeypatch.setattr(client, "get_scan_status", lambda _sid: _failed_status("cancelled"))
    with pytest.raises(APIError):
        client.wait_for_scan("scan-1", poll_interval=0, timeout=5)


def test_rate_limit_retry_does_not_crash_on_http_date_retry_after(monkeypatch):
    """A 429 with an HTTP-date Retry-After must retry, not raise ValueError."""
    client = CipherRunClient(api_key="k")

    call_count = {"n": 0}

    class FakeResponse:
        status_code = 429
        content = b""
        headers = {"Retry-After": "Wed, 21 Oct 2025 07:28:00 GMT"}

        def json(self):
            return {}

    def fake_request(*a, **kw):
        call_count["n"] += 1
        if call_count["n"] == 1:
            return FakeResponse()
        # Second call: success.
        ok = MagicMock()
        ok.ok = True
        ok.status_code = 200
        ok.json = MagicMock(return_value={"scan_id": "x", "status": "queued"})
        return ok

    monkeypatch.setattr(client.session, "request", fake_request)
    monkeypatch.setattr("time.sleep", lambda *_a, **_kw: None)

    response = client._make_request("GET", "/api/v1/scan/x")
    assert response.status_code == 200
    assert call_count["n"] == 2


def test_rate_limit_exhausted_raises_rate_limit_error_not_value_error(monkeypatch):
    client = CipherRunClient(api_key="k")

    class FakeResponse:
        status_code = 429
        content = b""
        headers = {"Retry-After": "Wed, 21 Oct 2025 07:28:00 GMT"}

        def json(self):
            return {"message": "slow down"}

    monkeypatch.setattr(client.session, "request", lambda *a, **kw: FakeResponse())
    monkeypatch.setattr("time.sleep", lambda *_a, **_kw: None)

    with pytest.raises(RateLimitError):
        client._make_request("GET", "/api/v1/scan/x", max_rate_limit_retries=0)


def test_sync_make_request_preserves_explicit_zero_timeout(monkeypatch):
    client = CipherRunClient(api_key="k")
    timeouts = []

    def fake_request(*_args, **kwargs):
        timeouts.append(kwargs["timeout"])
        response = MagicMock()
        response.ok = True
        response.status_code = 200
        return response

    monkeypatch.setattr(client.session, "request", fake_request)

    client._make_request("GET", "/api/v1/health", timeout=0)

    assert timeouts == [0]


def test_sync_client_quotes_path_parameters(monkeypatch):
    client = CipherRunClient(api_key="k")
    endpoints = []

    def fake_request(_method, endpoint, **_kwargs):
        endpoints.append(endpoint)
        response = MagicMock()
        response.json.return_value = {
            "scan_id": "scan/1",
            "status": "queued",
            "progress": 0,
        }
        return response

    monkeypatch.setattr(client, "_make_request", fake_request)

    client.get_scan_status("scan/1")

    assert endpoints == ["/api/v1/scan/scan%2F1"]


def test_sync_create_scan_omits_missing_options(monkeypatch):
    client = CipherRunClient(api_key="k")
    payloads = []

    def fake_request(_method, _endpoint, **kwargs):
        payloads.append(kwargs["json_data"])
        response = MagicMock()
        response.json.return_value = {
            "scan_id": "scan-1",
            "status": "queued",
            "target": "example.com:443",
            "queued_at": "2026-01-01T00:00:00Z",
        }
        return response

    monkeypatch.setattr(client, "_make_request", fake_request)

    client.create_scan("example.com")

    assert payloads == [{"target": "example.com"}]


def test_sync_create_scan_preserves_explicit_options(monkeypatch):
    client = CipherRunClient(api_key="k")
    payloads = []

    def fake_request(_method, _endpoint, **kwargs):
        payloads.append(kwargs["json_data"])
        response = MagicMock()
        response.json.return_value = {
            "scan_id": "scan-1",
            "status": "queued",
            "target": "example.com:443",
            "queued_at": "2026-01-01T00:00:00Z",
        }
        return response

    monkeypatch.setattr(client, "_make_request", fake_request)

    client.create_scan("example.com", ScanOptions())

    assert payloads[0]["options"]["timeout_seconds"] == 30
    assert payloads[0]["options"]["test_protocols"] is False


def test_sync_evaluate_policy_omits_missing_options(monkeypatch):
    client = CipherRunClient(api_key="k")
    payloads = []

    def fake_request(_method, _endpoint, **kwargs):
        payloads.append(kwargs["json_data"])
        response = MagicMock()
        response.json.return_value = {
            "policy_id": "policy/1",
            "policy_name": "Policy",
            "target": "example.com:443",
            "compliant": True,
            "evaluated_at": "2026-01-01T00:00:00Z",
            "scan_id": "scan-1",
        }
        return response

    monkeypatch.setattr(client, "_make_request", fake_request)

    client.evaluate_policy("policy/1", "example.com")

    assert payloads == [{"target": "example.com"}]


def test_sync_list_certificates_preserves_empty_hostname_filter(monkeypatch):
    client = CipherRunClient(api_key="k")
    params_seen = []

    def fake_request(_method, _endpoint, **kwargs):
        params_seen.append(kwargs["params"])
        response = MagicMock()
        response.json.return_value = {"total": 0, "offset": 0, "limit": 50, "certificates": []}
        return response

    monkeypatch.setattr(client, "_make_request", fake_request)

    client.list_certificates(hostname="")

    assert params_seen[0]["hostname"] == ""


def test_sync_check_compliance_serializes_detailed_as_lowercase_bool(monkeypatch):
    client = CipherRunClient(api_key="k")
    params_seen = []

    def fake_request(_method, _endpoint, **kwargs):
        params_seen.append(kwargs["params"])
        response = MagicMock()
        response.json.return_value = {
            "framework_id": "pci-dss-v4",
            "framework_name": "PCI DSS",
    "framework_version": "4.0.1",
            "framework_version": "4.0",
            "target": "example.com:443",
            "status": "compliant",
            "summary": {
                "total": 0,
                "passed": 0,
                "failed": 0,
                "warnings": 0,
                "compliance_percentage": 100.0,
            },
            "evaluated_at": "2026-01-01T00:00:00Z",
        }
        return response

    monkeypatch.setattr(client, "_make_request", fake_request)

    client.check_compliance("pci-dss-v4", "example.com:443", detailed=True)

    assert params_seen[0]["detailed"] == "true"


def test_join_url_preserves_base_path_prefix():
    assert _join_url("https://example.com/cipherrun", "/api/v1/health") == "https://example.com/cipherrun/api/v1/health"
    assert (
        async_join_url("https://example.com/cipherrun/", "api/v1/health")
        == "https://example.com/cipherrun/api/v1/health"
    )


# --- Async variants ---


def test_async_safe_error_data_invalid_json():
    response = AsyncMock()
    response.json = AsyncMock(side_effect=ValueError("not json"))
    assert asyncio.run(async_safe_error_data(response)) == {}


def test_async_safe_error_data_valid_json():
    response = AsyncMock()
    response.json = AsyncMock(return_value={"message": "boom"})
    assert asyncio.run(async_safe_error_data(response)) == {"message": "boom"}


def test_async_wait_for_scan_failed_raises_api_error(monkeypatch):
    client = AsyncCipherRunClient(api_key="k")

    async def fake_status(_sid):
        return _failed_status("failed")

    monkeypatch.setattr(client, "get_scan_status", fake_status)

    async def run():
        await client.wait_for_scan("scan-1", poll_interval=0, timeout=5)

    with pytest.raises(APIError):
        asyncio.run(run())


def test_async_make_request_preserves_explicit_zero_timeout(monkeypatch):
    client = AsyncCipherRunClient(api_key="k")
    timeouts = []

    class FakeResponse:
        status = 200

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return None

        async def json(self):
            return {}

    class FakeSession:
        closed = False

        def request(self, *_args, **kwargs):
            timeouts.append(kwargs["timeout"].total)
            return FakeResponse()

    client._session = FakeSession()

    async def run():
        await client._make_request("GET", "/api/v1/health", timeout=0)

    asyncio.run(run())

    assert timeouts == [0]


def test_async_client_quotes_path_parameters(monkeypatch):
    client = AsyncCipherRunClient(api_key="k")
    endpoints = []

    async def fake_request(_method, endpoint, **_kwargs):
        endpoints.append(endpoint)
        return {
            "scan_id": "scan/1",
            "status": "queued",
            "progress": 0,
        }

    monkeypatch.setattr(client, "_make_request", fake_request)

    async def run():
        await client.get_scan_status("scan/1")

    asyncio.run(run())

    assert endpoints == ["/api/v1/scan/scan%2F1"]


def test_async_create_scan_omits_missing_options(monkeypatch):
    client = AsyncCipherRunClient(api_key="k")
    payloads = []

    async def fake_request(_method, _endpoint, **kwargs):
        payloads.append(kwargs["json_data"])
        return {
            "scan_id": "scan-1",
            "status": "queued",
            "target": "example.com:443",
            "queued_at": "2026-01-01T00:00:00Z",
        }

    monkeypatch.setattr(client, "_make_request", fake_request)

    async def run():
        await client.create_scan("example.com")

    asyncio.run(run())

    assert payloads == [{"target": "example.com"}]


def test_async_evaluate_policy_omits_missing_options(monkeypatch):
    client = AsyncCipherRunClient(api_key="k")
    payloads = []

    async def fake_request(_method, _endpoint, **kwargs):
        payloads.append(kwargs["json_data"])
        return {
            "policy_id": "policy/1",
            "policy_name": "Policy",
            "target": "example.com:443",
            "compliant": True,
            "evaluated_at": "2026-01-01T00:00:00Z",
            "scan_id": "scan-1",
        }

    monkeypatch.setattr(client, "_make_request", fake_request)

    async def run():
        await client.evaluate_policy("policy/1", "example.com")

    asyncio.run(run())

    assert payloads == [{"target": "example.com"}]


def test_async_list_certificates_preserves_empty_hostname_filter(monkeypatch):
    client = AsyncCipherRunClient(api_key="k")
    params_seen = []

    async def fake_request(_method, _endpoint, **kwargs):
        params_seen.append(kwargs["params"])
        return {"total": 0, "offset": 0, "limit": 50, "certificates": []}

    monkeypatch.setattr(client, "_make_request", fake_request)

    async def run():
        await client.list_certificates(hostname="")

    asyncio.run(run())

    assert params_seen[0]["hostname"] == ""


def test_async_check_compliance_serializes_detailed_as_lowercase_bool(monkeypatch):
    client = AsyncCipherRunClient(api_key="k")
    params_seen = []

    async def fake_request(_method, _endpoint, **kwargs):
        params_seen.append(kwargs["params"])
        return {
            "framework_id": "pci-dss-v4",
            "framework_name": "PCI DSS",
    "framework_version": "4.0.1",
            "framework_version": "4.0",
            "target": "example.com:443",
            "status": "compliant",
            "summary": {
                "total": 0,
                "passed": 0,
                "failed": 0,
                "warnings": 0,
                "compliance_percentage": 100.0,
            },
            "evaluated_at": "2026-01-01T00:00:00Z",
        }

    monkeypatch.setattr(client, "_make_request", fake_request)

    async def run():
        await client.check_compliance("pci-dss-v4", "example.com:443", detailed=False)

    asyncio.run(run())

    assert params_seen[0]["detailed"] == "false"


def test_websocket_client_quotes_scan_id_and_preserves_base_path(monkeypatch):
    connected_urls = []

    class FakeWebSocket:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return None

        async def recv(self):
            return (
                '{"msg_type":"completed","scan_id":"scan/1","progress":100,'
                '"stage":"done","timestamp":"2026-01-01T00:00:00Z"}'
            )

    def fake_connect(url, **_kwargs):
        connected_urls.append(url)
        return FakeWebSocket()

    monkeypatch.setattr("websockets.connect", fake_connect)

    async def run():
        client = WebSocketProgressClient(base_url="http://localhost:8080/cipherrun")
        messages = []
        async for progress in client.stream_progress("scan/1"):
            messages.append(progress)
        return messages

    messages = asyncio.run(run())

    assert connected_urls == ["ws://localhost:8080/cipherrun/api/v1/scan/scan%2F1/stream"]
    assert messages[0].scan_id == "scan/1"


def test_websocket_invalid_json_raises_websocket_error(monkeypatch):
    class FakeWebSocket:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return None

        async def recv(self):
            return "not json"

    def fake_connect(_url, **_kwargs):
        return FakeWebSocket()

    monkeypatch.setattr("websockets.connect", fake_connect)

    async def run():
        client = WebSocketProgressClient()
        async for _progress in client.stream_progress("scan-1"):
            pass

    with pytest.raises(WebSocketError):
        asyncio.run(run())


def test_websocket_header_kwargs_supports_old_websockets():
    def connect(_uri, *, extra_headers=None):
        return extra_headers

    assert _websocket_header_kwargs(connect, {"X-API-Key": "k"}) == {"extra_headers": {"X-API-Key": "k"}}


def test_websocket_header_kwargs_supports_new_websockets():
    def connect(_uri, *, additional_headers=None):
        return additional_headers

    assert _websocket_header_kwargs(connect, {"X-API-Key": "k"}) == {"additional_headers": {"X-API-Key": "k"}}


# --- SecurityGrade / RatingResult Unverified ---


def test_rating_result_accepts_unverified_grade():
    """The Rust API can return grade "Unverified" (cert could not be retrieved).

    The SDK's SecurityGrade enum previously lacked that variant, so parsing a
    rating with grade "Unverified" raised a pydantic ValidationError.
    """
    from cipherrun.models import RatingResult, SecurityGrade

    result = RatingResult(
        grade="Unverified",
        score=0,
        certificate_score=0,
        protocol_score=0,
        key_exchange_score=0,
        cipher_strength_score=0,
    )
    assert result.grade == SecurityGrade.UNVERIFIED
    assert result.grade == "Unverified"


def test_scan_results_accepts_rust_serialized_result_groups():
    """Rust serializes grouped optional results, not the SDK's flat aliases."""
    from cipherrun.models import ScanResults, SecurityGrade, Severity

    results = ScanResults(
        target="example.com:443",
        scan_time_ms=123,
        protocols=[
            {
                "protocol": "TLS 1.2",
                "supported": False,
                "inconclusive": True,
                "preferred": False,
                "ciphers_count": 0,
                "handshake_time_ms": None,
                "heartbeat_enabled": None,
                "session_resumption_caching": None,
                "session_resumption_tickets": None,
                "secure_renegotiation": None,
            }
        ],
        ciphers={},
        http={
            "http_headers": {
                "grade": "A",
                "score": 95,
                "issues": [],
                "http_status_code": 200,
                "server_hostname": "example.com",
            }
        },
        vulnerabilities=[
            {
                "vuln_type": "Heartbleed",
                "vulnerable": False,
                "inconclusive": True,
                "details": "probe timed out",
                "cve": None,
                "cwe": "CWE-200",
                "severity": "High",
            }
        ],
        advanced={
            "client_simulations": [
                {
                    "client_name": "OpenSSL",
                    "success": True,
                    "protocol": "TLS 1.2",
                    "cipher": None,
                    "error": None,
                    "handshake_time_ms": 20,
                }
            ]
        },
        rating={
            "ssl_rating": {
                "grade": "Unverified",
                "score": 0,
                "certificate_score": 0,
                "protocol_score": 0,
                "key_exchange_score": 0,
                "cipher_strength_score": 0,
                "warnings": ["certificate unavailable"],
            }
        },
    )

    assert results.protocols[0].inconclusive is True
    assert results.protocols[0].session_resumption_tickets is None
    assert results.vulnerabilities[0].inconclusive is True
    assert results.vulnerabilities[0].severity == Severity.HIGH
    assert results.vulnerabilities[0].cwe == "CWE-200"
    assert results.http_headers is not None
    assert results.http_headers.score == 95
    assert results.rating is not None
    assert results.rating.grade == SecurityGrade.UNVERIFIED
    assert results.client_simulations is not None
    assert results.client_simulations[0].client_name == "OpenSSL"


def test_server_timeout_503_maps_to_timeout_error():
    from cipherrun.exceptions import ServiceUnavailableError, TimeoutError, handle_http_error

    timeout = handle_http_error(503, {"error": "TIMEOUT", "message": "Request timed out"})
    assert isinstance(timeout, TimeoutError)
    assert timeout.status_code == 503

    full_queue = handle_http_error(503, {"error": "SERVICE_UNAVAILABLE", "message": "Queue is full"})
    assert isinstance(full_queue, ServiceUnavailableError)

    legacy = handle_http_error(408, {"message": "Request timed out"})
    assert isinstance(legacy, TimeoutError)
    assert legacy.status_code == 408


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [
        (500, "INTERNAL_ERROR", "InternalServerError"),
        (503, "SERVICE_UNAVAILABLE", "ServiceUnavailableError"),
        (503, "TIMEOUT", "TimeoutError"),
    ],
)
def test_sync_client_maps_5xx_after_retries_run_out(status, code, expected):
    """urllib3 retries 5xx; once it gives up the server's error must still map.

    Before ``raise_on_status=False`` the exhausted retries raised
    ``requests.exceptions.RetryError``, which surfaced as a status-less
    ``ConnectionError("Max retries exceeded")``, so a stored job the server
    cannot read (500 ``INTERNAL_ERROR``) or a request timeout (503
    ``TIMEOUT``) never reached ``handle_http_error``.
    """
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            body = json.dumps({"status": status, "error": code, "message": "boom"}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = CipherRunClient(
            base_url=f"http://127.0.0.1:{server.server_port}",
            api_key="k",
            max_retries=1,
            retry_backoff=0,
        )
        with pytest.raises(CipherRunError) as exc:
            client.get_scan_status("scan-1")
    finally:
        server.shutdown()
        server.server_close()

    assert type(exc.value).__name__ == expected
    assert exc.value.status_code == status
    assert exc.value.message == "boom"
    assert len(hits) == 2


def test_unreachable_targets_map_to_target_errors():
    from cipherrun import APIError, InternalServerError, TargetTimeoutError, TargetUnreachableError
    from cipherrun.exceptions import handle_http_error

    for code in ("TARGET_DNS_FAILED", "TARGET_UNREACHABLE", "TARGET_HANDSHAKE_FAILED"):
        error = handle_http_error(502, {"error": code, "message": "cannot connect"})
        assert type(error) is TargetUnreachableError
        assert error.status_code == 502
        assert error.error_code == code
        assert str(error) == "[502] cannot connect"

    timeout = handle_http_error(504, {"error": "TARGET_TIMEOUT", "message": "no answer"})
    assert isinstance(timeout, TargetTimeoutError)
    assert isinstance(timeout, TargetUnreachableError)
    assert timeout.status_code == 504
    assert timeout.error_code == "TARGET_TIMEOUT"

    # A proxy in front of the API answers 502/504 about the API itself, not
    # the target, and carries no TARGET_* code.
    assert type(handle_http_error(502, {})) is APIError
    assert type(handle_http_error(504, {"error": "GATEWAY_TIMEOUT"})) is APIError

    # 500 INTERNAL_ERROR stays a server fault.
    assert isinstance(handle_http_error(500, {"error": "INTERNAL_ERROR"}), InternalServerError)


def _serve_status(status, code):
    """Serve every GET and POST with ``status``/``code``; return (server, hits)."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    hits = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            hits.append((self.command, self.path, self.headers.get("Idempotency-Key")))
            body = json.dumps({"status": status, "error": code, "message": "boom"}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _answer
        do_POST = _answer
        do_DELETE = _answer

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, hits


def test_sync_client_does_not_resend_a_failed_policy_evaluation():
    """RFC 9110 §9.2.2: a non-idempotent POST is not retried automatically.

    The retry set used to include POST, so a policy evaluation answered with
    502 TARGET_UNREACHABLE ran the full scan against the dead target again
    max_retries more times.
    """
    from cipherrun import TargetUnreachableError

    server, hits = _serve_status(502, "TARGET_UNREACHABLE")
    try:
        client = CipherRunClient(
            base_url=f"http://127.0.0.1:{server.server_port}", api_key="k", max_retries=2, retry_backoff=0
        )
        with pytest.raises(TargetUnreachableError):
            client.evaluate_policy("policy-1", "dead.example:443")
        evaluate_hits = len(hits)
        # GET stays retried.
        with pytest.raises(TargetUnreachableError):
            client.get_scan_status("scan-1")
        client.close()
    finally:
        server.shutdown()
        server.server_close()

    assert evaluate_hits == 1
    assert len(hits) == 1 + 3


@pytest.mark.parametrize(
    ("code", "call"),
    [
        ("SCAN_NOT_COMPLETED", lambda client: client.get_scan_results("scan-1")),
        ("SCAN_ALREADY_FINISHED", lambda client: client.cancel_scan("scan-1")),
    ],
)
def test_sync_client_raises_state_conflicts_without_retrying(code, call):
    """A 409 state conflict answers the same until the scan changes state."""
    from cipherrun import ConflictError

    server, hits = _serve_status(409, code)
    try:
        client = CipherRunClient(
            base_url=f"http://127.0.0.1:{server.server_port}", api_key="k", max_retries=2, retry_backoff=0
        )
        with pytest.raises(ConflictError) as exc:
            call(client)
        client.close()
    finally:
        server.shutdown()
        server.server_close()

    assert exc.value.status_code == 409
    assert exc.value.error_code == code
    assert len(hits) == 1


def test_sync_client_retries_a_scan_submit_that_carries_an_idempotency_key():
    """POST /scan sends an Idempotency-Key the API honours, so it is retried."""
    server, hits = _serve_status(503, "SERVICE_UNAVAILABLE")
    try:
        client = CipherRunClient(
            base_url=f"http://127.0.0.1:{server.server_port}", api_key="k", max_retries=1, retry_backoff=0
        )
        with pytest.raises(CipherRunError):
            client.create_scan("example.com:443")
    finally:
        server.shutdown()
        server.server_close()

    assert len(hits) == 2
    assert hits[0][2] is not None and hits[0][2] == hits[1][2]


def test_async_client_resends_only_idempotent_or_keyed_requests():
    import asyncio
    from unittest.mock import AsyncMock, patch

    import aiohttp

    from cipherrun import async_client as async_module
    from cipherrun.async_client import AsyncCipherRunClient

    class Ok:
        status = 200
        headers = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def json(self):
            return {"ok": True}

    class Session:
        closed = False

        def __init__(self, outcomes):
            self.outcomes = iter(outcomes)
            self.calls = 0

        def request(self, **_kwargs):
            self.calls += 1
            result = next(self.outcomes)
            if isinstance(result, Exception):
                error = result

                class Failed:
                    async def __aenter__(self):
                        raise error

                    async def __aexit__(self, *_):
                        return None

                return Failed()
            return result

    client = AsyncCipherRunClient(base_url="https://api.example", api_key="k", max_retries=2)
    connect_failed = aiohttp.ClientConnectorError(
        aiohttp.client_reqrep.ConnectionKey("api.example", 443, True, None, None, None, None), OSError("refused")
    )

    async def exercise():
        with patch.object(async_module.asyncio, "sleep", new=AsyncMock()):
            # A POST that may have reached the server is not resent.
            session = client._session = Session([asyncio.TimeoutError(), Ok()])
            with pytest.raises(async_module.SDKTimeoutError):
                await client._make_request("POST", "/api/v1/policies/p/evaluate")
            assert session.calls == 1
            session = client._session = Session([aiohttp.ServerDisconnectedError(), Ok()])
            with pytest.raises(async_module.SDKConnectionError):
                await client._make_request("POST", "/api/v1/policies/p/evaluate")
            assert session.calls == 1
            # A connection that was never established is retried for POST.
            session = client._session = Session([connect_failed, Ok()])
            assert await client._make_request("POST", "/api/v1/policies/p/evaluate") == {"ok": True}
            assert session.calls == 2
            # A keyed scan submit is retried after a timeout.
            session = client._session = Session([asyncio.TimeoutError(), Ok()])
            assert await client._make_request(
                "POST", "/api/v1/scan", headers={"Idempotency-Key": "k-1"}
            ) == {"ok": True}
            assert session.calls == 2

    asyncio.run(exercise())


def test_sync_client_reports_read_timeouts_after_retries_as_timeouts():
    """A GET whose every attempt times out is a timeout, not a connection failure.

    requests wraps the exhausted urllib3 retries in ``ConnectionError``, so a
    compliance check slower than the client timeout was reported as
    "Connection failed" while the async client reported a timeout.
    """
    import threading
    import time as _time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from cipherrun import ConnectionError as SDKConnectionError
    from cipherrun import TimeoutError as SDKTimeoutError

    hits = []
    release = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            release.wait(5)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        client = CipherRunClient(
            base_url=f"http://127.0.0.1:{server.server_port}",
            api_key="k",
            timeout=0.2,
            max_retries=1,
            retry_backoff=0,
        )
        started = _time.monotonic()
        with pytest.raises(CipherRunError) as exc:
            client.get_scan_status("scan-1")
        assert _time.monotonic() - started < 4
        client.close()
    finally:
        release.set()
        server.shutdown()
        server.server_close()

    assert isinstance(exc.value, SDKTimeoutError)
    assert not isinstance(exc.value, SDKConnectionError)
    assert "timed out" in str(exc.value)
    assert len(hits) == 2


def test_sync_client_keeps_refused_connections_as_connection_errors():
    """A refused connection after retries stays a connection failure."""
    import socket

    from cipherrun import ConnectionError as SDKConnectionError

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    client = CipherRunClient(base_url=f"http://127.0.0.1:{port}", api_key="k", max_retries=1, retry_backoff=0)
    with pytest.raises(SDKConnectionError):
        client.get_scan_status("scan-1")
    client.close()


_COMPLIANCE_BODY = {
    "framework_id": "pci-dss-v4",
    "framework_name": "PCI DSS",
    "framework_version": "4.0.1",
    "target": "example.com:443",
    "status": "pass",
    "summary": {"total": 0, "passed": 0, "failed": 0, "warnings": 0, "compliance_percentage": 100.0},
    "requirements": [],
    "evaluated_at": "2026-12-24T00:00:00Z",
}
_EVALUATION_BODY = {
    "policy_id": "p",
    "policy_name": "p",
    "target": "example.com:443",
    "compliant": True,
    "checks": [],
    "evaluated_at": "2026-12-24T00:00:00Z",
    "scan_id": "s",
}


def test_sync_scan_endpoints_wait_for_the_server_scan(monkeypatch):
    """Compliance checks and policy evaluations scan before answering.

    They used the 30 s client default although the server scans for up to
    its request_timeout_seconds (300) first, so a check of even a local
    server timed out client-side, and the GET was retried, running the scan
    on the server once per attempt.
    """
    from cipherrun.client import SYNCHRONOUS_SCAN_TIMEOUT_SECONDS

    timeouts = []

    def fake_request(method, _endpoint, **kwargs):
        timeouts.append(kwargs.get("timeout"))
        response = MagicMock()
        response.json.return_value = _COMPLIANCE_BODY if method == "GET" else _EVALUATION_BODY
        return response

    client = CipherRunClient(api_key="k")
    monkeypatch.setattr(client, "_make_request", fake_request)
    client.check_compliance("pci-dss-v4", "example.com:443")
    client.evaluate_policy("p", "example.com:443")
    client.check_compliance("pci-dss-v4", "example.com:443", timeout=5)
    client.evaluate_policy("p", "example.com:443", timeout=7)
    patient = CipherRunClient(api_key="k", timeout=900)
    monkeypatch.setattr(patient, "_make_request", fake_request)
    patient.check_compliance("pci-dss-v4", "example.com:443")

    assert SYNCHRONOUS_SCAN_TIMEOUT_SECONDS > 300
    assert timeouts == [SYNCHRONOUS_SCAN_TIMEOUT_SECONDS, SYNCHRONOUS_SCAN_TIMEOUT_SECONDS, 5, 7, 900]


def test_async_scan_endpoints_wait_for_the_server_scan(monkeypatch):
    from cipherrun.client import SYNCHRONOUS_SCAN_TIMEOUT_SECONDS

    timeouts = []

    async def fake_request(method, _endpoint, **kwargs):
        timeouts.append(kwargs.get("timeout"))
        return _COMPLIANCE_BODY if method == "GET" else _EVALUATION_BODY

    async def run():
        client = AsyncCipherRunClient(api_key="k")
        monkeypatch.setattr(client, "_make_request", fake_request)
        await client.check_compliance("pci-dss-v4", "example.com:443")
        await client.evaluate_policy("p", "example.com:443")
        await client.check_compliance("pci-dss-v4", "example.com:443", timeout=5)
        await client.evaluate_policy("p", "example.com:443", timeout=7)

    asyncio.run(run())

    assert timeouts == [SYNCHRONOUS_SCAN_TIMEOUT_SECONDS, SYNCHRONOUS_SCAN_TIMEOUT_SECONDS, 5, 7]
