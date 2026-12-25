"""CipherRun synchronous HTTP client.

This module provides the main synchronous client for the CipherRun API.
"""

import time
import uuid
from typing import Any, Dict, Optional
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import MaxRetryError, ReadTimeoutError
from urllib3.util.retry import Retry

from .exceptions import (
    APIError,
    handle_http_error,
)
from .exceptions import (
    ConnectionError as SDKConnectionError,
)
from .exceptions import (
    TimeoutError as SDKTimeoutError,
)
from .models import (
    CertificateListResponse,
    CertificateSummary,
    ComplianceReport,
    HealthResponse,
    PolicyEvaluationRequest,
    PolicyEvaluationResponse,
    PolicyRequest,
    PolicyResponse,
    ScanHistoryResponse,
    ScanOptions,
    ScanRequest,
    ScanResponse,
    ScanResults,
    ScanStatusResponse,
    StatsResponse,
)


def _parse_retry_after(value: Optional[str], default: int = 5) -> int:
    """Parse a Retry-After header value into a whole number of seconds.

    RFC 7231 allows Retry-After to be either a delta-seconds value or an
    HTTP-date. A bare ``int(...)`` raises ``ValueError`` on the date form,
    which is not a ``requests``/``aiohttp`` exception and so would escape the
    SDK's error contract as a raw exception. Parse defensively and fall back
    to ``default`` for anything non-numeric or out of range.
    """
    if value is None:
        return default
    text = value.strip()
    if not text:
        return default
    try:
        seconds = int(text)
    except (TypeError, ValueError):
        return default
    return seconds if seconds > 0 else default


def _safe_error_data(response: "requests.Response") -> Dict[str, Any]:
    """Best-effort extraction of a JSON error body.

    A non-JSON error body (e.g. an HTML 500 page from a proxy) used to make
    ``response.json()`` raise ``JSONDecodeError`` inside the error branch,
    which the outer ``except RequestException`` then re-raised as a generic
    connection error — masking the real HTTP status. Parse defensively and
    fall back to an empty dict so ``handle_http_error`` still reports the
    correct status code.
    """
    if not response.content:
        return {}
    try:
        return response.json()
    except ValueError:
        return {}


def _tenant_params(tenant: Optional[str]) -> Optional[Dict[str, str]]:
    """Query parameters selecting a policy namespace (``?tenant=``)."""
    return None if tenant is None else {"tenant": tenant}


# Methods urllib3 may resend after the request reached the server: the
# idempotent ones of RFC 9110 §9.2.2 (urllib3's own default set).
_IDEMPOTENT_METHODS = frozenset(Retry.DEFAULT_ALLOWED_METHODS)


def _retry_strategy(max_retries: int, retry_backoff: float, methods) -> Retry:
    # raise_on_status=False hands the last 5xx response back once the retries
    # run out, so it maps to InternalServerError, ServiceUnavailableError,
    # TimeoutError (503 TIMEOUT) or TargetUnreachableError with the server's
    # error code instead of a status-less "Max retries exceeded"
    # ConnectionError.
    return Retry(
        total=max_retries,
        backoff_factor=retry_backoff,
        status_forcelist=[500, 502, 503, 504],
        allowed_methods=methods,
        raise_on_status=False,
    )


# The API scans the target before answering a compliance check or a policy
# evaluation, for up to its request_timeout_seconds (default 300) before it
# answers 503 TIMEOUT. Waiting a little longer lets that answer arrive instead
# of the client giving up first (and, for a GET, re-running the scan).
SYNCHRONOUS_SCAN_TIMEOUT_SECONDS = 310


def _read_timed_out(error: requests.exceptions.ConnectionError) -> bool:
    """Whether retries of a request that reached the server all timed out.

    requests reports a read timeout as ``ReadTimeout`` only when urllib3 did
    not retry; once the retries run out it raises ``ConnectionError`` wrapping
    ``MaxRetryError(reason=ReadTimeoutError)``, which is still a timeout.
    """
    reason = error.args[0] if error.args else None
    return isinstance(reason, MaxRetryError) and isinstance(reason.reason, ReadTimeoutError)


class _IdempotentRetryAdapter(HTTPAdapter):
    """Retry only requests that are safe to send twice.

    RFC 9110 §9.2.2: a client must not automatically retry a non-idempotent
    request. A POST that already reached the server (a 5xx answer or a read
    timeout) is retried only when it carries an ``Idempotency-Key`` the API
    honours (``POST /api/v1/scan``); a policy evaluation that failed with 502
    ``TARGET_UNREACHABLE`` is not re-run against the dead target. Failed
    connection attempts never reached the server and are retried for every
    method, as urllib3 does.
    """

    def __init__(self, max_retries: int, retry_backoff: float):
        super().__init__(max_retries=_retry_strategy(max_retries, retry_backoff, _IDEMPOTENT_METHODS))
        self._keyed = HTTPAdapter(
            max_retries=_retry_strategy(max_retries, retry_backoff, _IDEMPOTENT_METHODS | {"POST"})
        )

    def send(self, request, **kwargs):
        if request.method == "POST" and "Idempotency-Key" in request.headers:
            return self._keyed.send(request, **kwargs)
        return super().send(request, **kwargs)

    def close(self):
        self._keyed.close()
        super().close()


def _join_url(base_url: str, endpoint: str) -> str:
    return f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"


class CipherRunClient:
    """Synchronous client for the CipherRun API.

    This client provides methods for all CipherRun API endpoints with
    automatic retry logic, rate limit handling, and proper error handling.

    Args:
        base_url: Base URL of the CipherRun API (default: http://localhost:8080)
        api_key: API key for authentication (optional)
        timeout: Default timeout in seconds for requests (default: 30)
        max_retries: Maximum number of retries for failed requests (default: 3)
        retry_backoff: Exponential backoff factor for retries (default: 2.0)

    Example:
        >>> client = CipherRunClient(api_key="your-api-key")
        >>> scan = client.create_scan("example.com:443", ScanOptions.full())
        >>> print(f"Scan ID: {scan.scan_id}")
    """

    def __init__(
        self,
        base_url: str = "http://localhost:8080",
        api_key: Optional[str] = None,
        timeout: int = 30,
        max_retries: int = 3,
        retry_backoff: float = 2.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

        self.session = requests.Session()

        adapter = _IdempotentRetryAdapter(max_retries, retry_backoff)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        if self.api_key:
            self.session.headers["X-API-Key"] = self.api_key
        self.session.headers["Content-Type"] = "application/json"
        self.session.headers["User-Agent"] = "CipherRun-Python-SDK/1.0.0"

    def _make_request(
        self,
        method: str,
        endpoint: str,
        json_data: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        retry_on_rate_limit: bool = True,
        max_rate_limit_retries: int = 3,
    ) -> requests.Response:
        """Make HTTP request with error handling and rate limit retry.

        Args:
            method: HTTP method
            endpoint: API endpoint path
            json_data: JSON request body
            params: Query parameters
            headers: Extra request headers
            timeout: Request timeout (uses default if None)
            retry_on_rate_limit: Whether to retry on rate limit errors
            max_rate_limit_retries: Maximum retries for rate limit errors

        Returns:
            Response object

        Raises:
            CipherRunError: On API errors
        """
        url = _join_url(self.base_url, endpoint)
        timeout = self.timeout if timeout is None else timeout

        rate_limit_retries = 0

        while True:
            try:
                response = self.session.request(
                    method=method,
                    url=url,
                    json=json_data,
                    params=params,
                    headers=headers,
                    timeout=timeout,
                )

                if response.status_code == 429 and retry_on_rate_limit:
                    if rate_limit_retries >= max_rate_limit_retries:
                        error_data = _safe_error_data(response)
                        raise handle_http_error(response.status_code, error_data)

                    retry_after = _parse_retry_after(response.headers.get("Retry-After"), 5)
                    rate_limit_retries += 1
                    time.sleep(retry_after)
                    continue

                if not response.ok:
                    error_data = _safe_error_data(response)
                    raise handle_http_error(response.status_code, error_data)

                return response

            except requests.exceptions.Timeout as e:
                raise SDKTimeoutError(f"Request timed out after {timeout}s: {str(e)}") from e
            except requests.exceptions.ConnectionError as e:
                if _read_timed_out(e):
                    raise SDKTimeoutError(f"Request timed out after {timeout}s: {str(e)}") from e
                raise SDKConnectionError(f"Connection failed: {str(e)}") from e
            except requests.exceptions.RequestException as e:
                raise SDKConnectionError(f"Request failed: {str(e)}") from e

    def create_scan(
        self,
        target: str,
        options: Optional[ScanOptions] = None,
        webhook_url: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> ScanResponse:
        """Create a new scan job.

        Args:
            target: Target to scan (hostname, hostname:port, or an `http(s)://host[:port]` URL)
            options: Scan options (API defaults to a full scan if None)
            webhook_url: Optional webhook URL to call when scan completes
            idempotency_key: ``Idempotency-Key`` header (1-128 visible ASCII
                characters). Defaults to a random UUID, so the client's
                automatic retries never queue the same scan twice; pass your
                own key to make retries across calls safe as well.

        Returns:
            ScanResponse with scan ID and status

        Example:
            >>> scan = client.create_scan("example.com:443", ScanOptions.full())
            >>> print(scan.scan_id)
        """
        request = ScanRequest(
            target=target,
            options=options,
            webhook_url=webhook_url,
        )
        response = self._make_request(
            "POST",
            "/api/v1/scan",
            json_data=request.model_dump(exclude_none=True),
            headers={"Idempotency-Key": idempotency_key or str(uuid.uuid4())},
        )
        return ScanResponse(**response.json())

    def get_scan_status(self, scan_id: str) -> ScanStatusResponse:
        """Get the status of a scan.

        Args:
            scan_id: Scan ID

        Returns:
            ScanStatusResponse with current status and progress

        Example:
            >>> status = client.get_scan_status(scan_id)
            >>> print(f"Progress: {status.progress}%")
        """
        response = self._make_request("GET", f"/api/v1/scan/{quote(scan_id, safe='')}")
        return ScanStatusResponse(**response.json())

    def get_scan_results(self, scan_id: str) -> ScanResults:
        """Get the results of a completed scan.

        Args:
            scan_id: Scan ID

        Returns:
            ScanResults with complete scan data

        Raises:
            ConflictError: If the scan has no results in its current state
                (error code ``SCAN_NOT_COMPLETED`` while queued or running,
                ``SCAN_FAILED`` or ``SCAN_CANCELLED``)

        Example:
            >>> results = client.get_scan_results(scan_id)
            >>> print(f"Protocols: {len(results.protocols)}")
        """
        response = self._make_request("GET", f"/api/v1/scan/{quote(scan_id, safe='')}/results")
        return ScanResults(**response.json())

    def cancel_scan(self, scan_id: str) -> bool:
        """Cancel a queued or running scan.

        Args:
            scan_id: Scan ID

        Returns:
            True if scan was cancelled successfully

        Raises:
            ConflictError: If the scan already finished (error code
                ``SCAN_ALREADY_FINISHED``)

        Example:
            >>> if client.cancel_scan(scan_id):
            ...     print("Scan cancelled")
        """
        response = self._make_request("DELETE", f"/api/v1/scan/{quote(scan_id, safe='')}")
        data = response.json()
        return "cancelled" in data.get("message", "").lower()

    def wait_for_scan(
        self,
        scan_id: str,
        poll_interval: int = 5,
        timeout: int = 300,
    ) -> ScanResults:
        """Wait for a scan to complete and return results.

        Args:
            scan_id: Scan ID
            poll_interval: Seconds between status checks (default: 5)
            timeout: Maximum time to wait in seconds (default: 300)

        Returns:
            ScanResults when scan completes

        Raises:
            TimeoutError: If scan doesn't complete within timeout
            APIError: If the scan failed or was cancelled

        Example:
            >>> scan = client.create_scan("example.com:443")
            >>> results = client.wait_for_scan(scan.scan_id)
        """
        start_time = time.time()

        while True:
            if time.time() - start_time > timeout:
                raise SDKTimeoutError(f"Scan did not complete within {timeout}s")

            status = self.get_scan_status(scan_id)

            if status.status == "completed":
                return self.get_scan_results(scan_id)
            elif status.status == "failed":
                raise APIError(f"Scan failed: {status.error}")
            elif status.status == "cancelled":
                raise APIError("Scan was cancelled")

            time.sleep(poll_interval)

    def list_certificates(
        self,
        hostname: Optional[str] = None,
        expiring_within_days: Optional[int] = None,
        limit: int = 50,
        offset: int = 0,
        sort: str = "expiry_asc",
    ) -> CertificateListResponse:
        """List certificates from the inventory.

        Args:
            hostname: Filter by hostname (optional)
            expiring_within_days: Filter by expiring within days (optional)
            limit: Maximum number of results (default: 50)
            offset: Offset for pagination (default: 0)
            sort: Sort order (expiry_asc, expiry_desc, issued_asc, issued_desc)

        Returns:
            CertificateListResponse with paginated results

        Example:
            >>> certs = client.list_certificates(expiring_within_days=30)
            >>> print(f"Found {certs.total} certificates")
        """
        params = {
            "limit": limit,
            "offset": offset,
            "sort": sort,
        }
        if hostname is not None:
            params["hostname"] = hostname
        if expiring_within_days is not None:
            params["expiring_within_days"] = expiring_within_days

        response = self._make_request("GET", "/api/v1/certificates", params=params)
        return CertificateListResponse(**response.json())

    def get_certificate(self, fingerprint: str) -> CertificateSummary:
        """Get certificate details by fingerprint.

        Args:
            fingerprint: Certificate SHA-256 fingerprint

        Returns:
            CertificateSummary with certificate details

        Example:
            >>> cert = client.get_certificate(fingerprint)
            >>> print(cert.common_name)
        """
        response = self._make_request("GET", f"/api/v1/certificates/{quote(fingerprint, safe='')}")
        return CertificateSummary(**response.json())

    def _synchronous_scan_timeout(self, timeout: Optional[float]) -> float:
        """Timeout of a request the server answers only after scanning the target."""
        return max(self.timeout, SYNCHRONOUS_SCAN_TIMEOUT_SECONDS) if timeout is None else timeout

    def check_compliance(
        self, framework: str, target: str, detailed: bool = False, timeout: Optional[float] = None
    ) -> ComplianceReport:
        """Check compliance against a framework.

        Args:
            framework: Compliance framework (pci-dss-v4, nist-sp800-52r2, hipaa, soc2,
                mozilla-modern, mozilla-intermediate, gdpr, nist-sp800-131a, nist-fips-pqc)
            target: Target to check
            detailed: Generate detailed report
            timeout: Seconds to wait for the answer. Defaults to the larger of the
                client timeout and ``SYNCHRONOUS_SCAN_TIMEOUT_SECONDS`` (310): the
                server scans the target before it answers, for up to its
                ``request_timeout_seconds`` (default 300), then answers 503 ``TIMEOUT``.

        Returns:
            ComplianceReport with compliance status

        Example:
            >>> report = client.check_compliance("pci-dss-v4", "example.com:443")
            >>> print(report.status)
        """
        params = {"target": target, "detailed": str(detailed).lower(), "format": "json"}
        response = self._make_request(
            "GET",
            f"/api/v1/compliance/{quote(framework, safe='')}",
            params=params,
            timeout=self._synchronous_scan_timeout(timeout),
        )
        return ComplianceReport(**response.json())

    def create_policy(
        self,
        name: str,
        rules: str,
        description: Optional[str] = None,
        enabled: bool = True,
        tenant: Optional[str] = None,
    ) -> PolicyResponse:
        """Create or update a policy.

        Args:
            name: Policy name
            rules: Policy rules in YAML format
            description: Policy description (optional)
            enabled: Whether policy is enabled (default: True)
            tenant: Tenant namespace to use (administrators only; ``""`` for the
                tenant-less namespace). Defaults to the caller's own tenant.

        Returns:
            PolicyResponse with policy details

        Example:
            >>> policy = client.create_policy(
            ...     name="My Policy",
            ...     rules="name: My Policy\nversion: '1.0'\nprotocols:\n  required: ['TLS1.2']\n  action: FAIL",
            ... )
        """
        request = PolicyRequest(
            name=name,
            description=description,
            rules=rules,
            enabled=enabled,
        )
        response = self._make_request(
            "POST", "/api/v1/policies", json_data=request.model_dump(), params=_tenant_params(tenant)
        )
        return PolicyResponse(**response.json())

    def get_policy(self, policy_id: str, tenant: Optional[str] = None) -> PolicyResponse:
        """Get policy details.

        Args:
            policy_id: Policy ID
            tenant: Tenant namespace to use (administrators only; ``""`` for the
                tenant-less namespace). Defaults to the caller's own tenant.

        Returns:
            PolicyResponse with policy details

        Example:
            >>> policy = client.get_policy(policy_id)
            >>> print(policy.name)
        """
        response = self._make_request(
            "GET", f"/api/v1/policies/{quote(policy_id, safe='')}", params=_tenant_params(tenant)
        )
        return PolicyResponse(**response.json())

    def evaluate_policy(
        self,
        policy_id: str,
        target: str,
        options: Optional[ScanOptions] = None,
        tenant: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> PolicyEvaluationResponse:
        """Evaluate a target against a policy.

        Args:
            policy_id: Policy ID
            target: Target to evaluate
            options: Scan options (API defaults to a full scan if None)
            tenant: Tenant namespace to use (administrators only; ``""`` for the
                tenant-less namespace). Defaults to the caller's own tenant.
            timeout: Seconds to wait for the answer. Defaults to the larger of the
                client timeout and ``SYNCHRONOUS_SCAN_TIMEOUT_SECONDS`` (310): the
                server scans the target before it answers, for up to its
                ``request_timeout_seconds`` (default 300), then answers 503 ``TIMEOUT``.

        Returns:
            PolicyEvaluationResponse with evaluation results

        Example:
            >>> result = client.evaluate_policy(policy_id, "example.com:443")
            >>> print(f"Compliant: {result.compliant}")
        """
        request = PolicyEvaluationRequest(
            target=target,
            options=options,
        )
        response = self._make_request(
            "POST",
            f"/api/v1/policies/{quote(policy_id, safe='')}/evaluate",
            json_data=request.model_dump(exclude_none=True),
            params=_tenant_params(tenant),
            timeout=self._synchronous_scan_timeout(timeout),
        )
        return PolicyEvaluationResponse(**response.json())

    def get_scan_history(
        self,
        hostname: str,
        port: int = 443,
        limit: int = 10,
    ) -> ScanHistoryResponse:
        """Get scan history for a target.

        Args:
            hostname: Target hostname
            port: Target port (default: 443)
            limit: Maximum number of records (default: 10)

        Returns:
            ScanHistoryResponse with historical scans

        Example:
            >>> history = client.get_scan_history("example.com")
            >>> print(f"Total scans: {history.total_scans}")
        """
        params = {"port": port, "limit": limit}
        response = self._make_request("GET", f"/api/v1/history/{quote(hostname, safe='')}", params=params)
        return ScanHistoryResponse(**response.json())

    def get_api_stats(self) -> StatsResponse:
        """Get API usage statistics.

        Returns:
            StatsResponse with API statistics

        Example:
            >>> stats = client.get_api_stats()
            >>> print(f"Total scans: {stats.total_scans}")
        """
        response = self._make_request("GET", "/api/v1/stats")
        return StatsResponse(**response.json())

    def health_check(self) -> HealthResponse:
        """Check API health status.

        Returns:
            HealthResponse with health status

        Example:
            >>> health = client.health_check()
            >>> print(f"Status: {health.status}")
        """
        response = self._make_request("GET", "/api/v1/health")
        return HealthResponse(**response.json())

    def close(self):
        """Close the HTTP session."""
        self.session.close()

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()
