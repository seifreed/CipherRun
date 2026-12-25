"""CipherRun SDK exceptions.

This module defines all custom exceptions for the CipherRun Python SDK.
"""

from typing import Optional, Dict, Any


class CipherRunError(Exception):
    """Base exception for all CipherRun SDK errors."""

    def __init__(self, message: str, status_code: Optional[int] = None, details: Optional[Dict[str, Any]] = None):
        self.message = message
        self.status_code = status_code
        self.details = details or {}
        super().__init__(self.message)

    def __str__(self) -> str:
        if self.status_code:
            return f"[{self.status_code}] {self.message}"
        return self.message


class APIError(CipherRunError):
    """Generic API error."""
    pass


class BadRequestError(CipherRunError):
    """HTTP 400 Bad Request error."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, status_code=400, details=details)


class UnauthorizedError(CipherRunError):
    """HTTP 401 Unauthorized error."""

    def __init__(self, message: str = "API key is missing or invalid", details: Optional[Dict[str, Any]] = None):
        super().__init__(message, status_code=401, details=details)


class ForbiddenError(CipherRunError):
    """HTTP 403 Forbidden error."""

    def __init__(self, message: str = "Access forbidden", details: Optional[Dict[str, Any]] = None):
        super().__init__(message, status_code=403, details=details)


class NotFoundError(CipherRunError):
    """HTTP 404 Not Found error."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, status_code=404, details=details)


class ConflictError(CipherRunError):
    """HTTP 409 Conflict error: the request conflicts with the resource's state.

    ``error_code`` is the server's stable code, e.g. ``SCAN_NOT_COMPLETED``,
    ``SCAN_FAILED``, ``SCAN_CANCELLED`` or ``SCAN_ALREADY_FINISHED``.
    """

    def __init__(
        self,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        error_code: Optional[str] = None,
    ):
        super().__init__(message, status_code=409, details=details)
        self.error_code = error_code


class RateLimitError(CipherRunError):
    """HTTP 429 Rate Limit Exceeded error."""

    def __init__(
        self,
        message: str = "Rate limit exceeded",
        retry_after: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, status_code=429, details=details)
        self.retry_after = retry_after

    def __str__(self) -> str:
        if self.retry_after:
            return f"[429] {self.message} (retry after {self.retry_after}s)"
        return f"[429] {self.message}"


class InternalServerError(CipherRunError):
    """HTTP 500 Internal Server Error."""

    def __init__(self, message: str = "Internal server error", details: Optional[Dict[str, Any]] = None):
        super().__init__(message, status_code=500, details=details)


class ServiceUnavailableError(CipherRunError):
    """HTTP 503 Service Unavailable error."""

    def __init__(self, message: str = "Service unavailable", details: Optional[Dict[str, Any]] = None):
        super().__init__(message, status_code=503, details=details)


class TargetUnreachableError(CipherRunError):
    """The scan target could not be reached (HTTP 502 or 504).

    The server acts as a gateway to the scanned target: ``error_code`` is
    ``TARGET_DNS_FAILED``, ``TARGET_UNREACHABLE`` or
    ``TARGET_HANDSHAKE_FAILED`` (502), or ``TARGET_TIMEOUT`` (504, raised as
    :class:`TargetTimeoutError`).
    """

    def __init__(
        self,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        status_code: int = 502,
        error_code: str = "TARGET_UNREACHABLE",
    ):
        super().__init__(message, status_code=status_code, details=details)
        self.error_code = error_code


class TargetTimeoutError(TargetUnreachableError):
    """The scan target did not answer in time (HTTP 504 ``TARGET_TIMEOUT``)."""

    def __init__(
        self,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        status_code: int = 504,
        error_code: str = "TARGET_TIMEOUT",
    ):
        super().__init__(message, details=details, status_code=status_code, error_code=error_code)


class TimeoutError(CipherRunError):
    """Request timeout error."""

    def __init__(
        self,
        message: str = "Request timed out",
        details: Optional[Dict[str, Any]] = None,
        status_code: int = 408,
    ):
        super().__init__(message, status_code=status_code, details=details)


class ConnectionError(CipherRunError):
    """Network connection error."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, details=details)


class ValidationError(CipherRunError):
    """Data validation error."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, status_code=422, details=details)


class WebSocketError(CipherRunError):
    """WebSocket connection or communication error."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, details=details)


def handle_http_error(status_code: int, error_data: Dict[str, Any]) -> CipherRunError:
    """Convert HTTP error response to appropriate exception.

    Args:
        status_code: HTTP status code
        error_data: Error response data

    Returns:
        Appropriate CipherRunError subclass
    """
    message = error_data.get("message") or error_data.get("error") or "Unknown error"
    details = error_data.get("details")

    error_map = {
        400: BadRequestError,
        401: UnauthorizedError,
        403: ForbiddenError,
        404: NotFoundError,
        408: TimeoutError,
        409: ConflictError,
        422: ValidationError,
        500: InternalServerError,
        503: ServiceUnavailableError,
    }

    # The server answers a request that ran past its deadline with 503 and the
    # TIMEOUT error code (RFC 9110 reserves 408 for slow clients).
    if error_data.get("error") == "TIMEOUT":
        return TimeoutError(message, details=details, status_code=status_code)

    # A scanned target that cannot be reached answers 502/504 with a TARGET_*
    # code, so callers can tell a dead target from a server fault.
    error_code = error_data.get("error")
    if error_code == "TARGET_TIMEOUT":
        return TargetTimeoutError(message, details=details, status_code=status_code)
    if isinstance(error_code, str) and error_code.startswith("TARGET_"):
        return TargetUnreachableError(message, details=details, status_code=status_code, error_code=error_code)

    if status_code == 429:
        return RateLimitError(message, retry_after=error_data.get("retry_after"), details=details)

    if status_code == 409:
        return ConflictError(message, details=details, error_code=error_code)

    error_class = error_map.get(status_code, APIError)
    return error_class(message, details=details)
