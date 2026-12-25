"""CipherRun SDK data models.

This module contains Pydantic models for all API requests and responses.
"""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Enums


class ScanStatus(str, Enum):
    """Scan status enumeration."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, Enum):
    """Severity level enumeration."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class SecurityGrade(str, Enum):
    """Security grade enumeration."""

    A_PLUS = "A+"
    A = "A"
    A_MINUS = "A-"
    B = "B"
    C = "C"
    D = "D"
    E = "E"
    F = "F"
    T = "T"
    M = "M"
    # The certificate phase ran but no certificate could be retrieved
    # (transport/handshake failure), so trust could not be assessed. This
    # mirrors the Rust `Grade::Unverified` variant (serialized as "Unverified");
    # omitting it made the SDK raise a ValidationError when the API returned a
    # rating whose grade was "Unverified" (e.g. a target whose certificate
    # could not be retrieved).
    UNVERIFIED = "Unverified"


# Request Models


class ScanOptions(BaseModel):
    """Scan configuration options."""

    model_config = ConfigDict(extra="allow")

    test_protocols: bool = Field(default=False, description="Test all SSL/TLS protocols")
    test_ciphers: bool = Field(default=False, description="Test all cipher suites")
    test_vulnerabilities: bool = Field(default=False, description="Test for vulnerabilities")
    analyze_certificates: bool = Field(default=False, description="Analyze certificate chain")
    test_http_headers: bool = Field(default=False, description="Test HTTP security headers (HTTPS targets only: refused with a STARTTLS protocol or an RDP target; full_scan checks them on HTTPS targets)")
    client_simulation: bool = Field(default=False, description="Run client simulations")
    starttls_protocol: Optional[str] = Field(default=None, description="STARTTLS protocol (smtp, imap, pop3, etc.)")
    timeout_seconds: int = Field(default=30, description="Connection timeout in seconds")
    ipv4_only: bool = Field(default=False, description="Use IPv4 only")
    ipv6_only: bool = Field(default=False, description="Use IPv6 only")
    ip: Optional[str] = Field(default=None, description="Specific IP address to test")
    full_scan: bool = Field(default=False, description="Run full comprehensive scan")

    @classmethod
    def full(cls) -> "ScanOptions":
        """Create options for a full comprehensive scan."""
        return cls(
            test_protocols=True,
            test_ciphers=True,
            test_vulnerabilities=True,
            analyze_certificates=True,
            # full_scan checks the headers on HTTPS targets; an explicit
            # header check is refused for STARTTLS and RDP targets.
            test_http_headers=False,
            client_simulation=True,
            full_scan=True,
        )

    @classmethod
    def quick(cls) -> "ScanOptions":
        """Create options for a quick scan."""
        return cls(
            test_protocols=True,
            test_ciphers=False,
            test_vulnerabilities=False,
            analyze_certificates=True,
            test_http_headers=False,
            client_simulation=False,
        )


class ScanRequest(BaseModel):
    """Request to create a new scan."""

    model_config = ConfigDict(extra="allow")

    target: str = Field(..., description="Target to scan (hostname, hostname:port, or an `http(s)://host[:port]` URL)")
    options: Optional[ScanOptions] = Field(default=None, description="Scan options")
    webhook_url: Optional[str] = Field(default=None, description="Webhook URL to call when scan completes")


class PolicyRequest(BaseModel):
    """Request to create or update a policy."""

    model_config = ConfigDict(extra="allow")

    name: str = Field(..., description="Policy name")
    description: Optional[str] = Field(default=None, description="Policy description")
    rules: str = Field(..., description="Policy rules in YAML format")
    enabled: bool = Field(default=True, description="Policy enabled status")


class PolicyEvaluationRequest(BaseModel):
    """Request to evaluate a target against a policy."""

    model_config = ConfigDict(extra="allow")

    target: str = Field(..., description="Target to evaluate")
    options: Optional[ScanOptions] = Field(default=None, description="Scan options")


class ComplianceCheckRequest(BaseModel):
    """Request for compliance check."""

    model_config = ConfigDict(extra="allow")

    target: str = Field(..., description="Target to check")
    framework: str = Field(..., description="Compliance framework (pci-dss-v4, nist-sp800-52r2, etc.)")
    detailed: bool = Field(default=False, description="Generate detailed report")


# Response Models


class ScanResponse(BaseModel):
    """Response when creating a scan."""

    model_config = ConfigDict(extra="allow")

    scan_id: str = Field(..., description="Unique scan ID")
    status: ScanStatus = Field(..., description="Current scan status")
    target: str = Field(..., description="Target being scanned")
    websocket_url: Optional[str] = Field(default=None, description="WebSocket URL for real-time progress")
    queued_at: datetime = Field(..., description="When the scan was queued")
    estimated_completion: Optional[datetime] = Field(default=None, description="Estimated completion time")


class ScanPhaseFailure(BaseModel):
    """A scan phase that could not complete."""

    model_config = ConfigDict(extra="allow")

    phase: str = Field(..., description="The phase, as its progress stage names it")
    error: str = Field(..., description="Why it could not complete")
    location: List[str] = Field(
        default_factory=list,
        description="Where it failed, outermost first (an address, an MX host); empty for the target itself",
    )


class ScanEndpointFailure(BaseModel):
    """An address or MX host a scan could not scan."""

    model_config = ConfigDict(extra="allow")

    endpoint: str = Field(..., description="The address, MX host or MX host address")
    error: str = Field(..., description="Why it could not be scanned")


class ScanStatusResponse(BaseModel):
    """Response for scan status."""

    model_config = ConfigDict(extra="allow")

    scan_id: str = Field(..., description="Unique scan ID")
    status: ScanStatus = Field(..., description="Current status")
    progress: int = Field(..., description="Progress percentage (0-100)")
    current_stage: Optional[str] = Field(default=None, description="Current stage being executed")
    eta_seconds: Optional[int] = Field(default=None, description="Estimated seconds until completion of a running scan; absent without an estimate or once it has passed")
    started_at: Optional[datetime] = Field(default=None, description="When scan started")
    retry_at: Optional[datetime] = Field(default=None, description="Earliest time the next attempt of a queued scan may start, while it waits out the backoff after a failed attempt; absent otherwise")
    completed_at: Optional[datetime] = Field(default=None, description="When scan completed")
    error: Optional[str] = Field(default=None, description="Error message if failed")
    results_url: Optional[str] = Field(default=None, description="Link to results (if completed)")
    incomplete: Optional[bool] = Field(
        default=None,
        description="Whether a completed scan leaves part of the scan out (failed_phases, failed_endpoints); the CLI exits 1 for it. Absent while not completed",
    )
    failed_phases: List[ScanPhaseFailure] = Field(
        default_factory=list, description="Phases of a completed scan that could not complete"
    )
    failed_endpoints: List[ScanEndpointFailure] = Field(
        default_factory=list, description="Addresses or MX hosts a completed scan could not scan"
    )


class ProgressMessage(BaseModel):
    """WebSocket progress message."""

    model_config = ConfigDict(extra="allow")

    msg_type: str = Field(..., description="Message type")
    scan_id: str = Field(..., description="Scan ID")
    progress: int = Field(..., description="Progress percentage (0-100)")
    stage: str = Field(..., description="Current stage")
    details: Optional[str] = Field(default=None, description="Stage details")
    retry_at: Optional[datetime] = Field(
        default=None,
        description="When a scan waiting out its retry backoff may start its next attempt (stage 'retrying')",
    )
    incomplete: Optional[bool] = Field(
        default=None,
        description="Whether the completed scan leaves part of the scan out ('completed' messages only)",
    )
    failed_phases: List[ScanPhaseFailure] = Field(
        default_factory=list, description="Phases that could not complete ('completed' messages only)"
    )
    failed_endpoints: List[ScanEndpointFailure] = Field(
        default_factory=list, description="Addresses or MX hosts that could not be scanned ('completed' messages only)"
    )
    timestamp: datetime = Field(..., description="Timestamp")


class CertificateSummary(BaseModel):
    """Certificate summary information."""

    model_config = ConfigDict(extra="allow")

    fingerprint: str = Field(..., description="SHA-256 fingerprint")
    common_name: str = Field(..., description="Subject common name")
    san: List[str] = Field(default_factory=list, description="Subject alternative names")
    issuer: str = Field(..., description="Issuer")
    valid_from: datetime = Field(..., description="Valid from date")
    valid_until: datetime = Field(..., description="Valid until date")
    days_until_expiry: int = Field(..., description="Days until expiry")
    is_expired: bool = Field(..., description="Certificate is expired")
    is_expiring_soon: bool = Field(..., description="Certificate is expiring soon (<30 days)")
    hostnames: List[str] = Field(default_factory=list, description="Associated hostnames")
    endpoints: List[str] = Field(
        default_factory=list,
        description="Endpoints of multi-IP and MX scans that served the certificate",
    )


class CertificateListResponse(BaseModel):
    """Response for certificate list."""

    model_config = ConfigDict(extra="allow")

    total: int = Field(..., description="Total count of certificates")
    offset: int = Field(..., description="Current page offset")
    limit: int = Field(..., description="Page size limit")
    certificates: List[CertificateSummary] = Field(default_factory=list, description="Certificate summaries")


class PolicyCheckResult(BaseModel):
    """Individual policy check result."""

    model_config = ConfigDict(extra="allow")

    check: str = Field(..., description="Check name")
    passed: bool = Field(..., description="Check passed")
    severity: str = Field(..., description="Severity level")
    message: Optional[str] = Field(default=None, description="Failure message if not passed")
    expected: Optional[str] = Field(default=None, description="Expected value")
    actual: Optional[str] = Field(default=None, description="Actual value")


class PolicyResponse(BaseModel):
    """Policy details response."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(..., description="Policy ID")
    name: str = Field(..., description="Policy name")
    description: Optional[str] = Field(default=None, description="Description")
    rules: str = Field(..., description="Rules in YAML format")
    enabled: bool = Field(..., description="Enabled status")
    created_at: datetime = Field(..., description="Created timestamp")
    updated_at: datetime = Field(..., description="Updated timestamp")


class PolicyEvaluationResponse(BaseModel):
    """Policy evaluation result."""

    model_config = ConfigDict(extra="allow")

    policy_id: str = Field(..., description="Policy ID")
    policy_name: str = Field(..., description="Policy name")
    target: str = Field(..., description="Target evaluated")
    compliant: bool = Field(..., description="Overall compliance status")
    checks: List[PolicyCheckResult] = Field(default_factory=list, description="Individual check results")
    evaluated_at: datetime = Field(..., description="Evaluation timestamp")
    scan_id: str = Field(..., description="Scan used for evaluation")
    incomplete: Optional[bool] = Field(
        default=None,
        description="Whether the scan the verdict judged left part of the target out (failed_phases, failed_endpoints); the CLI exits 1 for it. Absent from servers that predate it",
    )
    failed_phases: List[ScanPhaseFailure] = Field(
        default_factory=list, description="Phases of the scan that could not complete"
    )
    failed_endpoints: List[ScanEndpointFailure] = Field(
        default_factory=list, description="Addresses or MX hosts the scan could not scan"
    )


class HealthResponse(BaseModel):
    """Health check response."""

    model_config = ConfigDict(extra="allow")

    status: str = Field(..., description="Service status")
    version: str = Field(..., description="Service version")
    uptime_seconds: int = Field(..., description="Uptime in seconds")
    database: Optional[str] = Field(default=None, description="Database connection status")
    queue: Optional[str] = Field(default=None, description="Job queue health status")


class DomainStats(BaseModel):
    """Domain statistics."""

    model_config = ConfigDict(extra="allow")

    domain: str = Field(..., description="Domain name")
    scan_count: int = Field(..., description="Number of scans")
    last_scan: datetime = Field(..., description="Last scan time")


class ApiUsageStats(BaseModel):
    """API usage statistics."""

    model_config = ConfigDict(extra="allow")

    requests_last_hour: int = Field(..., description="Requests in last hour")
    requests_last_day: int = Field(..., description="Requests in last day")
    avg_response_time_ms: float = Field(..., description="Average response time in milliseconds")


class StatsResponse(BaseModel):
    """API statistics response."""

    model_config = ConfigDict(extra="allow")

    total_scans: int = Field(..., description="Scans in the job store, in any status (finished ones until job_retention_seconds ends), whichever API node or worker ran them")
    completed_scans: int = Field(..., description="Completed scans in the job store")
    failed_scans: int = Field(..., description="Failed scans in the job store, dead-lettered ones included")
    avg_scan_duration_seconds: float = Field(..., description="Average run time of the completed scans in the job store, in seconds")
    scans_last_24h: int = Field(..., description="Scans in the job store queued in the last 24 hours")
    scans_last_7d: int = Field(..., description="Scans in the job store queued in the last 7 days")
    top_domains: List[DomainStats] = Field(default_factory=list, description="Most scanned domains (top 10)")
    api_usage: ApiUsageStats = Field(..., description="Requests served by this API process")


class HistoricalScan(BaseModel):
    """Historical scan record."""

    model_config = ConfigDict(extra="allow")

    scan_id: int = Field(..., description="Scan ID")
    timestamp: datetime = Field(..., description="Scan timestamp")
    grade: Optional[str] = Field(default=None, description="Overall grade")
    score: Optional[int] = Field(default=None, description="Overall score")
    duration_ms: Optional[int] = Field(default=None, description="Scan duration in milliseconds")


class ScanHistoryResponse(BaseModel):
    """Scan history response."""

    model_config = ConfigDict(extra="allow")

    domain: str = Field(..., description="Domain")
    port: int = Field(..., description="Port")
    total_scans: int = Field(..., description="Total scans in history")
    scans: List[HistoricalScan] = Field(default_factory=list, description="Historical scan records")


# Scan Results Models


class ProtocolTestResult(BaseModel):
    """Protocol test result."""

    model_config = ConfigDict(extra="allow")

    protocol: str = Field(..., description="Protocol name")
    supported: bool = Field(..., description="Whether protocol is supported")
    inconclusive: bool = Field(default=False, description="Whether protocol detection was inconclusive")
    preferred: bool = Field(default=False, description="Whether protocol is preferred")
    ciphers_count: int = Field(default=0, description="Number of supported ciphers")
    handshake_time_ms: Optional[int] = Field(default=None, description="Handshake time in milliseconds")
    heartbeat_enabled: Optional[bool] = Field(default=None, description="Heartbeat extension enabled")
    session_resumption_caching: Optional[bool] = Field(default=None, description="Session ID resumption support")
    session_resumption_tickets: Optional[bool] = Field(default=None, description="Session ticket resumption support")
    secure_renegotiation: Optional[bool] = Field(default=None, description="Secure renegotiation support")


class CipherInfo(BaseModel):
    """Cipher suite information."""

    model_config = ConfigDict(extra="allow")

    iana_name: str = Field(..., description="IANA cipher name")
    openssl_name: str = Field(..., description="OpenSSL cipher name")
    hexcode: str = Field(..., description="Cipher hexadecimal code")
    key_exchange: str = Field(..., description="Key exchange algorithm")
    authentication: str = Field(..., description="Authentication algorithm")
    encryption: str = Field(..., description="Encryption algorithm")
    bits: int = Field(..., description="Encryption key size in bits")
    mac: str = Field(..., description="MAC algorithm")


class CipherCounts(BaseModel):
    """Cipher suite counts and statistics."""

    model_config = ConfigDict(extra="allow")

    total: int = Field(default=0, description="Total cipher suites")
    null_ciphers: int = Field(default=0, description="NULL ciphers (no encryption)")
    export_ciphers: int = Field(default=0, description="EXPORT ciphers (weak)")
    low_strength: int = Field(default=0, description="Low strength ciphers")
    medium_strength: int = Field(default=0, description="Medium strength ciphers")
    high_strength: int = Field(default=0, description="High strength ciphers")
    forward_secrecy: int = Field(default=0, description="Ciphers with forward secrecy")
    aead: int = Field(default=0, description="AEAD ciphers")


class ProtocolCipherSummary(BaseModel):
    """Cipher summary for a protocol."""

    model_config = ConfigDict(extra="allow")

    protocol: str = Field(..., description="Protocol name")
    supported_ciphers: List[CipherInfo] = Field(default_factory=list, description="Supported cipher suites")
    counts: CipherCounts = Field(default_factory=CipherCounts, description="Cipher statistics")
    server_ordered: bool = Field(default=False, description="Server enforces cipher order")
    cipher_order: Optional[str] = Field(
        default=None,
        description="Who picks the suite: server, client or undetermined (order probes disagreed or failed)",
    )
    preferred_cipher: Optional[CipherInfo] = Field(default=None, description="Server's preferred cipher")
    avg_handshake_time_ms: Optional[int] = Field(default=None, description="Average handshake time")


class CertificateInfo(BaseModel):
    """Certificate information."""

    model_config = ConfigDict(extra="allow")

    subject: str = Field(..., description="Certificate subject")
    issuer: str = Field(..., description="Certificate issuer")
    not_before: str = Field(..., description="Valid from date")
    not_after: str = Field(..., description="Valid until date")
    serial_number: str = Field(..., description="Serial number")
    public_key_algorithm: str = Field(..., description="Public key algorithm")
    public_key_size: Optional[int] = Field(default=None, description="Public key size in bits")
    signature_algorithm: str = Field(..., description="Signature algorithm")
    fingerprint_sha256: Optional[str] = Field(default=None, description="SHA-256 fingerprint")
    pin_sha256: Optional[str] = Field(default=None, description="Pin SHA-256 (HPKP)")
    san: List[str] = Field(default_factory=list, description="Subject Alternative Names")
    expiry_countdown: Optional[str] = Field(default=None, description="Expiry countdown")


class ValidationIssue(BaseModel):
    """Certificate validation issue."""

    model_config = ConfigDict(extra="allow")

    severity: str = Field(..., description="Issue severity")
    description: str = Field(..., description="Issue description")


class ValidationResult(BaseModel):
    """Certificate validation result."""

    model_config = ConfigDict(extra="allow")

    valid: bool = Field(..., description="Overall validity")
    hostname_match: bool = Field(..., description="Hostname matches certificate")
    not_expired: bool = Field(..., description="Certificate not expired")
    trust_chain_valid: bool = Field(..., description="Trust chain is valid")
    trusted_ca: Optional[str] = Field(default=None, description="Trusted CA name")
    issues: List[ValidationIssue] = Field(default_factory=list, description="Validation issues")


class RevocationResult(BaseModel):
    """Certificate revocation check result."""

    model_config = ConfigDict(extra="allow")

    status: str = Field(..., description="Revocation status")
    method: str = Field(..., description="Check method (OCSP, CRL, etc.)")
    must_staple: bool = Field(default=False, description="Must-Staple extension present")


class CertificateChain(BaseModel):
    """Certificate chain information."""

    model_config = ConfigDict(extra="allow")

    certificates: List[CertificateInfo] = Field(default_factory=list, description="Certificate chain")
    chain_length: int = Field(..., description="Chain length")
    chain_size_bytes: int = Field(..., description="Chain size in bytes")


class CertificateAnalysisResult(BaseModel):
    """Complete certificate analysis result."""

    model_config = ConfigDict(extra="allow")

    chain: CertificateChain = Field(..., description="Certificate chain")
    validation: ValidationResult = Field(..., description="Validation result")
    revocation: Optional[RevocationResult] = Field(default=None, description="Revocation check result")


class HeaderIssue(BaseModel):
    """HTTP header security issue."""

    model_config = ConfigDict(extra="allow")

    header_name: str = Field(..., description="Header name")
    severity: str = Field(..., description="Issue severity")
    issue_type: str = Field(..., description="Issue type")
    description: str = Field(..., description="Issue description")
    recommendation: str = Field(..., description="Recommendation")


class HeaderAnalysisResult(BaseModel):
    """HTTP security headers analysis result."""

    model_config = ConfigDict(extra="allow")

    grade: str = Field(..., description="Security grade")
    score: int = Field(..., description="Security score (0-100)")
    issues: List[HeaderIssue] = Field(default_factory=list, description="Security issues found")
    http_status_code: Optional[int] = Field(default=None, description="HTTP status code")
    server_hostname: Optional[str] = Field(default=None, description="Server hostname")


class VulnerabilityResult(BaseModel):
    """Vulnerability test result."""

    model_config = ConfigDict(extra="allow")

    vuln_type: str = Field(..., description="Vulnerability type")
    vulnerable: bool = Field(..., description="Whether target is vulnerable")
    inconclusive: bool = Field(default=False, description="Whether vulnerability detection was inconclusive")
    severity: Severity = Field(..., description="Severity level")
    details: str = Field(..., description="Vulnerability details")
    cve: Optional[str] = Field(default=None, description="CVE identifier")
    cwe: Optional[str] = Field(default=None, description="CWE identifier")


class ClientSimulationResult(BaseModel):
    """Client simulation result."""

    model_config = ConfigDict(extra="allow")

    client_name: str = Field(..., description="Client name")
    success: bool = Field(..., description="Connection succeeded")
    protocol: Optional[str] = Field(default=None, description="Protocol used")
    cipher: Optional[str] = Field(default=None, description="Cipher used")
    error: Optional[str] = Field(default=None, description="Error message if failed")
    handshake_time_ms: Optional[int] = Field(default=None, description="Handshake time")


class RatingResult(BaseModel):
    """SSL Labs style rating result."""

    model_config = ConfigDict(extra="allow")

    grade: SecurityGrade = Field(..., description="Overall grade")
    score: int = Field(..., description="Overall score (0-100)")
    certificate_score: int = Field(..., description="Certificate score")
    protocol_score: int = Field(..., description="Protocol score")
    key_exchange_score: int = Field(..., description="Key exchange score")
    cipher_strength_score: int = Field(..., description="Cipher strength score")
    warnings: List[str] = Field(default_factory=list, description="Warnings")


class ScanResults(BaseModel):
    """Complete scan results."""

    model_config = ConfigDict(extra="allow")

    target: str = Field(..., description="Target scanned")
    scan_time_ms: int = Field(..., description="Total scan time in milliseconds")
    protocols: List[ProtocolTestResult] = Field(default_factory=list, description="Protocol test results")
    ciphers: Dict[str, ProtocolCipherSummary] = Field(default_factory=dict, description="Cipher test results")
    certificate_chain: Optional[CertificateAnalysisResult] = Field(default=None, description="Certificate analysis")
    http_headers: Optional[HeaderAnalysisResult] = Field(default=None, description="HTTP headers analysis")
    vulnerabilities: List[VulnerabilityResult] = Field(default_factory=list, description="Vulnerability results")
    client_simulations: Optional[List[ClientSimulationResult]] = Field(default=None, description="Client simulations")
    rating: Optional[RatingResult] = Field(default=None, description="SSL Labs rating")

    @model_validator(mode="before")
    @classmethod
    def _flatten_rust_result_groups(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data

        normalized = dict(data)
        http = normalized.get("http")
        if normalized.get("http_headers") is None and isinstance(http, dict):
            normalized["http_headers"] = http.get("http_headers")

        rating = normalized.get("rating")
        if isinstance(rating, dict) and "ssl_rating" in rating:
            normalized["rating"] = rating.get("ssl_rating")

        advanced = normalized.get("advanced")
        if normalized.get("client_simulations") is None and isinstance(advanced, dict):
            normalized["client_simulations"] = advanced.get("client_simulations")

        return normalized


class ComplianceSummary(BaseModel):
    """Compliance check summary."""

    model_config = ConfigDict(extra="allow")

    total: int = Field(..., description="Total requirements")
    passed: int = Field(..., description="Passed requirements")
    failed: int = Field(..., description="Failed requirements")
    warnings: int = Field(..., description="Warnings")
    compliance_percentage: float = Field(..., description="Compliance percentage")


class ViolationDetail(BaseModel):
    """Compliance violation detail."""

    model_config = ConfigDict(extra="allow")

    rule_type: str = Field(..., description="Rule type that was violated")
    message: str = Field(..., description="Violation message")
    evidence: Optional[str] = Field(default=None, description="Evidence")


class RequirementResult(BaseModel):
    """Compliance requirement result."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(..., description="Requirement ID")
    name: str = Field(..., description="Requirement name")
    category: str = Field(..., description="Requirement category")
    status: str = Field(..., description="Requirement status")
    severity: str = Field(..., description="Requirement severity")
    violation_count: int = Field(..., description="Number of violations")
    violations: Optional[List[ViolationDetail]] = Field(default=None, description="Violation details")
    remediation: Optional[str] = Field(default=None, description="Remediation guidance")


class ComplianceReport(BaseModel):
    """Compliance check report."""

    model_config = ConfigDict(extra="allow")

    framework_id: str = Field(..., description="Compliance framework ID")
    framework_name: str = Field(..., description="Compliance framework name")
    framework_version: str = Field(..., description="Compliance framework version")
    target: str = Field(..., description="Target evaluated")
    status: str = Field(..., description="Compliance status")
    summary: ComplianceSummary = Field(..., description="Compliance summary")
    requirements: Optional[List[RequirementResult]] = Field(default=None, description="Detailed requirement results")
    evaluated_at: datetime = Field(..., description="Evaluation timestamp")
    incomplete: Optional[bool] = Field(
        default=None,
        description="Whether the scan the verdict judged left part of the target out (failed_phases, failed_endpoints); the CLI exits 1 for it. Absent from servers that predate it",
    )
    failed_phases: List[ScanPhaseFailure] = Field(
        default_factory=list, description="Phases of the scan that could not complete"
    )
    failed_endpoints: List[ScanEndpointFailure] = Field(
        default_factory=list, description="Addresses or MX hosts the scan could not scan"
    )

    @property
    def framework(self) -> str:
        """Backward-compatible framework identifier."""
        return self.framework_id

    @property
    def message(self) -> Optional[str]:
        """Backward-compatible status message placeholder."""
        return None


class ApiErrorResponse(BaseModel):
    """API error response."""

    model_config = ConfigDict(extra="allow")

    status: int = Field(..., description="HTTP status code")
    error: str = Field(..., description="Error code")
    message: str = Field(..., description="Error message")
    details: Optional[str] = Field(default=None, description="Error details")
