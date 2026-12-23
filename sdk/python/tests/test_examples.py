"""The examples must read scan results the way the API reports them."""

import importlib.util
from pathlib import Path

from cipherrun.models import ScanResponse, ScanResults

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _load_example(name):
    spec = importlib.util.spec_from_file_location(name, EXAMPLES / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _vulnerability(vuln_type, severity, vulnerable, inconclusive):
    return {
        "vuln_type": vuln_type,
        "vulnerable": vulnerable,
        "inconclusive": inconclusive,
        "severity": severity,
        "details": "",
    }


class _FakeClient:
    def __init__(self, results):
        self.results = results

    def create_scan(self, target, options=None):
        return ScanResponse(scan_id="s1", status="queued", target=target, queued_at="2026-12-23T00:00:00Z")

    def wait_for_scan(self, scan_id, poll_interval=5):
        return self.results


def test_policy_example_judges_api_protocol_names_and_severities(capsys):
    example = _load_example("policy_evaluation")
    results = ScanResults(
        target="example.com:443",
        scan_time_ms=1,
        protocols=[
            {"protocol": "TLS10", "supported": False},
            {"protocol": "TLS12", "supported": True},
            {"protocol": "TLS13", "supported": True},
        ],
        vulnerabilities=[
            _vulnerability("Heartbleed", "Critical", True, False),
            _vulnerability("POODLE", "High", True, True),
        ],
    )

    example.demonstrate_scan_based_evaluation(_FakeClient(results), "example.com:443")

    output = capsys.readouterr().out
    assert "PASS: Only TLS 1.2+ supported" in output
    assert "FAIL: 1 critical/high vulnerabilities found" in output
    assert "Heartbleed" in output
    assert "POODLE" not in output


class _FakeSyncClient(_FakeClient):
    def __init__(self, *args, **kwargs):
        super().__init__(_FakeSyncClient.results)

    def get_scan_status(self, scan_id):
        from cipherrun.models import ScanStatusResponse

        return ScanStatusResponse(scan_id=scan_id, status="completed", progress=100)

    def get_scan_results(self, scan_id):
        return self.results

    def close(self):
        pass


def test_basic_example_does_not_count_potential_exposures_as_vulnerabilities(monkeypatch, capsys):
    example = _load_example("basic_scan")
    _FakeSyncClient.results = ScanResults(
        target="example.com:443",
        scan_time_ms=1,
        vulnerabilities=[_vulnerability("POODLE", "High", True, True)],
    )
    monkeypatch.setattr(example, "CipherRunClient", _FakeSyncClient)

    example.main()

    output = capsys.readouterr().out
    assert "No vulnerabilities detected" in output
    assert "VULNERABLE" not in output
