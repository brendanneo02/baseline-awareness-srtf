"""Tests for the regression validation engine using synthetic data."""

from framework.fingerprint.fingerprint import Fingerprint
from framework.regression.engine import (
    classify_scan,
    NEW_VULNERABILITY,
    SECURITY_REGRESSION,
    PERSISTENT_FIX,
    STILL_OPEN,
    DISAPPEARED,
)


def _fp(fp_id, vuln_class="sqli", endpoint="/sqli/"):
    """Build a current-scan fingerprint."""
    return Fingerprint(
        id=fp_id, target="app", endpoint=endpoint, method="GET",
        vulnerability_class=vuln_class, severity="high",
        payload="x", detection_type="response_contains",
        detection_value="y", source_scanner="manual",
    )


def _baseline_entry(fp_id, status, vuln_class="sqli", endpoint="/sqli/"):
    """Build a baseline dict entry as BaselineStore.get_baseline would return."""
    return {
        "id": fp_id, "target": "app", "endpoint": endpoint,
        "method": "GET", "vulnerability_class": vuln_class,
        "severity": "high", "payload": "x",
        "detection_type": "response_contains", "detection_value": "y",
        "status": status, "source_scanner": "manual",
        "created_at": "", "last_verified_at": "",
    }


def _only(results, classification):
    """Return the findings with a given classification."""
    return [r for r in results if r.classification == classification]


def test_new_vulnerability():
    # In current scan, not in baseline at all.
    current = [_fp("VULN-APP-SQLI-NEW")]
    baseline = []
    results = classify_scan(current, baseline)
    assert len(results) == 1
    assert results[0].classification == NEW_VULNERABILITY


def test_security_regression():
    # Baseline says remediated, but it reappeared in the current scan.
    current = [_fp("VULN-APP-SQLI-001")]
    baseline = [_baseline_entry("VULN-APP-SQLI-001", "remediated")]
    results = classify_scan(current, baseline)
    assert len(results) == 1
    assert results[0].classification == SECURITY_REGRESSION


def test_persistent_fix():
    # Baseline says remediated, and it did NOT reappear.
    current = []
    baseline = [_baseline_entry("VULN-APP-SQLI-001", "remediated")]
    results = classify_scan(current, baseline)
    assert len(results) == 1
    assert results[0].classification == PERSISTENT_FIX


def test_still_open():
    # Baseline says open, and it is still present.
    current = [_fp("VULN-APP-SQLI-002")]
    baseline = [_baseline_entry("VULN-APP-SQLI-002", "open")]
    results = classify_scan(current, baseline)
    assert len(results) == 1
    assert results[0].classification == STILL_OPEN


def test_disappeared():
    # Baseline says open, but not detected this scan.
    current = []
    baseline = [_baseline_entry("VULN-APP-SQLI-002", "open")]
    results = classify_scan(current, baseline)
    assert len(results) == 1
    assert results[0].classification == DISAPPEARED


def test_mixed_scenario():
    # One of each key type in a single scan.
    current = [
        _fp("VULN-APP-SQLI-NEW"),        # new
        _fp("VULN-APP-SQLI-REGRESSED"),  # regression
        _fp("VULN-APP-SQLI-OPEN"),       # still open
    ]
    baseline = [
        _baseline_entry("VULN-APP-SQLI-REGRESSED", "remediated"),
        _baseline_entry("VULN-APP-SQLI-OPEN", "open"),
        _baseline_entry("VULN-APP-SQLI-FIXED", "remediated"),  # persistent fix
    ]
    results = classify_scan(current, baseline)

    assert len(_only(results, NEW_VULNERABILITY)) == 1
    assert len(_only(results, SECURITY_REGRESSION)) == 1
    assert len(_only(results, STILL_OPEN)) == 1
    assert len(_only(results, PERSISTENT_FIX)) == 1
    assert len(results) == 4