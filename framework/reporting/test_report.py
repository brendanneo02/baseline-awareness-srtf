"""Tests for the reporting component."""

from framework.regression.engine import (
    ClassifiedFinding,
    SECURITY_REGRESSION, NEW_VULNERABILITY, PERSISTENT_FIX,
)
from framework.reporting.report import (
    summarise, to_text, to_markdown,
)


def _finding(classification, fp_id="VULN-APP-SQLI-001"):
    return ClassifiedFinding(
        fingerprint_id=fp_id,
        classification=classification,
        vulnerability_class="sqli",
        endpoint="/sqli/",
        details="test detail",
    )


def test_summarise_counts():
    results = [
        _finding(SECURITY_REGRESSION, "a"),
        _finding(SECURITY_REGRESSION, "b"),
        _finding(NEW_VULNERABILITY, "c"),
    ]
    counts = summarise(results)
    assert counts[SECURITY_REGRESSION] == 2
    assert counts[NEW_VULNERABILITY] == 1
    assert counts[PERSISTENT_FIX] == 0


def test_text_report_flags_regressions():
    results = [_finding(SECURITY_REGRESSION)]
    report = to_text(results, "dvwa", "zap")
    assert "SECURITY REGRESSION" in report
    assert "dvwa" in report


def test_text_report_clean_scan():
    results = [_finding(PERSISTENT_FIX)]
    report = to_text(results, "dvwa")
    assert "No security regressions detected" in report


def test_markdown_report_has_summary_table():
    results = [_finding(SECURITY_REGRESSION), _finding(NEW_VULNERABILITY, "d")]
    report = to_markdown(results, "dvwa")
    assert "# Security Regression Report" in report
    assert "| Classification | Count |" in report
    assert "security regression(s) detected" in report