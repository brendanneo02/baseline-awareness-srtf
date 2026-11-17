"""Tests for the pipeline runner, focusing on exit-code behaviour."""

import tempfile
import os
from pathlib import Path

import pytest

from framework.pipeline.run import run, EXIT_OK, EXIT_REGRESSION
from framework.baseline.store import BaselineStore
from framework.fingerprint.fingerprint import Fingerprint


@pytest.fixture
def workspace():
    """A temp DB path and output dir that are cleaned up afterwards."""
    db_fd, db_path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(db_fd)
    out_dir = tempfile.mkdtemp()
    yield db_path, out_dir
    os.unlink(db_path)
    # Leave out_dir contents; tempdir cleanup is best-effort here.


def _write_zap_report(path, alert_name, uri):
    """Write a minimal ZAP JSON report with one alert."""
    import json
    report = {
        "site": [{
            "alerts": [{
                "alert": alert_name,
                "riskcode": "3",
                "instances": [{"uri": uri, "method": "GET",
                               "evidence": "x"}],
            }]
        }]
    }
    Path(path).write_text(json.dumps(report))


def test_first_run_establishes_baseline(workspace):
    db_path, out_dir = workspace
    rpt = Path(out_dir) / "scan.json"
    _write_zap_report(rpt, "SQL Injection", "http://app/sqli")

    code = run("zap", str(rpt), "app", db_path, out_dir)
    # First run has no prior baseline, so nothing can be a regression.
    assert code == EXIT_OK
    assert (Path(out_dir) / "regression-report.txt").exists()


def test_regression_causes_nonzero_exit(workspace):
    db_path, out_dir = workspace
    rpt = Path(out_dir) / "scan.json"
    _write_zap_report(rpt, "SQL Injection", "http://app/sqli")

    # First run establishes the baseline.
    run("zap", str(rpt), "app", db_path, out_dir)

    # Mark the single finding as remediated.
    store = BaselineStore(db_path=db_path)
    baseline = store.get_baseline("app")
    store.mark_remediated(baseline[0]["id"])
    store.close()

    # Second run with the same scan: the remediated finding reappears.
    code = run("zap", str(rpt), "app", db_path, out_dir)
    assert code == EXIT_REGRESSION


def test_no_fail_flag_suppresses_nonzero(workspace):
    db_path, out_dir = workspace
    rpt = Path(out_dir) / "scan.json"
    _write_zap_report(rpt, "SQL Injection", "http://app/sqli")

    run("zap", str(rpt), "app", db_path, out_dir)
    store = BaselineStore(db_path=db_path)
    store.mark_remediated(store.get_baseline("app")[0]["id"])
    store.close()

    # With fail_on_regression=False, a regression still reports but exits OK.
    code = run("zap", str(rpt), "app", db_path, out_dir,
               fail_on_regression=False)
    assert code == EXIT_OK