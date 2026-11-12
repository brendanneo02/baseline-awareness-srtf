"Tests for the baseline store using a temporary database."

import tempfile
import os

import pytest

from framework.baseline.store import BaselineStore
from framework.fingerprint.fingerprint import Fingerprint


def _sample_fingerprint(fp_id="VULN-TEST-SQLI-0001", status="open"):
    return Fingerprint(
        id=fp_id,
        target="testapp",
        endpoint="/vulnerabilities/sqli/",
        method="GET",
        vulnerability_class="sqli",
        severity="high",
        payload="id=1' OR '1'='1",
        detection_type="response_contains",
        detection_value="First name:",
        status=status,
        source_scanner="manual",
    )


@pytest.fixture
def store():
    "Provide a BaselineStore backed by a throwaway temp database."
    fd, path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)
    s = BaselineStore(db_path=path)
    yield s
    s.close()
    os.unlink(path)


def test_add_and_retrieve(store):
    n = store.add_fingerprints([_sample_fingerprint()])
    assert n == 1
    baseline = store.get_baseline("testapp")
    assert len(baseline) == 1
    assert baseline[0]["vulnerability_class"] == "sqli"


def test_duplicate_id_is_ignored(store):
    fp = _sample_fingerprint()
    assert store.add_fingerprints([fp]) == 1
    # Inserting the same id again should insert zero new rows.
    assert store.add_fingerprints([fp]) == 0
    assert len(store.get_baseline("testapp")) == 1


def test_status_lifecycle(store):
    fp = _sample_fingerprint()
    store.add_fingerprints([fp])

    assert store.mark_remediated(fp.id) is True
    assert store.get_fingerprint(fp.id)["status"] == "remediated"

    assert store.mark_regressed(fp.id) is True
    assert store.get_fingerprint(fp.id)["status"] == "regressed"


def test_invalid_status_raises(store):
    fp = _sample_fingerprint()
    store.add_fingerprints([fp])
    with pytest.raises(ValueError):
        store.set_status(fp.id, "nonsense")


def test_scan_run_and_result(store):
    fp = _sample_fingerprint()
    store.add_fingerprints([fp])

    run_id = store.start_scan_run("testapp", "zap", "build-42")
    assert isinstance(run_id, int)

    result_id = store.record_result(
        run_id, fp.id, "security_regression", "matched payload"
    )
    assert isinstance(result_id, int)

    store.complete_scan_run(run_id)