"""Driver: run a regression validation and persist the outcomes."""

from framework.regression.engine import (
    classify_scan, SECURITY_REGRESSION,
)
from framework.baseline.store import BaselineStore


def validate(current_fingerprints, target, scanner,
             store, pipeline_build_id="", scenario_label=""):
    """Classify a current scan against the baseline and log the results.

    Marks reappeared remediated vulnerabilities as 'regressed' in the baseline,
    records a scan run, and logs each classified finding.

    Returns the list of ClassifiedFinding.
    """
    baseline = store.get_baseline(target)
    results = classify_scan(current_fingerprints, baseline)

    run_id = store.start_scan_run(target, scanner, pipeline_build_id,
                                  scenario_label)
    for finding in results:
        store.record_result(
            run_id, finding.fingerprint_id,
            finding.classification, finding.details,
        )
        # When a remediated vuln reappears, flip its baseline status.
        if finding.classification == SECURITY_REGRESSION:
            store.mark_regressed(finding.fingerprint_id)
    store.complete_scan_run(run_id)

    return results