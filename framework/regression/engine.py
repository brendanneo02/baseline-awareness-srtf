"""Regression validation engine: classifies a current scan against a baseline."""

from dataclasses import dataclass


# The classification outcomes the engine can produce.
NEW_VULNERABILITY = "new_vulnerability"
SECURITY_REGRESSION = "security_regression"
PERSISTENT_FIX = "persistent_fix"
STILL_OPEN = "still_open"
DISAPPEARED = "disappeared"


@dataclass
class ClassifiedFinding:
    """The result of classifying one fingerprint id against the baseline."""

    fingerprint_id: str
    classification: str
    vulnerability_class: str
    endpoint: str
    details: str = ""


def classify_scan(current_fingerprints, baseline):
    """Compare a current scan against the baseline and classify each finding.

    Args:
        current_fingerprints: list of Fingerprint objects from the current scan.
        baseline: list of dicts from BaselineStore.get_baseline().

    Returns:
        list of ClassifiedFinding, one per fingerprint id considered.
    """
    # Index the baseline by id for fast lookup.
    baseline_by_id = {b["id"]: b for b in baseline}

    # Index the current scan by id (already deduplicated upstream, but be safe).
    current_by_id = {fp.id: fp for fp in current_fingerprints}

    results = []
    seen_ids = set()

    # First pass: walk the current scan. Every id here was detected now.
    for fp_id, fp in current_by_id.items():
        seen_ids.add(fp_id)
        baseline_entry = baseline_by_id.get(fp_id)

        if baseline_entry is None:
            classification = NEW_VULNERABILITY
            details = "Not present in baseline."
        elif baseline_entry["status"] == "remediated":
            classification = SECURITY_REGRESSION
            details = "Previously remediated vulnerability has reappeared."
        else:
            # Baseline status is 'open' (or 'regressed') and it's still here.
            classification = STILL_OPEN
            details = "Known vulnerability still present."

        results.append(ClassifiedFinding(
            fingerprint_id=fp_id,
            classification=classification,
            vulnerability_class=fp.vulnerability_class,
            endpoint=fp.endpoint,
            details=details,
        ))

    # Second pass: walk the baseline for ids NOT seen in the current scan.
    for b_id, b in baseline_by_id.items():
        if b_id in seen_ids:
            continue

        if b["status"] == "remediated":
            classification = PERSISTENT_FIX
            details = "Remediated vulnerability did not reappear."
        else:
            # Baseline status 'open' but not detected this scan.
            classification = DISAPPEARED
            details = "Previously open vulnerability not detected this scan."

        results.append(ClassifiedFinding(
            fingerprint_id=b_id,
            classification=classification,
            vulnerability_class=b["vulnerability_class"],
            endpoint=b["endpoint"],
            details=details,
        ))

    return results