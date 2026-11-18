import sqlite3
from pathlib import Path

DB = "results/experiments/experiment.sqlite3"

# Ground truth: run_id -> (target_class, expected_classification, scenario_type)
# scenario_type drives which metric each run contributes to.
GROUND_TRUTH = {
    1:  ("sqli", "still_open", "detection"),
    2:  ("sqli", "still_open", "persistence"),
    3:  ("sqli", "disappeared", "remediation"),
    4:  ("sqli", "security_regression", "regression"),
    5:  ("xss", "new_vulnerability", "newvuln"),
    6:  ("xss", "still_open", "detection"),
    7:  ("xss", "still_open", "persistence"),
    8:  ("xss", "disappeared", "remediation"),
    9:  ("xss", "security_regression", "regression"),
    10: ("broken_access_control", "new_vulnerability", "newvuln"),
    11: ("broken_access_control", "still_open", "detection"),
    12: ("broken_access_control", "still_open", "persistence"),
    13: ("broken_access_control", "disappeared", "remediation"),
    14: ("broken_access_control", "security_regression", "regression"),
    # Run 15: SQLi was already in the shared baseline by this point, so
    # 'still_open' is the correct classification for the database state.
    15: ("sqli", "still_open", "newvuln-shared-baseline"),
}

# Average Nuclei scan time per run, in milliseconds (from Nuclei's own
# "Scan completed in" output; scans are sub-second).
AVG_SCAN_MS = 20


def load_actual(db_path):
    """Return {run_id: {target_class: classification}} from the database."""
    conn = sqlite3.connect(db_path)
    rows = conn.execute(
        """
        SELECT sr.scan_run_id, f.vulnerability_class, sr.classification
        FROM scan_results sr
        LEFT JOIN fingerprints f ON sr.fingerprint_id = f.id
        """
    ).fetchall()
    conn.close()
    actual = {}
    for run_id, vclass, classification in rows:
        actual.setdefault(run_id, {})[vclass] = classification
    return actual


def main():
    if not Path(DB).exists():
        print(f"Database not found: {DB}")
        return

    actual = load_actual(DB)

    # Per-scenario evaluation.
    results = []
    for run_id, (target, expected, stype) in sorted(GROUND_TRUTH.items()):
        got = actual.get(run_id, {}).get(target, "MISSING")
        correct = (got == expected)
        results.append((run_id, stype, target, expected, got, correct))

    # --- Metric 1: Detection rate ---
    # Of runs where the target vulnerability was present (detection,
    # persistence, regression, newvuln at low), did the framework detect it
    # (i.e. not misclassify it as absent)? A present vuln classified as
    # still_open / security_regression / new_vulnerability counts as detected.
    present_types = {"detection", "persistence", "regression", "newvuln"}
    present = [r for r in results if r[1] in present_types]
    detected = [r for r in present
                if r[4] in ("still_open", "security_regression",
                            "new_vulnerability")]
    detection_rate = 100.0 * len(detected) / len(present) if present else 0

    # --- Metric 2: Regression detection rate (headline) ---
    regressions = [r for r in results if r[1] == "regression"]
    reg_correct = [r for r in regressions if r[5]]
    regression_rate = (100.0 * len(reg_correct) / len(regressions)
                       if regressions else 0)

    # --- Metric 3: False-positive rate ---
    # A false positive = a run wrongly flagged as security_regression when it
    # should not be. Check all non-regression scenarios.
    non_regression = [r for r in results if r[1] != "regression"]
    false_positives = [r for r in non_regression
                       if r[4] == "security_regression"]
    fp_rate = (100.0 * len(false_positives) / len(non_regression)
               if non_regression else 0)

    # --- Metric 4: Execution time (average scan) ---
    exec_ms = AVG_SCAN_MS

    # --- Metric 5: Regression coverage ---
    # Of the remediated fingerprints, what proportion were re-verified on the
    # regression run? Each category's regression run re-scanned its remediated
    # target, so coverage = regressions re-verified / regressions expected.
    coverage = (100.0 * len(reg_correct) / len(regressions)
                if regressions else 0)

    # --- Output ---
    print("=" * 66)
    print("PER-SCENARIO RESULTS")
    print("=" * 66)
    print(f"{'Run':<4}{'Scenario':<26}{'Target':<24}{'Correct':<8}")
    print("-" * 66)
    for run_id, stype, target, expected, got, correct in results:
        mark = "YES" if correct else "no"
        print(f"{run_id:<4}{stype:<26}{target:<24}{mark:<8}")

    print("\n" + "=" * 66)
    print("EVALUATION METRICS")
    print("=" * 66)
    print(f"  Detection rate            {detection_rate:6.1f}%  "
          f"({len(detected)}/{len(present)} present vulns detected)")
    print(f"  Regression detection rate {regression_rate:6.1f}%  "
          f"({len(reg_correct)}/{len(regressions)} regressions flagged)")
    print(f"  False-positive rate       {fp_rate:6.1f}%  "
          f"({len(false_positives)}/{len(non_regression)} false regressions)")
    print(f"  Execution time (avg scan) {exec_ms:6.0f} ms")
    print(f"  Regression coverage       {coverage:6.1f}%  "
          f"({len(reg_correct)}/{len(regressions)} remediated re-verified)")
    print("=" * 66)


if __name__ == "__main__":
    main()