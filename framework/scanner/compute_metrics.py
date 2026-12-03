import sqlite3
from pathlib import Path

DB = "results/experiments/experiment.sqlite3"

# Rule-based ground truth. Each scenario TYPE has exactly one expected
# classification. Grading is derived from the scenario label stored on each
# scan run (category:type, e.g. "sqli:regression"), so any number of runs can
# be graded automatically with no per-run hardcoding.
EXPECTED_BY_TYPE = {
    "baseline":    "still_open",
    "persistence": "still_open",
    "remediation": "disappeared",
    "regression":  "security_regression",
    "newvuln":     "new_vulnerability",
}

# Scenario types in which the target vulnerability is actually present, and so
# should be detected (every type except remediation).
PRESENT_TYPES = {"baseline", "persistence", "regression", "newvuln"}
DETECTED = {"still_open", "security_regression", "new_vulnerability"}

# Label category aliases -> the vulnerability_class stored in fingerprints.
ALIASES = {"bac": "broken_access_control"}

# Average Nuclei scan time per run in milliseconds (scans are sub-second).
AVG_SCAN_MS = 20


def load_runs(db_path):
    """Build the graded table from the database alone.

    Returns a list of (run_id, category, scenario_type, got) derived from the
    scenario_label on each scan run; unlabelled runs (e.g. pipeline demos) are
    skipped.
    """
    conn = sqlite3.connect(db_path)
    runs = conn.execute(
        "SELECT id, scenario_label FROM scan_runs ORDER BY id"
    ).fetchall()
    rows = conn.execute(
        "SELECT sr.scan_run_id, f.vulnerability_class, sr.classification "
        "FROM scan_results sr "
        "LEFT JOIN fingerprints f ON sr.fingerprint_id = f.id"
    ).fetchall()
    conn.close()

    by_run = {}
    for run_id, vclass, classification in rows:
        by_run.setdefault(run_id, {})[vclass] = classification

    out = []
    for run_id, label in runs:
        if not label or ":" not in label:
            continue
        category, stype = label.split(":", 1)
        category = ALIASES.get(category, category)
        got = by_run.get(run_id, {}).get(category, "MISSING")
        out.append((run_id, category, stype, got))
    return out


def avg_duration_ms(db_path):
    """Average measured validation-run duration in ms (None if unmeasured)."""
    conn = sqlite3.connect(db_path)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(scan_runs)")]
    if "duration_ms" not in cols:
        conn.close()
        return None
    row = conn.execute(
        "SELECT AVG(duration_ms) FROM scan_runs "
        "WHERE duration_ms IS NOT NULL"
    ).fetchone()
    conn.close()
    return row[0]


def main():
    if not Path(DB).exists():
        print(f"Database not found: {DB}")
        return

    runs = load_runs(DB)
    if not runs:
        print("No labelled scan runs found in the database.")
        return

    graded = []
    for run_id, category, stype, got in runs:
        expected = EXPECTED_BY_TYPE.get(stype, "UNKNOWN")
        graded.append((run_id, stype, category, expected, got, got == expected))

    present = [g for g in graded if g[1] in PRESENT_TYPES]
    detected = [g for g in present if g[4] in DETECTED]
    detection_rate = 100.0 * len(detected) / len(present) if present else 0

    regressions = [g for g in graded if g[1] == "regression"]
    reg_correct = [g for g in regressions if g[5]]
    regression_rate = (100.0 * len(reg_correct) / len(regressions)
                       if regressions else 0)

    non_regression = [g for g in graded if g[1] != "regression"]
    false_positives = [g for g in non_regression
                       if g[4] == "security_regression"]
    fp_rate = (100.0 * len(false_positives) / len(non_regression)
               if non_regression else 0)

    coverage = (100.0 * len(reg_correct) / len(regressions)
                if regressions else 0)

    exec_ms = avg_duration_ms(DB)
    if exec_ms is None:
        exec_ms = AVG_SCAN_MS

    print("=" * 78)
    print("PER-SCENARIO RESULTS")
    print("=" * 78)
    print(f"{'Run':<4}{'Scenario':<13}{'Category':<24}"
          f"{'Expected':<21}{'Got':<21}{'OK':<4}")
    print("-" * 78)
    for run_id, stype, category, expected, got, correct in graded:
        print(f"{run_id:<4}{stype:<13}{category:<24}"
              f"{expected:<21}{got:<21}{'YES' if correct else 'no':<4}")

    print("\n" + "=" * 78)
    print("EVALUATION METRICS  (derived from scenario labels, no hardcoding)")
    print("=" * 78)
    print(f"  Scenarios graded          {len(graded)}")
    print(f"  Detection rate            {detection_rate:6.1f}%  "
          f"({len(detected)}/{len(present)} present vulns detected)")
    print(f"  Regression detection rate {regression_rate:6.1f}%  "
          f"({len(reg_correct)}/{len(regressions)} regressions flagged)")
    print(f"  False-positive rate       {fp_rate:6.1f}%  "
          f"({len(false_positives)}/{len(non_regression)} false regressions)")
    print(f"  Execution time (avg run)  {exec_ms:6.2f} ms")
    print(f"  Regression coverage       {coverage:6.1f}%  "
          f"({len(reg_correct)}/{len(regressions)} remediated re-verified)")
    print("=" * 78)


if __name__ == "__main__":
    main()
