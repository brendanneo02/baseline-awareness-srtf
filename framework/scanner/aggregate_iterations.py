"""Aggregate reliability metrics across independent experiment iterations.

Reads every results/experiments/iterations/iter-*.sqlite3 database, grades each
with the same rule-based logic as compute_metrics, and reports per-iteration and
overall results plus a consistency check.
"""

import glob
import os

from framework.scanner.compute_metrics import (
    load_runs, EXPECTED_BY_TYPE, PRESENT_TYPES, DETECTED, AVG_SCAN_MS,
)

ITER_DIR = "results/experiments/iterations"


def grade(db_path):
    graded = []
    for run_id, category, stype, got in load_runs(db_path):
        expected = EXPECTED_BY_TYPE.get(stype, "UNKNOWN")
        graded.append((stype, got, got == expected))
    present = [g for g in graded if g[0] in PRESENT_TYPES]
    detected = [g for g in present if g[1] in DETECTED]
    regs = [g for g in graded if g[0] == "regression"]
    reg_ok = [g for g in regs if g[2]]
    nonreg = [g for g in graded if g[0] != "regression"]
    fps = [g for g in nonreg if g[1] == "security_regression"]
    return {
        "runs": len(graded),
        "correct": sum(1 for g in graded if g[2]),
        "detection": 100.0 * len(detected) / len(present) if present else 0,
        "regression": 100.0 * len(reg_ok) / len(regs) if regs else 0,
        "fp": 100.0 * len(fps) / len(nonreg) if nonreg else 0,
        "coverage": 100.0 * len(reg_ok) / len(regs) if regs else 0,
    }


def main():
    dbs = sorted(glob.glob(os.path.join(ITER_DIR, "iter-*.sqlite3")))
    if not dbs:
        print(f"No iteration databases found in {ITER_DIR}/")
        return

    print("=" * 78)
    print(f"RELIABILITY ACROSS {len(dbs)} INDEPENDENT ITERATIONS")
    print("=" * 78)
    total_runs = total_correct = 0
    signatures = set()
    for db in dbs:
        m = grade(db)
        total_runs += m["runs"]
        total_correct += m["correct"]
        signatures.add((round(m["detection"]), round(m["regression"]),
                        round(m["fp"]), round(m["coverage"])))
        print(f"{os.path.basename(db):<24} "
              f"runs={m['runs']:<3} correct={m['correct']}/{m['runs']:<3}  "
              f"det={m['detection']:.0f}%  reg={m['regression']:.0f}%  "
              f"fp={m['fp']:.0f}%  cov={m['coverage']:.0f}%")
    print("-" * 78)
    print(f"Total experimental runs: {total_runs}   "
          f"Correct: {total_correct}/{total_runs}")
    print(f"Avg scan time: {AVG_SCAN_MS} ms")
    print(f"Identical metrics across all iterations: "
          f"{'YES' if len(signatures) == 1 else 'NO'}")
    print("=" * 78)


if __name__ == "__main__":
    main()
