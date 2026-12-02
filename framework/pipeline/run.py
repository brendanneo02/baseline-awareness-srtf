"""Pipeline runner: the production entry point for a full validation pass.

Runs scan output through the full pipeline against the persistent baseline,
writes a report, and exits non-zero if a security regression is detected so a
CI system can fail the build.
"""

import argparse
import sys
from pathlib import Path

from framework.fingerprint import zap_parser, nuclei_parser
from framework.baseline.store import BaselineStore
from framework.regression.validate import validate
from framework.regression.engine import SECURITY_REGRESSION
from framework.reporting.report import to_text, to_markdown, summarise


# Exit codes the CI pipeline interprets.
EXIT_OK = 0            # no regressions
EXIT_REGRESSION = 1    # one or more security regressions detected
EXIT_ERROR = 2         # the run itself failed


def _parse(scanner, report_path, target):
    if scanner == "zap":
        fps = zap_parser.parse(report_path, target)
    else:
        fps = nuclei_parser.parse(report_path, target)
    # Deduplicate by id before anything downstream.
    return list({fp.id: fp for fp in fps}.values())


def run(scanner, report_path, target, db_path, out_dir,
        fail_on_regression=True, validate_first=False, scenario_label=""):
    """Execute one full validation pass. Returns an exit code."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    fingerprints = _parse(scanner, report_path, target)

    store = BaselineStore(db_path=db_path)
    try:
        baseline = store.get_baseline(target)

        # First ever run for this target: establish the baseline, no comparison.
        if not baseline:
            inserted = store.add_fingerprints(fingerprints)
            print(f"[pipeline] No existing baseline for '{target}'. "
                  f"Established baseline with {inserted} fingerprint(s).")
            # Still write a report for the record.
            results = validate(fingerprints, target, scanner, store, scenario_label=scenario_label)
        else:
            if validate_first:
                results = validate(fingerprints, target, scanner, store, scenario_label=scenario_label)
                store.add_fingerprints(fingerprints)
            else:
                store.add_fingerprints(fingerprints)
                results = validate(fingerprints, target, scanner, store, scenario_label=scenario_label)

        counts = summarise(results)
        regressions = counts.get(SECURITY_REGRESSION, 0)

        # Write both report formats as build artefacts.
        text = to_text(results, target, scanner)
        md = to_markdown(results, target, scanner)
        (out_dir / "regression-report.txt").write_text(text)
        (out_dir / "regression-report.md").write_text(md)

        print(text)
        print(f"\n[pipeline] Reports written to {out_dir}/")

        if regressions > 0 and fail_on_regression:
            print(f"[pipeline] FAIL: {regressions} security regression(s) "
                  f"detected.")
            return EXIT_REGRESSION

        print("[pipeline] PASS: no security regressions.")
        return EXIT_OK

    finally:
        store.close()


def main():
    ap = argparse.ArgumentParser(description="Run the full validation pipeline.")
    ap.add_argument("--scanner", required=True, choices=["zap", "nuclei"])
    ap.add_argument("--report", required=True, help="Path to the scan report.")
    ap.add_argument("--target", required=True, help="Target id, e.g. dvwa.")
    ap.add_argument("--db", default="framework/baseline/baseline.sqlite3",
                    help="Path to the persistent baseline database.")
    ap.add_argument("--out", default="results/latest",
                    help="Directory for report artefacts.")
    ap.add_argument("--no-fail-on-regression", action="store_true",
                    help="Report regressions but do not exit non-zero.")
    ap.add_argument("--validate-first", action="store_true",
                    help="Validate before adding new fingerprints to baseline.")
    ap.add_argument("--scenario", default="",
                    help="Scenario label stored on the run, e.g. sqli:regression.")
    args = ap.parse_args()

    try:
        code = run(
            scanner=args.scanner,
            report_path=args.report,
            target=args.target,
            db_path=args.db,
            out_dir=args.out,
            fail_on_regression=not args.no_fail_on_regression,
            validate_first=args.validate_first,
            scenario_label=args.scenario,
        )
        sys.exit(code)
    except Exception as exc:
        print(f"[pipeline] ERROR: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERROR)


if __name__ == "__main__":
    main()