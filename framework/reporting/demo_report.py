"""Running the full pipeline and print a regression report."""

import argparse
import tempfile
import os

from framework.fingerprint import zap_parser, nuclei_parser
from framework.baseline.store import BaselineStore
from framework.regression.validate import validate
from framework.reporting.report import to_text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scanner", required=True, choices=["zap", "nuclei"])
    ap.add_argument("--report", required=True)
    ap.add_argument("--target", required=True)
    args = ap.parse_args()

    # Parse the scan into fingerprints.
    if args.scanner == "zap":
        fingerprints = zap_parser.parse(args.report, args.target)
    else:
        fingerprints = nuclei_parser.parse(args.report, args.target)
    deduped = list({fp.id: fp for fp in fingerprints}.values())

    # Use a throwaway DB so the demo is self-contained.
    fd, path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)
    try:
        store = BaselineStore(db_path=path)

        # --- First run: establish the baseline. ---
        store.add_fingerprints(deduped)
        print(">>> Baseline established with", len(deduped), "fingerprints.\n")

        # Simulate remediating the first in-scope finding.
        in_scope = [fp for fp in deduped
                    if fp.vulnerability_class != "unknown"]
        if in_scope:
            store.mark_remediated(in_scope[0].id)
            print(">>> Marked as remediated:", in_scope[0].id, "\n")

        # --- Second run: the same scan, so the 'remediated' one reappears. ---
        results = validate(deduped, args.target, args.scanner, store)

        # Produce the report.
        print(to_text(results, args.target, args.scanner))

        store.close()
    finally:
        os.unlink(path)


if __name__ == "__main__":
    main()