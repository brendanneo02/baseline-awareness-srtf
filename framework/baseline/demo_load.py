"""Demo: generate fingerprints from a sample scan and persist them."""

import argparse
import tempfile
import os

from framework.fingerprint import zap_parser, nuclei_parser
from framework.baseline.store import BaselineStore


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scanner", required=True, choices=["zap", "nuclei"])
    ap.add_argument("--report", required=True)
    ap.add_argument("--target", required=True)
    args = ap.parse_args()

    if args.scanner == "zap":
        fingerprints = zap_parser.parse(args.report, args.target)
    else:
        fingerprints = nuclei_parser.parse(args.report, args.target)

    # Dedup by id, matching the generator's behaviour.
    unique = {fp.id: fp for fp in fingerprints}
    deduped = list(unique.values())

    # Use a throwaway DB so this demo never touches the real baseline.
    fd, path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)
    try:
        store = BaselineStore(db_path=path)
        inserted = store.add_fingerprints(deduped)
        baseline = store.get_baseline(args.target)

        print(f"Parsed {len(fingerprints)} findings, "
              f"{len(deduped)} unique, {inserted} inserted into baseline.")
        print(f"Baseline now holds {len(baseline)} fingerprint(s) "
              f"for target '{args.target}'.\n")

        # Show the in-scope ones (not 'unknown').
        in_scope = [b for b in baseline
                    if b["vulnerability_class"] != "unknown"]
        print(f"Of those, {len(in_scope)} are in-scope "
              f"(sqli/xss/broken_access_control/auth_weakness):")
        for b in in_scope:
            print(f"  {b['id']}  [{b['vulnerability_class']}]  "
                  f"{b['endpoint']}")

        store.close()
    finally:
        os.unlink(path)


if __name__ == "__main__":
    main()