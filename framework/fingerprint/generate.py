# Command-line driver to generate fingerprints from scanner reports.

import argparse
import json

from . import zap_parser, nuclei_parser


def main():
    ap = argparse.ArgumentParser(description="Generate fingerprints from a scan.")
    ap.add_argument("--scanner", required=True, choices=["zap", "nuclei"])
    ap.add_argument("--report", required=True, help="Path to the scan report.")
    ap.add_argument("--target", required=True, help="Target id, e.g. dvwa.")
    args = ap.parse_args()

    if args.scanner == "zap":
        fingerprints = zap_parser.parse(args.report, args.target)
    else:
        fingerprints = nuclei_parser.parse(args.report, args.target)

    unique = {}
    for fp in fingerprints:
        if fp.id not in unique:
            unique[fp.id] = fp
    deduped = list(unique.values())

    print(f"Generated {len(fingerprints)} fingerprint(s), "
          f"{len(deduped)} unique after deduplication:\n")
    for fp in deduped:
        print(json.dumps(fp.to_dict(), indent=2))
        print("-" * 40)


if __name__ == "__main__":
    main()