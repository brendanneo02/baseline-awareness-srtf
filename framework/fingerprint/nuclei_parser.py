# To parse a Nuclei JSONL report into Fingerprint objects.

import json
import hashlib

from .fingerprint import Fingerprint
from .classification import classify


def _make_id(target: str, vuln_class: str, endpoint: str, marker: str) -> str:
    raw = f"{target}|{vuln_class}|{endpoint}|{marker}"
    digest = hashlib.sha1(raw.encode()).hexdigest()[:8].upper()
    return f"VULN-{target.upper()}-{vuln_class.upper()}-{digest}"


def parse(report_path: str, target: str) -> list[Fingerprint]:
    "Read a Nuclei report (JSONL or a single JSON array) and return Fingerprints."
    fingerprints = []

    with open(report_path) as f:
        content = f.read().strip()

    if not content:
        return fingerprints

    # Handle both formats: a single JSON array, or one object per line (JSONL).
    if content.startswith("["):
        entries = json.loads(content)
    else:
        entries = [json.loads(line) for line in content.splitlines() if line.strip()]

    for entry in entries:
        # Skip anything that isn't a dict (defensive against mixed formats).
        if not isinstance(entry, dict):
            continue

        info = entry.get("info", {})
        name = info.get("name", "")
        vuln_class = classify(name)
        severity = info.get("severity", "low").lower()
        if severity not in ("low", "medium", "high", "critical"):
            severity = "low"

        endpoint = entry.get("matched-at", "") or entry.get("host", "")
        method = entry.get("type", "GET").upper()

        fp = Fingerprint(
            id=_make_id(target, vuln_class, endpoint, info.get("name", "")),
            target=target,
            endpoint=endpoint,
            method=method,
            vulnerability_class=vuln_class,
            severity=severity,
            payload=entry.get("template-id", ""),
            detection_type="response_contains",
            detection_value=info.get("name", ""),
            source_scanner="nuclei",
        )
        fingerprints.append(fp)

    return fingerprints