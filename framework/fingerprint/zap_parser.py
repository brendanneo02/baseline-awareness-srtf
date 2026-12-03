# To parse an OWASP ZAP JSON report into Fingerprint objects.

import json
import hashlib

from .fingerprint import Fingerprint
from .classification import classify


# ZAP riskcode: 0=informational, 1=low, 2=medium, 3=high
_RISK_TO_SEVERITY = {"0": "low", "1": "low", "2": "medium", "3": "high"}


def _make_id(target: str, vuln_class: str, endpoint: str) -> str:
    "Build a stable fingerprint id from its distinguishing parts."
    raw = f"{target}|{vuln_class}|{endpoint}"
    digest = hashlib.sha1(raw.encode()).hexdigest()[:8].upper()
    return f"VULN-{target.upper()}-{vuln_class.upper()}-{digest}"


def parse(report_path: str, target: str) -> list[Fingerprint]:
    """Read a ZAP JSON report and return a list of Fingerprints."""
    with open(report_path) as f:
        data = json.load(f)

    fingerprints = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            name = alert.get("alert", "") or alert.get("name", "")
            vuln_class = classify(name)
            severity = _RISK_TO_SEVERITY.get(
                str(alert.get("riskcode", "0")), "low"
            )

            # Each alert may have many instances; take the first for the
            # endpoint and method, which is enough to re-detect it.
            instances = alert.get("instances", [])
            if instances:
                uri = instances[0].get("uri", "")
                method = instances[0].get("method", "GET")
                evidence = instances[0].get("evidence", "") or name
            else:
                uri, method, evidence = "", "GET", name

            fp = Fingerprint(
                id=_make_id(target, vuln_class, uri, evidence),
                target=target,
                endpoint=uri,
                method=method,
                vulnerability_class=vuln_class,
                severity=severity,
                payload=alert.get("otherinfo", "") or "",
                detection_type="response_contains",
                detection_value=evidence,
                source_scanner="zap",
            )
            fingerprints.append(fp)

    return fingerprints