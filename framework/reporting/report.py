# Reporting component that turns classified findings into readable reports.

from datetime import datetime, timezone, timedelta

from framework.regression.engine import (
    NEW_VULNERABILITY, SECURITY_REGRESSION, PERSISTENT_FIX,
    STILL_OPEN, DISAPPEARED,
)

# Order in which classifications are presented, most urgent first.
_ORDER = [
    SECURITY_REGRESSION,
    NEW_VULNERABILITY,
    STILL_OPEN,
    PERSISTENT_FIX,
    DISAPPEARED,
]


# Human-readable labels for each classification.
_LABELS = {
    SECURITY_REGRESSION: "Security Regressions",
    NEW_VULNERABILITY: "New Vulnerabilities",
    STILL_OPEN: "Still Open",
    PERSISTENT_FIX: "Persistent Fixes",
    DISAPPEARED: "Disappeared",
}


def _now_iso():
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S GMT+8")

def summarise(results):
    """Return a dict mapping each classification to its count."""
    counts = {key: 0 for key in _ORDER}
    for finding in results:
        if finding.classification in counts:
            counts[finding.classification] += 1
    return counts


def _group(results):
    """Group findings by classification."""
    grouped = {key: [] for key in _ORDER}
    for finding in results:
        if finding.classification in grouped:
            grouped[finding.classification].append(finding)
    return grouped


def to_text(results, target, scanner=""):
    """Produce a plain-text regression report."""
    counts = summarise(results)
    grouped = _group(results)
    lines = []

    lines.append("=" * 60)
    lines.append("SECURITY REGRESSION REPORT")
    lines.append("=" * 60)
    lines.append(f"Target:    {target}")
    if scanner:
        lines.append(f"Scanner:   {scanner}")
    lines.append(f"Generated: {_now_iso()}")
    lines.append("")

    # Headline: regressions first, because that is the key signal.
    regressions = counts[SECURITY_REGRESSION]
    if regressions > 0:
        lines.append(f"!! {regressions} SECURITY REGRESSION(S) DETECTED !!")
    else:
        lines.append("No security regressions detected.")
    lines.append("")

    # Summary counts.
    lines.append("Summary:")
    for key in _ORDER:
        lines.append(f"  {_LABELS[key]:<22} {counts[key]}")
    lines.append("")

    # Detail per group, skipping empty groups.
    for key in _ORDER:
        findings = grouped[key]
        if not findings:
            continue
        lines.append(f"{_LABELS[key]} ({len(findings)}):")
        for f in findings:
            lines.append(
                f"  - [{f.vulnerability_class}] {f.endpoint}"
            )
            lines.append(f"    id: {f.fingerprint_id}")
            if f.details:
                lines.append(f"    {f.details}")
        lines.append("")

    return "\n".join(lines)


def to_markdown(results, target, scanner=""):
    """Produce a Markdown regression report."""
    counts = summarise(results)
    grouped = _group(results)
    lines = []

    lines.append("# Security Regression Report")
    lines.append("")
    lines.append(f"- **Target:** {target}")
    if scanner:
        lines.append(f"- **Scanner:** {scanner}")
    lines.append(f"- **Generated:** {_now_iso()}")
    lines.append("")

    regressions = counts[SECURITY_REGRESSION]
    if regressions > 0:
        lines.append(
            f"> **{regressions} security regression(s) detected.**"
        )
    else:
        lines.append("> No security regressions detected.")
    lines.append("")

    # Summary table.
    lines.append("## Summary")
    lines.append("")
    lines.append("| Classification | Count |")
    lines.append("| --- | --- |")
    for key in _ORDER:
        lines.append(f"| {_LABELS[key]} | {counts[key]} |")
    lines.append("")

    # Detail per group.
    for key in _ORDER:
        findings = grouped[key]
        if not findings:
            continue
        lines.append(f"## {_LABELS[key]} ({len(findings)})")
        lines.append("")
        for f in findings:
            lines.append(
                f"- **{f.vulnerability_class}** — `{f.endpoint}`  "
            )
            lines.append(f"  id: `{f.fingerprint_id}`  ")
            if f.details:
                lines.append(f"  {f.details}")
        lines.append("")

    return "\n".join(lines)


def write_report(results, target, out_path, fmt="markdown", scanner=""):
    """Write a report to a file. fmt is 'markdown' or 'text'."""
    if fmt == "text":
        content = to_text(results, target, scanner)
    else:
        content = to_markdown(results, target, scanner)
    with open(out_path, "w") as f:
        f.write(content)
    return out_path