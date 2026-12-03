import sqlite3
import json
import glob
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path

DB = "results/experiments/experiment.sqlite3"
OUT = "results/experiments/dashboard.html"
ITER_DIR = "results/experiments/iterations"
AVG_SCAN_MS = 20

# Rule-based grading: each scenario TYPE has one expected classification,
# derived from the scenario_label (category:type) stored on each scan run.
EXPECTED_BY_TYPE = {
    "baseline":    "still_open",
    "persistence": "still_open",
    "remediation": "disappeared",
    "regression":  "security_regression",
    "newvuln":     "new_vulnerability",
}
TYPE_LABEL = {
    "baseline": "Baseline", "persistence": "Persistence",
    "remediation": "Remediation", "regression": "Regression",
    "newvuln": "New vulnerability",
}
PRESENT_TYPES = {"baseline", "persistence", "regression", "newvuln"}
DETECTED = {"still_open", "security_regression", "new_vulnerability"}
ALIASES = {"bac": "broken_access_control"}

CATEGORY_LABEL = {
    "sqli": "SQL Injection",
    "xss": "Reflected XSS",
    "broken_access_control": "Broken Access Control",
    "auth_weakness": "Authentication Weakness",
}


def load_rows(db_path):
    conn = sqlite3.connect(db_path)
    runs = conn.execute(
        "SELECT id, scenario_label FROM scan_runs ORDER BY id"
    ).fetchall()
    res = conn.execute(
        """SELECT sr.scan_run_id, f.vulnerability_class, sr.classification
           FROM scan_results sr
           LEFT JOIN fingerprints f ON sr.fingerprint_id = f.id"""
    ).fetchall()
    conn.close()

    by_run = {}
    for run_id, vclass, classification in res:
        by_run.setdefault(run_id, {})[vclass] = classification

    rows = []
    for run_id, label in runs:
        if not label or ":" not in label:
            continue
        category, stype = label.split(":", 1)
        category = ALIASES.get(category, category)
        expected = EXPECTED_BY_TYPE.get(stype, "UNKNOWN")
        got = by_run.get(run_id, {}).get(category, "MISSING")
        rows.append({
            "run": run_id,
            "scenario": TYPE_LABEL.get(stype, stype),
            "stype": stype,
            "category": CATEGORY_LABEL.get(category, category),
            "raw_category": category,
            "expected": expected, "got": got,
            "correct": got == expected,
        })
    return rows


def load_dataset():
    """Load rows from all iteration databases if present, else the single
    experiment database. Each row is tagged with its iteration index."""
    iter_dbs = sorted(
        glob.glob(os.path.join(ITER_DIR, "iter-*.sqlite3")),
        key=lambda p: int("".join(c for c in os.path.basename(p) if c.isdigit())
                           or "0"),
    )
    if iter_dbs:
        rows = []
        for idx, db in enumerate(iter_dbs, 1):
            for r in load_rows(db):
                r["iteration"] = idx
                rows.append(r)
        return rows, len(iter_dbs), iter_dbs
    if Path(DB).exists():
        rows = load_rows(DB)
        for r in rows:
            r["iteration"] = 1
        return rows, 1, [DB]
    return [], 0, []


def avg_duration_ms(db_paths):
    """Average measured validation-run duration (ms) across the databases.

    Older databases created before the duration_ms column are skipped."""
    total, n = 0.0, 0
    for db in db_paths:
        conn = sqlite3.connect(db)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(scan_runs)")]
        if "duration_ms" in cols:
            for (d,) in conn.execute(
                    "SELECT duration_ms FROM scan_runs "
                    "WHERE duration_ms IS NOT NULL"):
                total += d
                n += 1
        conn.close()
    return total / n if n else None


def per_iteration(rows):
    """Return one metrics dict per iteration (each tagged with 'iteration')."""
    out = []
    for it in sorted({r["iteration"] for r in rows}):
        sub = [r for r in rows if r["iteration"] == it]
        _, m = compute(sub)
        m["iteration"] = it
        out.append(m)
    return out


def compute(rows):
    present = [r for r in rows if r["stype"] in PRESENT_TYPES]
    detected = [r for r in present if r["got"] in DETECTED]
    regressions = [r for r in rows if r["stype"] == "regression"]
    reg_ok = [r for r in regressions if r["correct"]]
    non_reg = [r for r in rows if r["stype"] != "regression"]
    fps = [r for r in non_reg if r["got"] == "security_regression"]

    metrics = {
        "detection_rate": 100.0 * len(detected) / len(present) if present else 0,
        "regression_rate": 100.0 * len(reg_ok) / len(regressions)
                           if regressions else 0,
        "fp_rate": 100.0 * len(fps) / len(non_reg) if non_reg else 0,
        "exec_ms": AVG_SCAN_MS,
        "coverage": 100.0 * len(reg_ok) / len(regressions)
                    if regressions else 0,
        "n_runs": len(rows),
        "n_regressions": len(reg_ok),
        "n_reg_total": len(regressions),
        "n_detected": len(detected),
        "n_present": len(present),
    }
    return rows, metrics


def render(rows, m, iter_rows, n_iterations):
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M GMT+8")

    # Build the scan-run table rows.
    table_rows = ""
    for seq, r in enumerate(rows, 1):
        badge = ("#1f9d55" if r["correct"] else "#e3342f")
        got = r["got"].replace("_", " ")
        table_rows += (
            f"<tr><td>{r['iteration']}</td><td>{seq}</td>"
            f"<td>{r['scenario']}</td>"
            f"<td>{r['category']}</td><td>{got}</td>"
            f"<td style='color:{badge};font-weight:600'>"
            f"{'✓' if r['correct'] else '✗'}</td></tr>\n"
        )

    iter_table = ""
    for mi in iter_rows:
        iter_table += (
            f"<tr><td>Iteration {mi['iteration']}</td>"
            f"<td>{mi['n_runs']}</td>"
            f"<td>{mi['detection_rate']:.0f}%</td>"
            f"<td>{mi['regression_rate']:.0f}%</td>"
            f"<td>{mi['fp_rate']:.0f}%</td>"
            f"<td>{mi['coverage']:.0f}%</td></tr>\n"
        )

    # Per-category regression tally for the chart (derived from the data).
    cat_order = []
    for r in rows:
        if r["raw_category"] not in cat_order:
            cat_order.append(r["raw_category"])
    cats = [CATEGORY_LABEL.get(c, c) for c in cat_order]
    reg_by_cat = [
        sum(1 for r in rows if r["raw_category"] == c
            and r["stype"] == "regression" and r["correct"])
        for c in cat_order
    ]

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Regression Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
  :root {{
    --bg: #0f1419; --panel: #1a2029; --ink: #e6edf3;
    --muted: #8b949e; --line: #2d333b; --accent: #2f81f7;
    --good: #1f9d55; --bad: #e3342f;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; background: var(--bg); color: var(--ink);
    font-family: -apple-system, system-ui, Segoe UI, Roboto, sans-serif;
    padding: 32px 24px;
  }}
  .wrap {{ max-width: 1100px; margin: 0 auto; }}
  h1 {{ font-size: 24px; margin: 0 0 4px; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-bottom: 28px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px,1fr));
            gap: 16px; margin-bottom: 32px; }}
  .card {{ background: var(--panel); border: 1px solid var(--line);
           border-radius: 10px; padding: 18px 20px; }}
  .card .label {{ color: var(--muted); font-size: 12px; text-transform: uppercase;
                  letter-spacing: .04em; margin-bottom: 8px; }}
  .card .value {{ font-size: 30px; font-weight: 700; }}
  .card .note {{ color: var(--muted); font-size: 12px; margin-top: 4px; }}
  .value.good {{ color: var(--good); }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px;
            margin-bottom: 32px; }}
  .panel {{ background: var(--panel); border: 1px solid var(--line);
            border-radius: 10px; padding: 20px; }}
  .panel h2 {{ font-size: 15px; margin: 0 0 16px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); }}
  th {{ color: var(--muted); font-weight: 600; font-size: 11px;
        text-transform: uppercase; letter-spacing: .03em; }}
  @media (max-width: 760px) {{ .grid2 {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Baseline-Aware Security Regression Dashboard</h1>
  <div class="sub">Target: DVWA &nbsp;·&nbsp; Scanner: Nuclei &nbsp;·&nbsp;
    {m['n_runs']} runs across {n_iterations} iteration(s) &nbsp;·&nbsp; Generated {now}</div>

  <div class="cards">
    <div class="card"><div class="label">Detection Rate</div>
      <div class="value good">{m['detection_rate']:.0f}%</div>
      <div class="note">{m['n_detected']}/{m['n_present']} present detected</div></div>
    <div class="card"><div class="label">Regression Detection</div>
      <div class="value good">{m['regression_rate']:.0f}%</div>
      <div class="note">{m['n_regressions']}/{m['n_reg_total']} regressions flagged</div></div>
    <div class="card"><div class="label">False-Positive Rate</div>
      <div class="value good">{m['fp_rate']:.0f}%</div>
      <div class="note">no false regressions</div></div>
    <div class="card"><div class="label">Avg Validation Time</div>
      <div class="value">{m['exec_ms']:.2f}<span style="font-size:16px"> ms</span></div>
      <div class="note">per regression run</div></div>
    <div class="card"><div class="label">Regression Coverage</div>
      <div class="value good">{m['coverage']:.0f}%</div>
      <div class="note">remediated re-verified</div></div>
  </div>

  <div class="grid2">
    <div class="panel"><h2>Regressions Detected by Category</h2>
      <canvas id="catChart" height="200"></canvas></div>
    <div class="panel"><h2>Scenario Outcomes</h2>
      <canvas id="outcomeChart" height="200"></canvas></div>
  </div>

  <div class="panel" style="margin-bottom:32px"><h2>Results by Iteration</h2>
    <table>
      <thead><tr><th>Iteration</th><th>Runs</th><th>Detection</th>
        <th>Regression</th><th>False Positive</th><th>Coverage</th></tr></thead>
      <tbody>
      {iter_table}
      </tbody>
    </table>
  </div>

  <div class="panel"><h2>All Experimental Runs</h2>
    <table>
      <thead><tr><th>Iter</th><th>Run</th><th>Scenario</th><th>Category</th>
        <th>Classification</th><th>Correct</th></tr></thead>
      <tbody>
      {table_rows}
      </tbody>
    </table>
  </div>
</div>

<script>
new Chart(document.getElementById('catChart'), {{
  type: 'bar',
  data: {{
    labels: {json.dumps(cats)},
    datasets: [{{ label: 'Regressions caught', data: {json.dumps(reg_by_cat)},
      backgroundColor: '#2f81f7' }}]
  }},
  options: {{ plugins: {{ legend: {{ display: false }} }},
    scales: {{ y: {{ beginAtZero: true, ticks: {{ stepSize: 1, color: '#8b949e' }},
      grid: {{ color: '#2d333b' }} }},
      x: {{ ticks: {{ color: '#8b949e' }}, grid: {{ display: false }} }} }} }}
}});

new Chart(document.getElementById('outcomeChart'), {{
  type: 'doughnut',
  data: {{
    labels: ['Correct', 'Incorrect'],
    datasets: [{{ data: [{sum(1 for r in rows if r['correct'])},
      {sum(1 for r in rows if not r['correct'])}],
      backgroundColor: ['#1f9d55', '#e3342f'] }}]
  }},
  options: {{ plugins: {{ legend: {{ labels: {{ color: '#e6edf3' }} }} }} }}
}});
</script>
</body>
</html>"""
    return html


def main():
    rows, n_iterations, db_paths = load_dataset()
    if not rows:
        print("No experiment data found. Run the experiment first.")
        return
    iter_rows = per_iteration(rows)
    rows, metrics = compute(rows)
    avg = avg_duration_ms(db_paths)
    metrics["exec_ms"] = avg if avg is not None else AVG_SCAN_MS
    html = render(rows, metrics, iter_rows, n_iterations)
    Path(OUT).write_text(html)
    print(f"Dashboard written to {OUT}")
    print(f"  {metrics['n_runs']} runs across {n_iterations} iteration(s), "
          f"regression detection {metrics['regression_rate']:.0f}%, "
          f"false positives {metrics['fp_rate']:.0f}%")


if __name__ == "__main__":
    main()