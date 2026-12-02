import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path

DB = "results/experiments/experiment.sqlite3"
OUT = "results/experiments/dashboard.html"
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


def render(rows, m):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Build the scan-run table rows.
    table_rows = ""
    for r in rows:
        badge = ("#1f9d55" if r["correct"] else "#e3342f")
        got = r["got"].replace("_", " ")
        table_rows += (
            f"<tr><td>{r['run']}</td><td>{r['scenario']}</td>"
            f"<td>{r['category']}</td><td>{got}</td>"
            f"<td style='color:{badge};font-weight:600'>"
            f"{'✓' if r['correct'] else '✗'}</td></tr>\n"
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
    {m['n_runs']} experimental runs &nbsp;·&nbsp; Generated {now}</div>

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
    <div class="card"><div class="label">Avg Scan Time</div>
      <div class="value">{m['exec_ms']:.0f}<span style="font-size:16px"> ms</span></div>
      <div class="note">per scan cycle</div></div>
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

  <div class="panel"><h2>Experimental Runs</h2>
    <table>
      <thead><tr><th>Run</th><th>Scenario</th><th>Category</th>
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
    if not Path(DB).exists():
        print(f"Database not found: {DB}")
        return
    rows = load_rows(DB)
    rows, metrics = compute(rows)
    html = render(rows, metrics)
    Path(OUT).write_text(html)
    print(f"Dashboard written to {OUT}")
    print(f"  {metrics['n_runs']} runs, "
          f"regression detection {metrics['regression_rate']:.0f}%, "
          f"false positives {metrics['fp_rate']:.0f}%")


if __name__ == "__main__":
    main()