#!/usr/bin/env bash
# Run one experiment scan at a given DVWA security level, feed it through the
# framework, and record the outcome. The baseline database persists across
# runs so regressions can be detected.
#
# Usage: ./run_scenario.sh <label> <security_level> <template> [scenario_label]
#   label           a name for this run, e.g. "s1-baseline"
#   security_level  low | impossible
#   template        path to the Nuclei template (or templates folder)
#   scenario_label  category:type, e.g. sqli:regression (stored on the run)

set -e

LABEL="${1:?need a label}"
SECURITY="${2:?need a security level (low|impossible)}"
TEMPLATE="${3:-scratch/stage4/templates/dvwa-sqli.yaml}"
SCENARIO="${4:-}"

DB="${EXPERIMENT_DB:-results/experiments/experiment.sqlite3}"
SCAN_OUT="results/experiments/${LABEL}-scan.jsonl"
REPORT_DIR="results/experiments/${LABEL}"

echo "=============================================="
echo "Scenario: ${LABEL}  (security=${SECURITY}, scenario=${SCENARIO})"
echo "=============================================="

echo "[1] Authenticating at security=${SECURITY}..."
COOKIE=$(python -m framework.scanner.dvwa_auth "${SECURITY}")

echo "[2] Scanning with template ${TEMPLATE}..."
nuclei -t "${TEMPLATE}" -u http://localhost:8080 \
  -H "Cookie: ${COOKIE}" -jsonl -o "${SCAN_OUT}" -silent || true

FOUND=$(wc -l < "${SCAN_OUT}" 2>/dev/null | tr -d ' ' || echo 0)
echo "[3] Scan found ${FOUND} finding(s)."

echo "[4] Running framework validation..."
python -m framework.pipeline.run \
  --scanner nuclei \
  --report "${SCAN_OUT}" \
  --target dvwa \
  --db "${DB}" \
  --out "${REPORT_DIR}" \
  --scenario "${SCENARIO}" \
  --no-fail-on-regression || true

echo "[5] Scenario ${LABEL} complete. Report in ${REPORT_DIR}/"
echo ""
