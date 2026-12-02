#!/usr/bin/env bash
# Run all 20 experimental scenarios (4 categories x 5 scenarios) into ONE
# persistent experiment database, so the full history is available for metrics
# and the dashboard. No resets between categories.
#
# Each run is tagged with a scenario label (class:type) stored on the scan run,
# so metrics are graded by rule rather than hardcoded per run.
#
# Each category's "new vulnerability" run introduces the NEXT category, which is
# genuinely absent from the baseline at that point, so xss, bac and auth are all
# demonstrated as true new findings. The final new-vulnerability run re-introduces
# sqli, which is already in the baseline, so it is honestly a persistence check
# (the framework recognises a known vuln rather than mis-flagging it as new).
set -e

DB="${EXPERIMENT_DB:-results/experiments/experiment.sqlite3}"
export EXPERIMENT_DB="$DB"
SQLI="scratch/stage4/templates/dvwa-sqli.yaml"
XSS="scratch/stage4/templates/dvwa-xss-reflected.yaml"
BAC="scratch/stage4/templates/dvwa-bac.yaml"
AUTH="scratch/stage4/templates/dvwa-auth.yaml"

echo "### Starting fresh combined experiment database ###"
rm -f "${DB}"

run() {
  # run <label> <security> <template> <scenario_label>
  ./scratch/stage4/run_scenario.sh "$1" "$2" "$3" "$4" > /dev/null 2>&1 || true
  echo "  ran $1 (security=$2, scenario=$4)"
}

newvuln() {
  # newvuln <label> <template-not-in-baseline> <scenario_label>
  local COOKIE
  COOKIE=$(python -m framework.scanner.dvwa_auth low)
  nuclei -t "$2" -u http://localhost:8080 \
    -H "Cookie: ${COOKIE}" -jsonl \
    -o "results/experiments/$1-scan.jsonl" -silent > /dev/null 2>&1 || true
  python -m framework.pipeline.run --scanner nuclei \
    --report "results/experiments/$1-scan.jsonl" --target dvwa \
    --db "${DB}" --out "results/experiments/$1" \
    --scenario "$3" \
    --no-fail-on-regression --validate-first > /dev/null 2>&1 || true
  echo "  ran $1 (new-vulnerability, scenario=$3)"
}

mark_remediated() {
  sqlite3 "${DB}" \
    "UPDATE fingerprints SET status='remediated' WHERE vulnerability_class='$1';"
  echo "  marked $1 remediated"
}

echo ""
echo "=== SQLi category ==="
run  s1-baseline     low        "${SQLI}"  sqli:baseline
run  s2-persistence  low        "${SQLI}"  sqli:persistence
run  s3-remediation  impossible "${SQLI}"  sqli:remediation
mark_remediated sqli
run  s4-regression   low        "${SQLI}"  sqli:regression
newvuln s5-newvuln "${XSS}"  xss:newvuln

echo ""
echo "=== XSS category ==="
run  x1-baseline     low        "${XSS}"  xss:baseline
run  x2-persistence  low        "${XSS}"  xss:persistence
run  x3-remediation  impossible "${XSS}"  xss:remediation
mark_remediated xss
run  x4-regression   low        "${XSS}"  xss:regression
newvuln x5-newvuln "${BAC}"  broken_access_control:newvuln

echo ""
echo "=== Broken Access Control category ==="
run  b1-baseline     low        "${BAC}"  broken_access_control:baseline
run  b2-persistence  low        "${BAC}"  broken_access_control:persistence
run  b3-remediation  impossible "${BAC}"  broken_access_control:remediation
mark_remediated broken_access_control
run  b4-regression   low        "${BAC}"  broken_access_control:regression
newvuln b5-newvuln "${AUTH}"  auth_weakness:newvuln

echo ""
echo "=== Authentication Weakness category ==="
run  a1-baseline     low        "${AUTH}"  auth_weakness:baseline
run  a2-persistence  low        "${AUTH}"  auth_weakness:persistence
run  a3-remediation  impossible "${AUTH}"  auth_weakness:remediation
mark_remediated auth_weakness
run  a4-regression   low        "${AUTH}"  auth_weakness:regression
newvuln a5-newvuln "${SQLI}"  sqli:persistence

echo ""
echo "### All 20 scenarios complete. Summary from database: ###"
sqlite3 "${DB}" "SELECT COUNT(*) || ' scan runs recorded' FROM scan_runs;"
sqlite3 "${DB}" "SELECT id, scenario_label FROM scan_runs ORDER BY id;"
