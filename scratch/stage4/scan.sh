#!/usr/bin/env bash
# One-command authenticated DVWA scan: logs in, runs all templates,
# outputs a single combined JSONL report.
set -e

OUT="${1:-scratch/stage4/nuclei-all.jsonl}"
TEMPLATES="scratch/stage4/templates/"
TARGET="http://localhost:8080"

echo "[scan] Authenticating to DVWA..."
COOKIE=$(python -m framework.scanner.dvwa_auth)

echo "[scan] Running Nuclei templates against ${TARGET}..."
nuclei \
  -t "${TEMPLATES}" \
  -u "${TARGET}" \
  -H "Cookie: ${COOKIE}" \
  -jsonl -o "${OUT}" \
  -silent

COUNT=$(wc -l < "${OUT}" | tr -d ' ')
echo "[scan] Done. ${COOUNT:-$COUNT} finding(s) written to ${OUT}"