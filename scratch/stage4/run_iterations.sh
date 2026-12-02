#!/usr/bin/env bash
# Replicate the full 20-scenario experiment N times into INDEPENDENT databases
# to demonstrate reliability/reproducibility. Each iteration starts from a clean
# baseline, so the iterations are independent replications, not accumulating state.
#
# Usage: ./scratch/stage4/run_iterations.sh [N]   (default N=3)
set -e
N="${1:-3}"
mkdir -p results/experiments/iterations

for i in $(seq 1 "$N"); do
  echo "########## Iteration ${i} of ${N} ##########"
  EXPERIMENT_DB="results/experiments/iterations/iter-${i}.sqlite3" \
    ./scratch/stage4/run_all_experiments.sh \
      > "results/experiments/iterations/iter-${i}.log" 2>&1
  echo "  iteration ${i} complete -> results/experiments/iterations/iter-${i}.sqlite3"
done

echo ""
python -m framework.scanner.aggregate_iterations
