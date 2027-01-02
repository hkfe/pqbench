#!/usr/bin/env bash
# run_iw_fit.sh: the PRELIMINARY iw_fit lab experiment (docs/swarm/prelim/PRELIM-IW-FIT.md): 28 workers, CPUs 4-31,
# seeds 20270302+w, with a time cap (launch_timecap.sh -> stop_workers.sh: SIGTERM, complete waves only).
# Run as root inside the nix-shell (inside tmux), e.g.
#   sudo env PATH="$PATH" LD_LIBRARY_PATH="$LD_LIBRARY_PATH" bash scripts/devbox/run_iw_fit.sh
set -u
export REPO=${REPO:-/home/admin/work/adam/pqbench-iw}
export DATA_ROOT=${DATA_ROOT:-/home/admin/work/adam/data-iw}
HERE=$(dirname "$0")
CAP_S=${CAP_S:-3300}
mkdir -p "$DATA_ROOT/main"; chown 1000:100 "$DATA_ROOT/main"
"$HERE/launch_timecap.sh" "$DATA_ROOT/main" "$CAP_S" & CAP=$!
"$HERE/run_workers.sh" "$REPO/configs/sweeps/sweep-iw-fit.yaml" main 28 4 20270302 off
pkill -P $CAP 2>/dev/null; kill $CAP 2>/dev/null
echo "chain done $(date -u +%FT%TZ)" >> "$DATA_ROOT/main/driver.log"
