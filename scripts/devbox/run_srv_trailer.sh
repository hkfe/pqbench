#!/usr/bin/env bash
# run_srv_trailer.sh: the pre-registered srv_trailer lab test (docs/swarm/PREREG-SRV-TRAILER.md), in order:
#   1. calibration: sweep-srv-trailer-calibration.yaml, ONE worker (worker 0, CPU 4, seed 20270199), alone;
#   2. parallel run: sweep-srv-trailer.yaml, 28 workers (CPUs 4-31, seeds 20270102+w), with the 60 min time cap
#      (launch_timecap.sh -> stop_workers.sh: SIGTERM to each worker's anchored python PID; complete waves only).
# Run as root inside the nix-shell (inside tmux), e.g.
#   sudo env PATH="$PATH" LD_LIBRARY_PATH="$LD_LIBRARY_PATH" bash scripts/devbox/run_srv_trailer.sh
set -u
export REPO=${REPO:-/home/admin/work/adam/pqbench-trailer}
export DATA_ROOT=${DATA_ROOT:-/home/admin/work/adam/data-trailer}
HERE=$(dirname "$0")
CAP_S=${CAP_S:-3600}
"$HERE/run_workers.sh" "$REPO/sweep-srv-trailer-calibration.yaml" calibration 1 4 20270199 off
mkdir -p "$DATA_ROOT/main"; chown 1000:100 "$DATA_ROOT/main"
"$HERE/launch_timecap.sh" "$DATA_ROOT/main" "$CAP_S" & CAP=$!
"$HERE/run_workers.sh" "$REPO/sweep-srv-trailer.yaml" main 28 4 20270102 off
pkill -P $CAP 2>/dev/null; kill $CAP 2>/dev/null
echo "chain done $(date -u +%FT%TZ)" >> "$DATA_ROOT/main/driver.log"
