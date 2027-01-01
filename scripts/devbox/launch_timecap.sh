#!/usr/bin/env bash
# launch_timecap.sh DATA_DIR CAP_SECONDS: sleep CAP_SECONDS, then (if workers are still running) stop_workers.sh.
set -u
sleep "$2"
if ! grep -q "^end" "$1/driver.log"; then "$(dirname "$0")/stop_workers.sh" "$1"; fi
