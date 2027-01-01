#!/usr/bin/env bash
# stop_workers.sh DATA_DIR: the pre-registered stop. SIGTERM to each worker's python PID listed in DATA_DIR/pids.txt,
# only if its command line starts with the anchored sweep command (never a pattern match against our own shell),
# then, after the workers are gone, kill leftovers inside each worker's private namespaces and delete them.
# Run as root.
set -u
DIR=$1
REPO=${REPO:-/home/admin/work/adam/pqbench-t2}
ANCHOR="$REPO/.venv/bin/python -m pqbench sweep "
echo "stop $(date -u +%FT%TZ)" >> "$DIR/driver.log"
while read -r w pid cpu; do
  cmd=$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null || true)
  if [[ "$cmd" == "$ANCHOR"* ]]; then kill -TERM "$pid" && echo "SIGTERM worker $w pid $pid" >> "$DIR/driver.log"; fi
done < "$DIR/pids.txt"
sleep 10
while read -r w pid cpu; do
  for ns in "pqw${w}_client" "pqw${w}_server"; do
    if ip netns list | grep -q "^$ns\b"; then
      ip netns pids "$ns" | xargs -r kill -TERM 2>/dev/null; sleep 1; ip netns pids "$ns" | xargs -r kill -KILL 2>/dev/null
      ip netns del "$ns" && echo "deleted $ns" >> "$DIR/driver.log"
    fi
  done
done < "$DIR/pids.txt"
