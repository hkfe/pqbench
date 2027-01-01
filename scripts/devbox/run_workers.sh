#!/usr/bin/env bash
# run_workers.sh CONFIG TAG NWORKERS FIRST_CPU SEED_BASE [KEEPER]
# Runs NWORKERS pqbench sweeps in parallel, worker w pinned to CPU FIRST_CPU+w, private netns (--worker-id w),
# own DB data/TAG/wNN.db. Must run as root inside nix-shell (PATH/LD_LIBRARY_PATH from the shell).
set -u
CONFIG=$1; TAG=$2; N=$3; FIRST=$4; SEED=$5; KEEPER=${6:-off}
REPO=${REPO:-/home/admin/work/adam/pqbench-t2}
OUT=${DATA_ROOT:-/home/admin/work/adam/data}/$TAG
cd "$REPO"
mkdir -p "$OUT"; chown 1000:100 "$OUT"
echo "start $(date -u +%FT%TZ) config=$CONFIG n=$N first_cpu=$FIRST seed_base=$SEED keeper=$KEEPER commit=$(git -C $REPO rev-parse --short HEAD)" >> "$OUT/driver.log"
"$(dirname "$0")/sysmon.sh" "$OUT/sysmon.csv" & MON=$!
pids=()
for ((w=0; w<N; w++)); do
  cpu=$((FIRST + w)); ww=$(printf %02d $w)
  taskset -c $cpu "$REPO/.venv/bin/python" -m pqbench sweep --config "$CONFIG" --db "$OUT/w$ww.db" \
    --pcap-dir "$OUT/pcaps-w$ww" --worker-id $w --seed $((SEED + w)) --timer-keeper "$KEEPER" \
    --repo-root "$REPO" --invoker-uid 1000 --invoker-gid 100 --notes "tag=$TAG cpu=$cpu" \
    > "$OUT/w$ww.log" 2>&1 &
  pids+=($!); echo "$w $! $cpu" >> "$OUT/pids.txt"
done
rc=0; for p in "${pids[@]}"; do wait $p || rc=$((rc+1)); done
kill $MON 2>/dev/null
echo "end $(date -u +%FT%TZ) failed_workers=$rc" >> "$OUT/driver.log"
chown -R 1000:100 "$OUT"
