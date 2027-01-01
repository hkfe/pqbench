#!/usr/bin/env bash
# PRELIMINARY server-flight trailer: control and trailer sweeps in parallel (own worker/db/cpu).
cd ~/pqbench
OUT=~/pqbench-data/prelim-trailer; mkdir -p $OUT
common="--config docs/swarm/prelim/srv-trailer/sweep-prelim-trailer.yaml --cert-root $HOME/pqbench/fixtures/certs --core $HOME/pqbench/pqbench-core/target/release/pqbench-core --timer-keeper auto --invoker-uid $(id -u) --invoker-gid $(id -g) --repo-root $HOME/pqbench --git-commit $(git rev-parse HEAD) --invoked-via-sudo"
echo "start $(date -u +%FT%TZ) commit $(git rev-parse --short HEAD)" >> $OUT/driver.log
sudo taskset -c 6 env PYTHONUNBUFFERED=1 .venv/bin/python -m pqbench sweep $common --db $OUT/control.db --pcap-dir $OUT/pcaps-control --worker-id 21 --seed 20270121 --notes "PRELIMINARY trailer CONTROL (PQBENCH_SRV_TRAILER unset)" > $OUT/control.log 2>&1 &
p1=$!
sudo taskset -c 7 env PQBENCH_SRV_TRAILER=1 PYTHONUNBUFFERED=1 .venv/bin/python -m pqbench sweep $common --db $OUT/trailer.db --pcap-dir $OUT/pcaps-trailer --worker-id 22 --seed 20270122 --notes "PRELIMINARY trailer ON (PQBENCH_SRV_TRAILER=1)" > $OUT/trailer.log 2>&1 &
p2=$!
wait $p1; echo "control exit $?" >> $OUT/driver.log; wait $p2; echo "trailer exit $?" >> $OUT/driver.log
echo "end $(date -u +%FT%TZ)" >> $OUT/driver.log
