#!/usr/bin/env bash
# sysmon.sh OUT.csv: every 10 s, load average and per-CPU softirq/irq/busy jiffies (cumulative; diff later)
OUT=$1
echo "ts,load1,load5,cpu,user,nice,system,idle,iowait,irq,softirq" > "$OUT"
while true; do
  ts=$(date +%s); read l1 l5 _ < /proc/loadavg
  grep "^cpu[0-9]" /proc/stat | while read c u n s i io irq sirq _; do echo "$ts,$l1,$l5,${c#cpu},$u,$n,$s,$i,$io,$irq,$sirq"; done >> "$OUT"
  sleep 10
done
