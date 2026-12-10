# scripts/realnet: the hybrid-ClientHello tail-loss penalty on real websites

This measures, for the Tranco top sites:
- whether the server negotiates X25519MLKEM768;
- whether it ACKs a partial (head-only) ClientHello immediately;
- how much later the ServerHello arrives when *our own* ClientHello tail segment is lost, with a stock
  Linux client.

The analysis plan is frozen in `docs/swarm/REALNET-PREREG.md`, and the results are in
`docs/swarm/REALNET-MEASUREMENT.md`.

| file | what it does |
|---|---|
| `run_realnet.py` | orchestrator (root). Per site it runs C1, D1, C2, D2: control and tail-dropped TLS handshakes, one at a time, ≥ 1 s apart, each with its own tcpdump |
| `rn_drop.bpf.c` | clsact-egress program. It steals the first transmission of the ClientHello tail of the ONE connection whose source port is configured. Derived from `bpf/pqtc.bpf.c` `c_egress` / `ch_seg2` |
| `pcapmetrics.py` | per-connection metrics from a pcap: RTT, partial ACK, retransmission, time to ServerHello, negotiated group / HRR, SACK and TS options. Stdlib only |
| `analyse_realnet.py` | `connections.jsonl` + pcaps (+ `asn.csv`) → `connections.csv`, `sites.csv`, `summary.md`, `timelines.txt` |
| `asn_lookup.py` | server IP → ASN / AS name (offline iptoasn.com dataset; Team Cymru DNS only for gaps), plus a CloudFront tag (AWS `ip-ranges.json`). Only server IPs are sent |
| `tranco-382KL-top1000.csv` | the site list (Tranco 382KL, 2026-12-09, top 1000) |

## Ethics and politeness

These limits are hard-coded:
- One connection at a time.
- At least 1 s between connection starts.
- 2 connections per condition per site, and `--reps` is capped at 3.
- A plain TLS handshake with SNI, then close_notify and close. No HTTP request.
- Python's default OpenSSL ClientHello. Nothing identifies the operator.

The only packet that is ever dropped is our own outgoing ClientHello tail, locally, on one connection
at a time.

## Path requirement: no userspace proxy

Lima's default network (`192.168.5.15`, gateway `.2`) is gvisor-tap-vsock, which terminates TCP in a
userspace proxy on the host. The ACKs the VM would see there are the proxy's, not the server's. Add a
`vzNAT` interface to the VM instead, with this in `~/.lima/pqbench/lima.yaml`:

```yaml
networks:
- vzNAT: true
```

Then restart the VM (`limactl stop pqbench && limactl start pqbench`), and pass that interface (usually
`lima0`) with `--bind-device`. TSO/GSO must be off on it (the script refuses otherwise). Check with
`ethtool -k`.

## Run (in the VM, after any sweep has finished)

```sh
cd ~/pqbench
sudo python3 scripts/realnet/run_realnet.py --iface lima0 --bind-device --out ~/realnet/pilot --stop 20
sudo python3 scripts/realnet/run_realnet.py --iface lima0 --bind-device --out ~/realnet/full --stop 1000
sudo python3 scripts/realnet/run_realnet.py --iface lima0 --cleanup   # if a run was killed
python3 scripts/realnet/asn_lookup.py ~/realnet/full/connections.jsonl ~/realnet/full/asn.csv
python3 scripts/realnet/analyse_realnet.py ~/realnet/full --asn ~/realnet/full/asn.csv
```

The run is resumable: ranks already present in `connections.jsonl` are skipped.
