# Pre-registration: ack_hold2 on a real server over a real network path (devbox test 1)

Frozen before any counted data are collected: this document and `scripts/realserver/analyse_realserver.py` as merged in this PR. Any later change to either is reported as a deviation in `RESULTS-DEVBOX-REALSERVER.md`.

**Label for every result:** a real Azure server (NixOS 25.11, Linux 6.12.93, x86_64), reached over a Tailscale WireGuard tunnel via a DERP relay (MTU 1280), from one client vantage point (a home network in Ireland; a stock Linux 7.0 VM on a Mac, `tcp_rto_min` 200 ms).

## What is being tested

ack_hold2 (DESIGN §13.45; `bpf/pqtc.bpf.c` `s_egress` with the fresh-head gate, `fresh_ms` = 50). The server withholds its one pure partial ACK of a 2-segment ClientHello, so that a client that lost the tail fires its tail-loss probe at about 2·SRTT. Otherwise the client waits 2·SRTT + `tcp_rto_min`, because the partial ACK leaves only one segment in flight. This is the first run of ack_hold2 on a real server over a real path.

## Path checks (pilot, 2027-01-01 12:46Z, 12 connections, excluded from the analysis)

- **Port:** 18443, allowed by a tailnet ACL grant (src 100.75.27.27 → tag:devbox:18443) that the owner added for this test. Before the grant, only TCP/22 was reachable.
- **Path:** VM lima0 (vzNAT, kernel NAT) → the Mac's Tailscale utun → DERP → devbox tailscale0. It is not the gvisor userspace proxy. The client's socket is bound to lima0, and TSO/GSO are off there, with `gso_max_segs` = 1 during runs (as in realnet). The Mac NAT rewrites source ports.
- **Segmentation:** the server's SYN-ACK advertises MSS 1240. The client's ClientHello (OpenSSL 3.5.5 default, key shares X25519MLKEM768 + X25519, record 1,555 B) leaves as **2 segments, 1,228 + 327 B**, on 12/12 connections. The server negotiates X25519MLKEM768.
- **Partial ACK:** in the base arm, the server's BPF observer counted the partial ACK 16–32 µs after the head arrived. The client's pcap shows it arriving about 1 RTT after the head was sent, so these are the server kernel's own ACKs.
- **RTT:** 84–96 ms (SYN → SYN-ACK).
- **L3 BPF build:** tailscale0 is a TUN, so the server runs the `-DPQTC_L3` object (PR #35). Its counters parsed the ClientHello on every connection (`ch_records_seen` = 1, record 1,550 B). In the ack_hold2 arm, `acks_withheld` = 1 on every drop trial, with no partial ACK at the client and a TLP about 2·SRTT after the head.

## Design

- **Server:** `pqbench-core server`, hybrid (X25519MLKEM768), rsa2048 depth-2 chain, SNI `pqbench.local`. One process per connection (`scripts/realserver/rs_serve.py`), bound to 100.84.122.108:18443, in the root namespace.
  - The tc programs `s_ingress` and `s_egress` are attached to tailscale0 by `rs_tc.py` and scoped to port 18443 by `cfg.port`.
  - Every arm sets `observe`.
- **Arms:** `base` has the programs attached with `ack_hold` = 0 and never changes a packet. `ack_hold2` has `ack_hold` = 1, `fresh_ms` = 50, `hold_max` = 1 and `hold_window_ms` = 200. The arm is switched on the server between blocks.
- **Client:** Python 3.14 `ssl` with OpenSSL 3.5.5 (`scripts/realserver/rs_client.py`), verifying the chain with the CA and the SNI. The X509-strict flag is cleared only because the rcgen test chain has no AKI.
  - Each connection gets a fresh source port, a cold start (`ip tcp_metrics delete`), its own tcpdump on lima0, and kernel counters before and after.
  - It sends nothing beyond the handshake and close_notify.
- **Conditions:**
  - **D:** the first transmission of our own ClientHello tail is stolen once on our own egress (`scripts/realnet/rn_drop.bpf.c`).
  - **C:** untouched.
- **Blocks:** 40 blocks of 20 connections (10 D + 10 C, in a balanced order shuffled with seed 20270101·1000 + block). Arms strictly alternate by block, **base first** (`rs_drive.py`). This gives n = 200 per arm × condition.
  - Connection starts are at least 1.0 s apart.
  - If the run stops, it resumes at a block boundary. Only the last complete run of each block number is analysed; partial blocks are dropped.
- **Outcome:** the time from the client's first ClientHello segment to the first server data (ServerHello), from the client pcap on lima0 (`pcapmetrics.sh_ms`).
- **Server data per connection:** the live config and the `pq_stats` counters (withheld, partial ACKs seen and the timing of the first one, ClientHello records parsed).
- **Joining records:** the Mac NAT rewrites ports, so server records are joined to client connections by time (server accept vs client connect, with a robust clock-offset estimate, 0.3 s window).

## Exclusions (in this order)

1. **excl_path:** no SYN-ACK in the client pcap, or an empty pcap.
2. **excl_arm_mismatch:** the joined server record's live config disagrees with the block's arm.
3. **excl_not_2_segments:** the first ClientHello transmission did not use exactly 2 segments.
4. **excl_drop_manipulation:** a D trial without exactly one rn_drop steal, or a C trial with any steal.

Valid trials that get a SYN-ACK but never a ServerHello (10 s timeout) are **kept as failures, ranked worst (+∞)**. Counts of every status are reported.

## Manipulation checks (reported first; if either fails, the verdicts are reported but do not test the mechanism)

- **M1:** the server withheld (`acks_withheld` ≥ 1, joined record) on ≥ 90 % of valid ack_hold2 D trials. An unjoined trial counts as not withheld.
- **M2:** on ≥ 90 % of valid base D trials, there was an immediate partial ACK: the server observed it ≤ 10 ms after the head arrived (joined record), and the client pcap shows it.

## Hypotheses (fixed sequence; each at α = 0.05; a hypothesis is confirmatory only if every earlier one passed, otherwise it is "not tested")

Bootstrap: 10,000 resamples of trials within each arm × condition cell, percentile method, numpy `default_rng(20270101)`.

- **H1:** drop case, median time to ServerHello, ack_hold2 < base. PASS if the one-sided 95 % upper bound of median(ack_hold2, D) − median(base, D) is below 0.
- **H2:** ack_hold2's drop-case penalty over its own control is ≤ 2·RTT + 50 ms, where penalty = median(ack_hold2, D) − median(ack_hold2, C) and RTT = the median client SYN → SYN-ACK time over all valid trials. The RTT sample is resampled too. PASS if the one-sided 95 % upper bound of penalty − 2·RTT is ≤ 50 ms. This tests that the TLP fires at about 2·SRTT rather than 2·SRTT + 200 ms.
- **H3:** control equivalence: median(ack_hold2, C) − median(base, C) lies within ±2 ms (TOST). PASS if the 90 % bootstrap interval is inside (−2, +2). The margin is wider than the lab's ±1 ms because of relay jitter.

## Reported descriptively (no test)

For each arm × condition:
- n, failures, median / p10 / p90;
- partial-ACK presence at the client and its lag behind the RTT;
- the share the server withheld;
- the recovery mechanism from the client's kernel counters (RTO if `TCPTimeouts` ≥ 1, else TLP if `TCPLossProbes` ≥ 1, else none);
- the tail resend time after the head, and its excess over 2·RTT.

Also reported: the RTT distribution, the ClientHello and MSS combinations, and 2–3 example pcap timelines (per arm, the drop trial nearest the cell median, plus a control).

## Outputs

`docs/swarm/RESULTS-DEVBOX-REALSERVER.md`, `data/devbox-realserver/summary.csv` (one row per connection), and a few gzipped sample pcaps. The tc programs are detached after the run, and the server and tmux session are stopped.

## Limitations known in advance

- There is one path: it is a relay path (DERP, ~90 ms RTT) and a tunnel with MTU 1280, not a CDN edge.
- There is one client vantage point and one client stack: Linux with OpenSSL.
- The loss is forced (our own tail, once), so this measures the per-event penalty, not its frequency.
- Relay jitter adds noise to H3.
