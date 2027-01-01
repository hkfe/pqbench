# Pre-registration: large replication of the real-server test of ack_hold2 (devbox test 1, n = 2,500 per cell)

Frozen before any counted replication data are collected: this document, `scripts/realserver/analyse_realserver.py` (unchanged since PR #38, SHA-1 `5d05612a`) and the new `scripts/realserver/analyse_replication.py`, as merged in this PR. Any later change to any of them is reported as a deviation in `RESULTS-DEVBOX-REALSERVER-REPLICATION.md`.

The owner asked for "a lot more data, no variations". This is a **direct replication** of `PREREG-DEVBOX-REALSERVER.md` (the n = 200 run, PR #38/#39, where M1, M2 and H1–H3 all passed). Only n changes. Everything not stated here is as in that document.

**Label for every result:** a real Azure server (NixOS 25.11, Linux 6.12.93, x86_64), reached over a Tailscale WireGuard tunnel (MTU 1280), from one client vantage point (a home network in Ireland; a stock Linux 7.0 VM on a Mac, `tcp_rto_min` 200 ms).

**Path type, recorded before the run:** at 14:21Z, `tailscale status` on the Mac reports the devbox as **`direct 104.41.139.243:41641`** (`tailscale ping`: 87 ms, via that direct endpoint), not via DERP. The n = 200 run was labelled "via a DERP relay", but its path type was not logged, and its RTT (median 88.4 ms) matches the current direct path. We change nothing in Tailscale. The Mac logs `tailscale status` for the devbox every 10 minutes during the run (`path.log`). The results label states the path type that was observed: direct, DERP or mixed, with times. The label is "a real Azure server over a Tailscale WireGuard tunnel (MTU 1280), one vantage point" plus the observed path type.

## Same as the n = 200 run

- **Server:** `pqbench-core server` (hybrid X25519MLKEM768, rsa2048 depth-2 test chain, SNI `pqbench.local`). It runs one process per connection via `rs_serve.py`, bound to 100.84.122.108:18443 in the root namespace. The L3 build `pqtc_l3.bpf.o` provides `s_ingress`/`s_egress` on tailscale0 via `rs_tc.py`, scoped to port 18443, with `observe` on every arm.
- **Code:** the code on the devbox in `~/work/adam/test1/code` is byte-identical to `main` for `rs_serve.py`, `rs_tc.py`, `bpf/pqtc.bpf.c` and `pqbench/tcbpf.py`.
- **Arms:**
  - `base` has `ack_hold` = 0.
  - `ack_hold2` has `ack_hold` = 1, `fresh_ms` = 50, `hold_max` = 1 and `hold_window_ms` = 200.
  - The arm is switched between blocks. The arms strictly alternate, **base first** (`rs_drive.py`).
- **Client:** `rs_client.py` in the Lima VM (Python 3.14 `ssl`, OpenSSL 3.5.5), bound to lima0, with TSO/GSO off and `gso_max_segs` = 1 during runs. Each connection gets a fresh source port, a cold start, its own pcap and kernel counters before and after.
- **Conditions:**
  - **D:** the first transmission of our own ClientHello tail is stolen once on our own egress (`rn_drop.bpf.c`).
  - **C:** untouched.
- **Blocks:** 20 connections each (10 D + 10 C). The order is a balanced shuffle with seed 20270101·1000 + block. Connection starts are at least 1.0 s apart.
  - Blocks 0–39 therefore have the same D/C orders as the n = 200 run (same seeds). That run's data are not reused or pooled.
- **Outcome, exclusions, failures, join, manipulation checks, hypotheses, thresholds, bootstrap:** exactly as in `PREREG-DEVBOX-REALSERVER.md`, computed by the unchanged frozen `analyse_realserver.py`.
  - **M1:** ≥ 90 % of ack_hold2 D trials were withheld.
  - **M2:** ≥ 90 % of base D trials had an immediate partial ACK that reached the client.
  - **H1:** median ack_hold2 D < median base D. The one-sided 95 % upper bound must be < 0.
  - **H2:** ack_hold2 penalty − 2·RTT ≤ 50 ms. The one-sided 95 % upper bound is used.
  - **H3:** the control difference lies within ±2 ms (TOST, 90 % interval).
  - The sequence is fixed (H1 → H2 → H3), with α = 0.05 each. The bootstrap uses 10,000 resamples, seed 20270101.

## What changes: n only

- **500 blocks** (blocks 0–499, 250 per arm) → **n = 2,500 per arm × condition, 10,000 connections**.
- **Duration estimate:** the n = 200 run took 800 connections in 14 min 06 s, about 1.06 s per connection, including the ssh arm switch per block. 10,000 connections should take **about 2 h 55 min to 3 h 15 min**.
  - **Hard cap: 6 h** from the first counted connection. If the cap is reached, the run stops, and only complete blocks are analysed (as pre-registered: partial blocks are dropped). The achieved n is reported.
  - If a block fails (for example, a path outage), the run resumes at that block number. Only the last complete run of each block is analysed, as before.
- **Operational change, not a design change:** the server processes (`rs_serve.py`, its `pqbench-core` children, and the server-side tcpdump) are pinned to CPUs 0–3 with `taskset`. This keeps them off CPUs 4–31, where another experiment runs concurrently on the same machine. That experiment is in separate network namespaces and does not touch tailscale0.
- **Pilot:** first, 12 connections in one pilot block (6 D + 6 C, ack_hold2) into a separate directory, excluded from the analysis. The pilot checks that the counters parse the ClientHello (`ch_records_seen` = 1), that the server withholds on drop trials, and that the path still gives 2 segments.

## Pilot (2027-01-01 14:24Z, done before this document was frozen; excluded from the analysis)

- **First pilot attempt, 12 connections:** all failed certificate verification at the client ("certificate signature failure"). The cause was that the n = 200 run's test chain had been deleted at its cleanup, as planned. The devbox now uses a fresh copy of the same kind of chain (`~/work/adam/pqbench/fixtures/certs/rsa2048/depth2`, rsa2048 depth 2, SNI `pqbench.local`). Its CA, not secret, was copied to the VM as `~/rs/ca-rep.pem` (SHA-1 `8642a261`). The driver is given `--vm-ca ~/rs/ca-rep.pem`. Nothing else changed.
- **Second pilot, 12 connections** (ack_hold2, 6 D + 6 C), run through the unchanged frozen script with a block size of 12:
  - all 12 handshakes succeeded and were joined to the server;
  - MSS 1240; the ClientHello was 1,555 B in 2 segments (1,228 + 327) on 12/12; X25519MLKEM768;
  - `ch_records_seen` = 1 on 12/12;
  - `acks_withheld` = 1 on 6/6 D trials, with no partial ACK at the client, TLP recovery, and a tail resent 177–201 ms after the head;
  - RTT 82–97 ms;
  - ServerHello 270–294 ms (D) and 87–101 ms (C) after the head;
  - 5/6 controls withheld.
- The server processes ran on CPUs 0–3 (`taskset`, checked for `rs_serve.py` and its `pqbench-core` child).

## Pre-registered secondary items (descriptive, no pass/fail)

These items are computed by the frozen `analyse_replication.py` from the primary script's `summary.csv` (valid trials only). Bootstrap intervals use 10,000 resamples (2,000 per hour in S3), with `default_rng(20270102)`. None of them changes a verdict.

- **S1. Drop-case tail:** p50, p90 and p99 of time to ServerHello per arm, with 95 % percentile bootstrap intervals, and the ack_hold2 − base difference of each.
  - *Expectation* (from the n = 200 run): the ack_hold2 − base difference is about −200 ms at p90 and p99 too, i.e. the whole distribution shifts, not only the median.
- **S2. Tail-retransmit delay after the head** (D trials): quantiles p1/p10/p50/p90/p99 of the delay, and of its per-trial excess over 2 × that trial's RTT.
  - The analysis also gives a 20 ms histogram of the excess, and the share "nearer 2·RTT than 2·RTT + 200 ms" (excess < 100 ms), with Wilson 95 % intervals.
  - *Expectation:* ≥ 95 % of ack_hold2 D trials near 2·RTT, ≤ 5 % of base D trials.
  - Any trials in the "wrong" mode are reported and, if few, their pcaps inspected (exploratory).
- **S3. Stability across blocks and time of day:**
  - per-block medians for each arm × condition (distribution over blocks);
  - the per-block-pair drop saving (median base D of block 2p − median ack_hold2 D of block 2p+1): its distribution, the count of pairs with a positive saving, and its Spearman correlation with time;
  - the per-block-pair control difference;
  - per UTC hour: n, median RTT, the four cell medians, the D difference and the C difference with 95 % bootstrap intervals.
- **S4. Withholding on controls:**
  - the share of ack_hold2 controls where the server withheld (`acks_withheld` ≥ 1), with a Wilson 95 % interval (it was 52 % at n = 200);
  - the share of base controls with a partial ACK at the client;
  - control medians split by those flags;
  - control p90/p99 per arm.
- **S5. Data quality per UTC hour:** rows, valid, joined, and the exclusion reasons.
  - The primary script's join uses one clock offset for the whole run. If clock drift over about 3 h breaks it, it shows here as unjoined trials. Unjoined trials count as pre-registered: M1 counts them as not withheld, and they are never silently re-joined. A per-hour re-join would be reported only as an exploratory sensitivity check, labelled as such.
- **S6. Comparison with the n = 200 run:** the same estimators on both datasets, side by side: the four cell medians, the H1 difference, both penalties, RTT, the H2 excess, the H3 difference, and p90/p99.
  - The two runs are **not pooled**.

## Outputs

- `docs/swarm/RESULTS-DEVBOX-REALSERVER-REPLICATION.md`;
- in `data/devbox-realserver-replication/`:
  - `summary.csv`, `analysis.md` (primary, verbatim) and `secondary.md` (this script, verbatim);
  - `timelines.txt`, `path.log`;
  - gzipped raw client and server logs;
  - a few gzipped sample pcaps.
- The total committed stays under about 50 MB. The full pcap set stays in the VM and is not committed.

After the run, everything is cleaned up as after the n = 200 run:
- detach our tc filters (and the clsact qdisc that `rs_tc.py` created) from tailscale0 and remove the pins;
- stop the serve loop, tcpdump and our tmux session;
- delete the copied test private keys on the devbox;
- confirm no filters remain on lima0 and restore `gso_max_segs`.

## Limitations known in advance

These are the same as in the n = 200 run:
- one path (about 88 ms RTT, WireGuard, MTU 1280; not a CDN edge);
- one vantage point and one client stack;
- forced loss (the per-event penalty, not its frequency);
- a test rig (one server process per connection).

The larger n narrows the intervals and adds about 3 h of time-of-day variation. It does not add paths, clients or loss patterns.
