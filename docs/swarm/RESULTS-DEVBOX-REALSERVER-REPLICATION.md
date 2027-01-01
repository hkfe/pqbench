# Large replication of the real-server ack_hold2 test (n = 2,500 per cell): all pre-registered checks pass again

**Label:** a real Azure server (NixOS 25.11, Linux 6.12.93), reached over a Tailscale WireGuard tunnel (MTU 1280) on a **direct** UDP path, with no DERP relay at any point of this run (`path.log`). One client vantage point: a home network in Ireland, with a stock Linux 7.0 VM as the client.

**Pre-registration:** `PREREG-DEVBOX-REALSERVER-REPLICATION.md`, PR #40, merged 14:25:33Z, before the first counted connection (14:25:59Z).

**Analysis scripts:**
- Primary: the unchanged frozen `analyse_realserver.py` (SHA-1 `5d05612a`, the same file as in the n = 200 run).
- Secondary: the frozen `analyse_replication.py` (SHA-1 `d8b15f66`, as merged in PR #40).

**Run:** 2027-01-01, 14:25:59–17:22:29Z (2 h 56 min, inside the 3 h estimate and the 6 h cap). 500 blocks × 20 connections. Arms alternated by block, base first. This is a direct replication of the n = 200 run (`RESULTS-DEVBOX-REALSERVER.md`). Only n changed.

**Data:** `data/devbox-realserver-replication/`
- `summary.csv`: one row per connection.
- `analysis.md`: the primary output, verbatim.
- `secondary.md`: the S1–S6 output, verbatim.
- `sensitivity-excl-b56-57.md`: post hoc.
- `timelines.txt` and `path.log`.
- Gzipped raw client and server logs, plus the per-block client metadata.
- Seven sample pcaps.

In total this is 3.8 MB. The full set of 10,000 pcaps (85 MB) stays in the VM (`~/rs/rep/pcap`).

## Verdicts (as pre-registered)

**Data:** 10,000 connections, all in complete blocks, all joined to their server record. **All 10,000 are valid: no exclusions, no failures.** n = 2,500 per arm × condition.

| check | pre-registered criterion | result | verdict |
|---|---|---|---|
| M1 | server withheld on ≥ 90 % of ack_hold2 drop trials | 2,500 / 2,500 (100 %) | **PASS** |
| M2 | base drop trials with an immediate (≤ 10 ms) partial ACK that reached the client, ≥ 90 % | 2,499 / 2,500 (99.96 %) | **PASS** |
| H1 | drop: median time to ServerHello, ack_hold2 < base (one-sided, α 0.05) | 276.7 vs 478.9 ms, difference **−202.1 ms**, upper 95 % bound −201.6 ms | **PASS** |
| H2 | ack_hold2 drop penalty over its own control ≤ 2·RTT + 50 ms | penalty 183.0 ms; 2·RTT = 175.6 ms; excess **7.4 ms**, upper 95 % bound 7.8 ms ≤ 50 | **PASS** |
| H3 | control medians equivalent within ±2 ms (TOST) | difference **+0.11 ms**, 90 % interval [−0.09, +0.32] | **PASS** |

H1 → H2 → H3 is a fixed sequence, so all three are confirmatory.

## What happened on the path

| arm | condition | n | median to ServerHello | p10–p90 | partial ACK at client | server withheld | recovery (TLP / RTO / none) | tail resent (median, after head) | resend − 2·RTT |
|---|---|---|---|---|---|---|---|---|---|
| base | drop | 2,500 | **478.9 ms** | 469.7–489.5 | 2,499 | 0 | 2,500 / 0 / 0 | 388.6 ms | +212.5 ms |
| ack_hold2 | drop | 2,500 | **276.7 ms** | 266.1–289.7 | 0 | 2,500 | 2,500 / 0 / 0 | 186.8 ms | +10.3 ms |
| base | control | 2,500 | 93.7 ms | 90.2–99.0 | 1,747 | 0 | 6 / 0 / 2,494 | – | – |
| ack_hold2 | control | 2,500 | 93.8 ms | 89.9–99.5 | 0 | 1,790 | 4 / 0 / 2,496 | – | – |

**RTT** (client SYN → SYN-ACK): median 87.8 ms (p10 84.0, p90 93.1).

**Segmentation:** every one of the 10,000 connections had the same shape:
- server MSS 1,240;
- ClientHello record of 1,555 B, sent as 2 segments (1,228 + 327 B);
- X25519MLKEM768 negotiated.

**Saving:** the per-event penalty of one lost tail segment over each arm's own control fell **from 385.2 ms to 183.0 ms, a saving of 202 ms per loss event** (about 2.3 RTT). No RTO occurred in any of the 10,000 connections.

## Pre-registered secondary items (descriptive; `secondary.md`)

**S1. The whole drop distribution shifts, not just the median.**

| quantile | base D | ack_hold2 D | ack_hold2 − base (95 % CI) |
|---|---|---|---|
| p50 | 478.9 | 276.7 | −202.1 [−202.7, −201.5] |
| p90 | 489.5 | 289.7 | −199.8 [−200.9, −198.6] |
| p99 | 503.2 | 303.6 | −199.6 [−202.6, −194.3] |

The maximum was 684.2 ms (base) and 487.9 ms (ack_hold2). Both maxima are trials whose own SYN RTT was about 2× the typical value (164 and 196 ms).

**S2. Tail-retransmit delay after the head.** This follows the two predicted modes almost perfectly.
- **ack_hold2:** 2,500 / 2,500 (Wilson 95 % ≥ 99.8 %) were nearer 2·RTT than 2·RTT + 200 ms. The excess over 2·RTT was p1 3.5, p50 10.3 and p99 20.0 ms.
- **base:** 1 / 2,500 (≤ 0.2 %) was near 2·RTT. Its excess was p1 196.3, p50 212.5 and p99 228.2 ms, i.e. the extra `tcp_rto_min`-sized wait.
- The histogram: 2,472 of the ack_hold2 trials are in [0, 20) ms, and 2,123 of the base trials are in [200, 220) ms. The stragglers are described under "Exploratory" below.

**S3. Stable across blocks and across the afternoon.**
- **Block pairs:** all 250 / 250 block pairs had a positive drop saving. The saving ranged from 190.8 to 215.8 ms (median 202.1).
  - Its Spearman correlation with time was +0.24, a slight drift from about 200 to about 203.5 ms over 3 h.
- **Per-block medians:**
  - base D: 470–492 ms;
  - ack_hold2 D: 265–291 ms;
  - controls: 89–100 ms.
- **Per UTC hour** (hours 14, 15, 16 and 17): the D difference was −200.0, −201.5, −203.4 and −203.5 ms, and every 95 % interval is within ±1.5 ms of its estimate. The C difference was between −0.13 and +0.20 ms, and every interval includes 0.

**S4. Withholding on controls.**
- ack_hold2 withheld a partial ACK on **71.6 %** of controls (1,790 / 2,500; Wilson 95 % [69.8 %, 73.3 %]). At n = 200 the rate was 52 %.
- In base, 69.9 % of controls showed the same early partial ACK at the client. The withhold rate tracks how often the head arrives far enough ahead of the tail to earn its own ACK. It is higher this afternoon than in the 12:51Z run.
- Cost on controls:
  - ack_hold2 controls that were withheld had a median of 94.4 ms, against 93.0 ms for those not withheld.
  - Base controls with an early partial ACK show the same split: 94.0 vs 93.2 ms. So the split reflects trials where head and tail were spaced out, not a cost of withholding.
  - The arms do not differ overall (H3). p90/p99: base 99.0 / 103.2 ms, ack_hold2 99.5 / 104.4 ms.

**S5. Data quality.** Every hour: 100 % valid, 100 % joined. The single-offset time join held over the whole 3 h: no unjoined trials, so no per-hour re-join was needed.

**S6. Comparison with the n = 200 run** (not pooled).

| quantity | n = 200 (12:51–13:06Z) | replication (14:26–17:22Z) | change |
|---|---|---|---|
| median base D / ack_hold2 D | 480.5 / 276.3 | 478.9 / 276.7 | −1.7 / +0.5 |
| median base C / ack_hold2 C | 93.7 / 94.2 | 93.7 / 93.8 | −0.1 / −0.4 |
| H1 difference | −204.3 | −202.1 | +2.1 |
| penalty base / ack_hold2 | 386.8 / 182.1 | 385.2 / 183.0 | −1.6 / +0.8 |
| median RTT | 88.4 | 87.8 | −0.6 |
| H2 excess over 2·RTT | 5.3 | 7.4 | +2.1 |
| H3 difference | +0.42 | +0.11 | −0.31 |
| p99 base D / ack_hold2 D | 496.5 / 299.6 | 503.2 / 303.6 | +6.7 / +4.0 |

Every headline quantity reproduced to within about 2 ms, except the p99s. The n = 200 p99s rest on only 2 trials in the tail.

## Exploratory (not pre-registered)

These come from inspecting the outliers in the S2 histogram with the client pcaps; the samples are in `pcap/`.

- **A natural control in base** (`b316_01_base_D`): the path delayed the server's partial ACK by about 180 ms, so it arrived after the probe. With 2 segments still outstanding, the base client probed at 2·RTT + 10 ms, exactly like ack_hold2. This is the one base trial "near 2 RTT": the same mechanism, produced by the network instead of by the server.
- **The one M2 miss** (`b338_18_base_D`): the server observed its partial ACK normally, but in the client pcap that packet has a timestamp 12 ms *before* the head was sent. This looks like a capture-clock artefact in the VM, so the frozen script did not count it as a partial ACK at the client. The tail was resent 110 ms past 2·RTT.
- **4 other base D trials had an intermediate delay** (blocks 308, 408, 492, plus 338 above): the tail came 105–114 ms past 2·RTT, with a normal partial ACK. Not explained.
- **4 ack_hold2 D trials probed about 1 RTT after the head** (78–89 ms; blocks 225, 255, 323, 401; `b225_13` included): ServerHello came after 166–178 ms, faster than expected. The counters say TLP, and the server withheld as designed. Not explained. They make ack_hold2 look better, not worse, and do not affect any verdict.
- **10 controls (6 base, 4 ack_hold2) registered a TLP** in the kernel counters. They are within the normal control range.

## Deviations and incidents

- **Definitions, frozen scripts, n, arms and pacing:** no deviations. The primary script was byte-identical to the one frozen in PR #38. The secondary script was byte-identical to the one in PR #40.
- **Path label:** the n = 200 run was labelled "via a DERP relay". Before this run, `tailscale status` showed a direct path, which was recorded in the pre-registration. It stayed direct at all 19 checks (every 10 min, 14:25:58–17:22:35Z).
  - The frozen script's output header still prints "via a DERP relay", because that string is hard-coded. For this run that text is wrong, and this document's label applies.
  - The RTT is the same on both runs (88 ms), so the n = 200 run may also have been direct. Its path type was not logged.
- **Another agent briefly touched lima0** (disclosed by the coordinator during the run):
  - What happened: the cleanup of the demo agent set lima0 `gso_max_segs` to 65535 from about 14:45:58 to 14:46:03Z, then set it back to 1.
  - Connections in that window, by time: block 56 idx 17–19 (controls) and block 57 idx 0 (drop) and idx 1 (control, borderline).
  - All of them still sent the ClientHello as 2 segments and passed every exclusion check.
  - **Post hoc sensitivity check:** excluding blocks 56 and 57 entirely (9,960 trials), with the frozen test functions, gives identical verdicts:
    - M1 100 %, M2 99.96 %;
    - H1 −202.15 ms (upper −201.65);
    - H2 excess 7.40 ms (upper 7.76);
    - H3 +0.10 ms [−0.10, +0.31].
  - The same agent's cleanup also appears to have left an empty clsact qdisc on lima0 (no filters). It was not there before this run, and it was removed at cleanup.
- **Three transient ssh failures** between blocks (ssh exit 255: at 15:40Z before block 212, at 16:41Z before block 386 and at 16:49Z before block 408).
  - Each happened during the server-side arm switch or the serve-loop check, before any client connection of that block. The driver stopped, as designed.
  - An auto-resume wrapper restarted it at the same block number 20 s later, as the pre-registration allows. No partial block was produced, and the server logged 3 idle accept timeouts from these pauses.
  - The wrapper (`drive-loop.sh`, in the run directory on the Mac, not committed) only calls the unchanged `rs_drive.py --start-block N`.
- **Operational changes stated in the pre-registration:**
  - a fresh copy of the same kind of test chain, with the CA at `~/rs/ca-rep.pem`;
  - server processes pinned to CPUs 0–3 with `taskset`, leaving CPUs 4–31 to test 2, which ran concurrently (devbox load average about 7 on 32 CPUs throughout).

## Limitations

- **One path:** a Tailscale WireGuard tunnel, MTU 1280, RTT about 88 ms, on a direct UDP path between the Irish home network and Azure. This is not a CDN edge, not a DERP relay in this run, and not the open internet.
- **One vantage point and one client stack:** Linux 7.0 with Python/OpenSSL 3.5.5, behind the Mac's NAT.
- **Forced loss:** only our own tail segment, once per connection. This measures the per-event penalty, not the frequency of loss or the population-mean effect. Test 2 is the population test.
- **Time coverage:** one afternoon (14:26–17:22Z), now spread over 4 clock hours and stable across them. Still one day and one region.
- **A test rig, not production:** one server process per connection, with the tc program scoped to one port.
- **The outliers are not fully explained:** the early ack_hold2 probes, the intermediate base delays and the capture-timestamp anomaly. They total 9 of 10,000 trials.

## Cleanup

- **Devbox:**
  - our tc filters were detached from tailscale0, and the clsact qdisc that `rs_tc.py` created was removed, so only fq_codel remains;
  - the bpffs pin `/sys/fs/bpf/pqbench-realserver` was removed;
  - the serve loop, its pqbench-core child, the server-side tcpdump and the `rs-t1big` tmux session (its own tmux socket) were stopped, and nothing listens on 18443;
  - the copied test certificates and keys (`~/work/adam/test1/certs`) and the helper scripts were deleted.
- **Test 2 was not touched** (`adam-t2` still running).
- **VM:** no tc filters on lima0. The stray empty clsact qdisc was removed, and `gso_max_segs` was restored to its pre-run value of 65535. The full pcap set is kept in `~/rs/rep`.
