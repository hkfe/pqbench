# ack_hold2 on a real server over a real network path: all pre-registered checks pass

**Label:** a real Azure server (NixOS 25.11, Linux 6.12.93), reached over a Tailscale WireGuard tunnel via a DERP relay, MTU 1280. One client vantage point: a home network in Ireland, with a stock Linux 7.0 VM as the client.

Pre-registration and frozen analysis script: `PREREG-DEVBOX-REALSERVER.md` and `scripts/realserver/analyse_realserver.py` (PR #38, merged 12:51:13Z, before any counted data). The L3/TUN build of the tc programs and the tooling are in PR #35. Run 2027-01-01, 12:51:47–13:05:53Z: 40 blocks × 20 connections, arms alternated by block (base first). The analysis script was byte-identical to the frozen one (SHA-1 `5d05612a`). Outputs are in `data/devbox-realserver/`:
- `summary.csv` (one row per connection);
- `analysis.md` (the script's output, verbatim);
- `timelines.txt`;
- the raw client and server logs (`*.jsonl.gz`);
- four sample client pcaps.

## Verdicts

**Data:** 800 connections, all in complete blocks, all joined to their server record. **All 800 valid (no exclusions, no failures).** n = 200 per arm × condition.

| check | pre-registered criterion | result | verdict |
|---|---|---|---|
| M1 | server withheld on ≥ 90 % of ack_hold2 drop trials | 200 / 200 (100 %) | **PASS** |
| M2 | base drop trials with an immediate (≤ 10 ms) partial ACK that reached the client, ≥ 90 % | 200 / 200 (100 %) | **PASS** |
| H1 | drop: median time to ServerHello, ack_hold2 < base (one-sided, α 0.05) | 276.3 vs 480.5 ms, difference −204.3 ms, upper 95 % bound −202.7 ms | **PASS** |
| H2 | ack_hold2 drop penalty over its own control ≤ 2·RTT + 50 ms | penalty 182.1 ms; 2·RTT = 176.8 ms; excess 5.3 ms, upper 95 % bound 6.5 ms ≤ 50 | **PASS** |
| H3 | control medians equivalent within ±2 ms (TOST) | difference +0.42 ms, 90 % interval [−0.15, +0.85] | **PASS** |

H1 → H2 → H3 is a fixed sequence, so all three are confirmatory.

## What happened on the path

| arm | condition | n | median to ServerHello | p10–p90 | partial ACK at client | server withheld | recovery | tail resent (median, after head) | resend − 2·RTT |
|---|---|---|---|---|---|---|---|---|---|
| base | drop | 200 | **480.5 ms** | 472.5–487.6 | 200 / 200 | 0 | TLP 200 | 389.4 ms | +211.5 ms |
| ack_hold2 | drop | 200 | **276.3 ms** | 268.3–287.4 | 0 / 200 | 200 | TLP 200 | 186.5 ms | +9.8 ms |
| base | control | 200 | 93.7 ms | 91.5–97.6 | 89 / 200 | 0 | none | – | – |
| ack_hold2 | control | 200 | 94.2 ms | 91.6–97.7 | 0 / 200 | 104 | none | – | – |

RTT (client SYN → SYN-ACK): median 88.4 ms (p10 84.9, p90 93.0).

**Path checks (pilot and every counted connection):**
- The server advertises MSS 1240.
- The ClientHello (OpenSSL 3.5.5 default, X25519MLKEM768 + X25519 key shares, 1,555 B record) left as **2 segments, 1,228 + 327 B, on 800 / 800**.
- The server negotiated X25519MLKEM768.
- In base, the server's partial ACK arrived at the client a median 3.1 ms after 1 RTT. The server's own BPF observer timed it microseconds after the head arrived, so these are the server kernel's ACKs and not a proxy's.

**Mechanism:**
- **Base:** the partial ACK reaches the client, which leaves one segment outstanding. The client's tail-loss probe then comes 389 ms after the head, 211 ms later than 2·RTT.
- **ack_hold2:** the server stole that one ACK on every drop trial. Two segments stayed outstanding, and the probe fired 186.5 ms after the head, **9.8 ms past 2·RTT**: the `tcp_rto_min`-sized wait is gone.
- Both arms recovered by TLP on 200 / 200 drop trials, with no RTOs.
- The penalty of one lost tail segment fell from **386.8 ms to 182.1 ms** over each arm's own control. That is **204 ms saved per loss event**, about 2.3 RTTs on this path.

**Controls:**
- In 104 of the 200 ack_hold2 controls, the head arrived far enough ahead of the tail that the server sent, and ack_hold2 withheld, a partial ACK.
- This cost nothing measurable: the median was +0.4 ms, and equivalence within ±2 ms passed.
- In base controls, the same early ACK reached the client in 89 of 200 trials.

## Example timelines (client pcap on lima0; ms from the client's SYN)

The full packet lists are in `data/devbox-realserver/timelines.txt` and the pcaps in `data/devbox-realserver/pcap/`. Each example is the drop trial nearest its cell's median.

**Base, drop** (`b030_12_base_D_36117`, RTT 89.2 ms):
```
   90.25  C>S  ClientHello head (1228 B)           [tail stolen locally]
  182.86  S>C  ACK 1228   <- the server's partial ACK
  481.18  C>S  tail (327 B), tail-loss probe       (391 ms after the head)
  570.82  S>C  ACK 1555 + ServerHello flight        ServerHello 480.6 ms after the head
```

**ack_hold2, drop** (`b025_12_ack_hold2_D_45361`, RTT 86.6 ms):
```
   87.82  C>S  ClientHello head (1228 B)           [tail stolen locally]
           --  (the server's partial ACK withheld by ack_hold2: nothing arrives)
  273.90  C>S  tail (327 B), tail-loss probe       (186 ms = 2.15 RTT after the head)
  364.01  S>C  ACK 1555 + ServerHello flight        ServerHello 276.2 ms after the head
```

**Controls** (`b030_07_base_C_55193`, `b003_00_ack_hold2_C_42532`): head and tail are sent back to back. The full ACK and the ServerHello flight arrive at 93.8 ms (base) and 94.1 ms (ack_hold2; a partial ACK was withheld in this trial).

## What this adds

- **First real-server evidence.** Until now ack_hold2 had run only in the netns lab. On a real server kernel, over a real relay path with a real tunnel MTU, it behaved exactly as the lab model predicts:
  - it withheld one ACK, every time it should;
  - the client probed at 2·SRTT instead of after the extra `tcp_rto_min`-sized wait;
  - the per-event penalty roughly halved, with no cost to undisturbed handshakes.
- **Deployment note (found while preparing this test).** The tc programs assumed an Ethernet header. On an L3 device such as a TUN or WireGuard interface they would have parsed nothing and silently done nothing. The `-DPQTC_L3` build (PR #35) fixes that. It was verified here: the ClientHello was parsed on 800 / 800 connections and the withhold fired on 200 / 200 drop trials.

## Limitations

- **One path:** a DERP relay at an RTT of about 88 ms, inside a WireGuard tunnel with MTU 1280. This is not a CDN edge and not the open internet. The server sat behind tailscaled, whose TUN offloads (GRO/GSO) were left as configured.
- **One vantage point and one client stack:** Linux 7.0 with Python/OpenSSL 3.5.5, behind the Mac's NAT. macOS, Windows and Android clients were not tested.
- **Forced loss:** only our own tail segment, once per connection. This measures the per-event penalty, not how often it happens or the population-mean effect. Test 2 is the population test.
- **One run of about 14 minutes:** a single time of day and a single DERP region.
- **A test rig, not production:** one server process per connection (`pqbench-core server`), with the tc program scoped to a single port.
- **Deviations from the frozen plan:** none in the definitions, the analysis or n.
  - Operational notes: the pilot fixed two tooling bugs before freezing (the bpffs pin directory, and Python 3.14's X509-strict flag rejecting the rcgen test chain).
  - The connect port was 18443, opened for this test by an ACL grant the owner added.

## Cleanup

- **Devbox:** the tc filters were detached from tailscale0, and the clsact qdisc that `rs_tc.py` had created was removed, so only fq_codel remains. The bpffs pins were removed. The serve loop, the server-side tcpdump and the `rs-test1` tmux session were stopped. Nothing listens on 18443.
- **VM:** no filters are left on lima0, and `gso_max_segs` was restored.
