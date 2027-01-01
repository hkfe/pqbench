# PRELIMINARY: client-only ChangeCipherSpec tail sentinel on the real internet

**Status: PRELIMINARY / exploratory. Not pre-registered. One Linux client, one vantage point, n small.**
Run 2027-01-01 from the Lima VM `pqbench` (Linux 7.0, Python 3 + OpenSSL 3.5, stock TCP: `tcp_rto_min` 200 ms,
SACK/RACK/TLP defaults) over the Mac's vzNAT path (`lima0`, TSO/GSO off, `gso_max_segs` 1 during the run, restored to
65535), the Mac on home Wi-Fi in Ireland. Idea: WILD-IDEAS.md #1 (the `tail_guard` / `guard_ccs` arm of DESIGN §13.42,
tested here client-only against real servers).

> **Read this first (path artifact).** On this vantage point (Mac vzNAT path), adding the sentinel made the
> ClientHello **head get lost on the path in 41 % of sentinel connections** (C/D: about 1 %). See §4. Headline numbers
> are therefore given two ways:
> - **All connections, artifact included: tail-loss penalty with the sentinel is a median 32 ms** (H − C, 202 sites),
>   against 252 ms without it (D − C, 227 sites).
> - **Clean subset (head not lost, chosen post hoc): median 30 ms** (H − G, 141 sites; 140 / 141 sites faster,
>   median saving 224 ms).
> - On loss-free handshakes the artifact made the sentinel cost a median **+16 ms** (G − C) on this path.

## What ran

- **Sites:** Tranco 382KL ranks 1–300 (`scripts/realnet/tranco-382KL-top1000.csv`, the REALNET list), IPv4. 227 sites gave
  a valid control handshake (the rest: unreachable, no IPv4, or both name forms failed).
- **Per site, 4 conditions × 2 connections** (C1 picks the host name; the rest rotated by rank):
  - **C** control;
  - **D** our own ClientHello tail segment dropped once, locally (the unchanged `rn_drop.bpf.c` of REALNET-MEASUREMENT);
  - **G** sentinel: the ClientHello written with `MSG_EOR`, `TCP_NODELAY` set, then the 6-byte TLS 1.3 dummy
    `change_cipher_spec` record (`14 03 03 00 01 01`) in its own `sendmsg`;
  - **H** sentinel + tail dropped.
  All four use the same client code (`ssl.SSLObject` over `MemoryBIO`, TCP_NODELAY), so C and G differ only by the
  sentinel. In G/H OpenSSL's own compat CCS is stripped from later flights when the server answered TLS 1.3
  (ServerHello or HRR): **exactly one CCS per connection** (checked: 903/903 sent early; 762 later ones stripped).
- **Politeness:** as REALNET: one connection at a time, ≥ 1 s apart, no HTTP request, handshake + close_notify only.
  1,837 connections in 40 min (8 per site instead of REALNET's 4).
- **Code:** `scripts/realnet/run_sentinel.py` (reuses `run_realnet.py`'s pacing, BPF drop and capture),
  `scripts/realnet/analyse_sentinel.py`.

```sh
# in the VM (after git pull of proto/prelim)
sudo python3 scripts/realnet/run_sentinel.py --iface lima0 --bind-device --out ~/realnet/sentinel-main --start 1 --stop 300 --reps 2
sudo python3 scripts/realnet/analyse_sentinel.py ~/realnet/sentinel-main
```

Data: `sentinel/` (summary, per-site CSV, gzipped per-connection CSV and raw JSONL, run metadata, sample pcap timelines,
the diagnostic runs and scripts). Pcaps (21 MB) stay on the VM in `~/realnet/sentinel-main/pcap`.

## Results

### 1. Is the sentinel tolerated?

| site class (from the control) | sites | C fail | D fail | G fail | H fail |
|---|---|---|---|---|---|
| TLS 1.3, X25519MLKEM768 | 157 | 2/316 | 0/314 | 0/314 | 2/314 |
| TLS 1.3, classical | 34 | 1/69 | 0/68 | 0/68 | 0/68 |
| TLS 1.3 via HelloRetryRequest | 8 | 0/16 | 0/16 | 0/16 | 0/16 |
| **TLS 1.2** | 28 | 1/57 | 0/56 | **48/56** | **48/56** |

- **TLS 1.3 servers (199 sites, HRR included): no sentinel-caused failures** in 766 guard connections. The 2 H failures
  are one site (ozon.ru, RST on both H, G fine): an RST after a drop, not obviously the sentinel; unexplained.
- **HRR sites (8) completed every time**, with the one-CCS rule kept across the HRR.
- **TLS 1.2 servers reject it: 24 of 28 sites** fail both G and H: `unexpected_message` alerts (17 sites),
  `handshake_failure` (4), silent close (2), RST (1). 4 TLS 1.2 sites tolerated it. As WILD-IDEAS H2 predicted, **a
  client must only send the sentinel when it has evidence the server speaks TLS 1.3** (e.g. an HTTPS RR, a cached
  ticket, an earlier visit) or retry without it. This is a design requirement, not a footnote.

### 2. Does the server SACK the sentinel?

In the H connections whose ClientHello head was not lost on the path (see §4): **the sentinel was SACKed in 261 / 262**
(the one exception: a server without SACK permitted). The SACK arrived a median 3 ms after one RTT
(p10 −3, p90 +11 ms, measured from the head's send time).

### 3. Recovery time

Kernel counters per connection (tail-dropped conditions, head not lost):

| | n | TLP fired | SACK/RACK (no TLP, no RTO) | RTO | tail retransmit after head, median | in RTTs |
|---|---|---|---|---|---|---|
| D (no sentinel) | 452 | 450 | 0 | 4 | 258.5 ms | 10.1 |
| H (sentinel) | 262 | 6 | 255 | 2 | **37.8 ms** | **1.55** |

Per-site penalty (median ServerHello arrival, drop minus no-drop; `guard` uses only connections without the path
artifact):

| class | sites base / guard | base D−C: p25 / **median** / p75 | guard H−G: p25 / **median** / p75 | H−C median | RTT median |
|---|---|---|---|---|---|
| all | 227 / 141 | 244 / **252** / 302 ms | 25 / **30** / 49 ms | 30 | 25 |
| TLS 1.3 PQ | 157 / 113 | 242 / **248** / 268 | 24 / **27** / 41 | 28 | 22 |
| TLS 1.3 classical | 34 / 22 | 264 / **353** / 514 | 49 / **86** / 161 | 90 | 76 |
| HRR | 8 / 5 | 243 / **249** / 376 | 24 / **26** / 29 | 26 | 21 |

- **Paired sites (141): the sentinel cut the tail-loss penalty at 140 / 141 sites, median saving 224 ms**
  (p10 208, p90 338). The base penalty (252 ms median) replicates REALNET-MEASUREMENT (252 ms).
- Penalty with the sentinel ≈ 1.2–1.5 RTT, as WILD-IDEAS #1 predicted (RTT + RACK reorder window).
- 3 sites still paid ≥ 2·RTT + 100 ms with the sentinel: windows.net (811 ms), f5.com (236), trbcdn.net (357).
  Not inspected.
- Using **all** H connections, artifact included: H − C median 32 ms over 202 sites. Even when the path also lost
  the head, the sentinel's SACK drove a fast recovery (example in `sentinel/timelines-sample.txt`, `0001_H2`).

### 4. A path artifact on this vantage point: with the sentinel, earlier segments get lost

In **41 % of G and H connections the ClientHello head (and in G often the tail) was lost on the path**. Only the last
packet, the sentinel, got through. C and D lost the head in only 5 and 2 of about 450 connections. Nothing in our code drops
the head. What we checked (all in `sentinel/`):

- A gap between the ClientHello and the sentinel does **not** help: top 12 sites, 33 G connections each,
  head lost in 16 (gap 0), 21 (1 ms) and 18 (5 ms). C: 0 of 99. Something upstream therefore holds the segments for more
  than 5 ms and drops them when the extra record arrives.
- **VM → Mac host (vmnet bridge, no NAT): no loss** (3 / 3 G clean, `cli.py` / `raw.py`).
- **Mac itself → the same servers (no VM, no vmnet NAT; replayed OpenSSL hybrid ClientHellos, `macprobe.py`,
  `TCP_CONNECTION_INFO` retransmit counters): C 0 / 18, G 1 / 18 with retransmissions.** That one case
  (cloudflare.com, 2 segments resent = head + tail) looks like the same effect, but it is rare.
- So the effect is mostly in the Mac's vzNAT/vmnet NAT path, maybe with a smaller share further out (the home
  router or ISP). We could not capture on the Mac's Wi-Fi (no root), so **where exactly it happens and why is not
  established.** It does matter for deployment: any NAT or middlebox that does this would make the sentinel cost
  about an RTT on loss-free handshakes (here G − C: median +16 ms, p75 +36 ms).

## What this suggests

- The mechanism works client-only on today's internet: real TLS 1.3 servers, CDNs included, SACK the sentinel
  immediately, and the client's RACK repairs a lost tail in about 1.5 RTT instead of TLP's 2·SRTT + 200 ms. In this
  sample that saved about 224 ms per tail loss with no server change.
- It is **not deployable unconditionally**: TLS 1.2 servers reject it (24 / 28 here), so it needs a TLS-1.3-evidence
  gate or a fallback retry.
- The head-loss artifact needs an answer before any claim about loss-free cost. The next step is a capture on the
  Mac's uplink, or a client on a different vantage point (bare-metal Linux, not NATed).

## Limits, and what this does NOT show

- **Exploratory, not pre-registered;** the analysis (clean subset, artifact classification) was chosen after looking
  at the data. One Linux client (OpenSSL 3.5 via Python), one vantage point (home Wi-Fi, Ireland), through the Mac's
  vzNAT path. Anycast means one PoP per provider.
- n = 2 connections per condition per site. The "clean" guard estimate uses 141 of 227 sites and is selected on a
  path artifact that we assume is independent of the server's behaviour. That assumption is untested.
- Forced single tail loss only: no burst loss, and no case where the sentinel is lost as well (the lab's GE results say
  it keeps about half the gain).
- Nothing about browsers (Chrome/Firefox would need to change their TLS write path), QUIC, or the server-side cost
  when only the sentinel is lost.
- The recovery mechanism is inferred from global netstat counters (TLP/RTO deltas on an otherwise idle VM). The
  runner's list has no SACK-recovery counter.

