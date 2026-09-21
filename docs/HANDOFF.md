# pqbench — context handoff

**What this is:** the single orientation document for `pqbench` — state, datasets, verdicts, the
competition situation, the ordered next actions and the traps.
**For:** a person or a fresh AI session picking this project up cold.
**Written:** 2026-09-21 evening, with the recovery-arms sweep still running.
**Read this file first, then §2.1's reading order.**

> **LIVE RIGHT NOW (as of writing): a sweep is in progress.** `results-arms.db`, `run_id 1`,
> status `running`, started 16:46 UTC, **7,904 of ~11,000 executions** done at the time of writing
> (20 blocks verified `ok`, 0 failures).
> **It is a latency benchmark.** Do not `cargo build`, `cargo test`, `cargo clippy`, `pytest`, or start any load
> generator on this machine until it finishes — a previous agent contaminated a run by rebuilding
> the binary alongside it. Reading files and small read-only SQLite queries are fine. Check with
> `.venv/bin/python -m pqbench list-runs --db results-arms.db`.

---

## 1. Orientation (read this paragraph even if you read nothing else)

`pqbench` asks one question: **what does post-quantum cryptography cost TLS 1.3 on the network,
as opposed to in the CPU?** A post-quantum ClientHello carries a 1216-byte ML-KEM-768 key share,
and an ML-DSA-44 chain grows the server's first flight from ~750 B to ~7.8 kB at depth 1 (and past
the 14,480-byte initial congestion window at depth 3 — **not** at depth 1, which is all any dataset
here has; the largest flight measured is 7,789 B = 53.8 % of the window). So both may cost extra
*packets*, and extra packets cost retransmissions and timeouts on a lossy
link. The harness preserves packet boundaries end to end: a Rust core (`pqbench-core`,
rustls 0.23.45 + aws-lc-rs 1.18.1) performs exactly **one** instrumented handshake per process
and prints a JSON `TrialResult`; a Python orchestrator (`pqbench`) drives thousands of those
across a grid of two Linux network namespaces joined by a veth pair with configurable **MTU**,
latency, jitter and per-direction loss, verifies each emulation block with `ping`, captures every
trial with `tcpdump`, and stores everything in SQLite.

**Why it exists:** the student is entering the **Stripe Young Scientist** competition, whose brief
requires a **new algorithm or a substantial, novel improvement** to an existing one. A measurement
study does not qualify, and the measurement result is already published by three other groups
(§6). Everything here exists to (a) locate a real bottleneck in post-quantum TLS and (b) optimise
it substantially. The measurement work is the evidence base for the optimisation, not the entry.

**The three things that have changed most recently, if you last read this file before 2026-09-21:**

1. The **segmentation validity gate has been executed and it PASSED** (it used to be flagged here
   as never-run, and `README.md` and `docs/STRIPE-YOUNG-SCIENTIST.md` have both been corrected).
   Drop granularity is verified at **1 MSS in both directions** — but the gate wrote no log and the
   captures it measured are gone (§3.2), so the pass is *recorded*, not re-derivable. Re-run it with
   its output captured: §7 action 7.
2. **`cliff.db` exists and carries the project's strongest result** — the MTU/packet-boundary
   experiment (§3.2), now written up in full in **`docs/RESULTS-CLIFF.md`** with every number
   re-derived from the database and its query printed. This, not run 1, is the result to lead with.
3. **`results-arms.db` is the optimisation experiment and it is mid-flight** (§3.3).
4. **`docs/STRIPE-YOUNG-SCIENTIST.md` exists** — the competition-facing argument. It is the document
   a judge reads; this file is the document an engineer reads.
5. **There is a real provenance defect: `cliff.db`'s 4,500 pcaps have been overwritten** by the arms
   run, because `pcap_path` is derived from `run_id` and `run_id` restarts at 1 in every database
   (§3.2, §8). Pcap-*derived columns* are unaffected. Fix it before the next sweep.

---

## 2. Map of the repository

Everything lives at `/home/heliosfr/pqbench` on the **WSL2 filesystem** (Ubuntu, kernel
6.18.33.2-microsoft-standard-WSL2, Python 3.14.4 in `.venv`). Verified against the tree on
2026-09-21. **Two commits, both on `main`:** `7f2e4e2` "pqbench: post-quantum TLS handshake benchmark
harness" (the first phase) and **`de57e00`** "MTU cliff experiment, ML-KEM-768 bottleneck survey, and
the recovery-arm optimisation" (2026-09-21 19:39, 48 files, +6,977 / −548 — the second phase:
recovery arms, MTU axis, schema v3, `rto.rs`, the bottleneck survey and this documentation set).
Remote: `h1kv/pqbench`, private.

> **Reproducibility caveat on the in-flight run.** `runs.git_commit` on `results-arms.db` records
> **`7f2e4e2`**, which does **not** contain `rto.rs` — the sweep was started before the second phase
> was committed. The code it is actually running is what `de57e00` now contains, but the dataset does
> not say so. Note it in `docs/RESULTS-ARMS.md` when writing the run up; do not let a reader resolve
> `runs.git_commit` and conclude the intervention does not exist.

### 2.1 Reading order

| # | File | Lines | Why |
|---|---|---|---|
| 1 | `docs/HANDOFF.md` | (this) | state, datasets, next actions |
| 2 | `docs/STRIPE-YOUNG-SCIENTIST.md` | 671 | **the competition entry's argument**: the seven-link chain, what is claimed as novel, against which prior art, and ten stated limitations. **Where that document and this one disagree about what is being claimed, it wins — it is the entry** |
| 3 | `docs/RESULTS-CLIFF.md` | 1289 | **the strongest result, re-derived with its queries**: the MTU/ClientHello-boundary run. Seven verdicts, the fast-retransmit measurement, the recovery decomposition, five threats to validity including the pcap provenance defect, a twelve-block query appendix |
| 4 | `README.md` | 570 | operator's guide: setup, build, sweep, the sudo model, every measured column, troubleshooting |
| 5 | `docs/RESULTS-RUN-1.md` | 943 | run 1's verdicts, every number re-derived from the DB with a provenance tag, §5 = the validity threat in full |
| 6 | `docs/MLKEM768-BOTTLENECKS.md` | 395 | the bottleneck survey: which popular ML-KEM performance claims are true, which are ML-DSA's, which are unsourced. **Read before repeating any number about PQ cost.** Its §3.2 holds the authoritative run-1 time budget |
| 7 | `docs/RESEARCH-DIRECTION.md` | 550 | prior art, why a measurement study is not a contribution, HS-RTO and FLARE-minimal. **Its §1 and §4 are partly superseded** — read its own banner and §4 "Known-broken" below before quoting a number from it |
| 8 | `docs/SPEC.md` | 403 | what was originally asked for |
| 9 | `docs/DESIGN.md` | 1995 | **the contracts.** Every interface, CLI shape, DB column, and §13's decisions log |
| 10 | `docs/IMPLEMENTATION-NOTES.md` | 1921 | every deviation from the design and every bug found and fixed, with evidence |
| — | `docs/research/*.md` | 1047 / 782 / 720 | pre-build research: netns+netem mechanics, pcap analysis, rustls API |
| — | `docs/SETUP-WSL.md` / `docs/SETUP-MACOS.md` | 1448 / 667 | only if standing up a machine; and what a Mac cannot do |

**§13 of `DESIGN.md` holds the decisions log.** Entries you cannot work here without: **§13.1**
(`latency_ms` is the *round-trip* target, split half per direction), **§13.2** (warm-up = first N
*executions* of a cell after shuffling), **§13.4** (capture point is `veth-c` post-qdisc, so pcap
retransmit counts are lower bounds), **§13.6** (the ClientHello offers exactly one key share),
**§13.7** (`server_flight_bytes` = total bytes read during the handshake), **§13.13**
(`trials.kex_group` holds the *config* name), **§13.20** (RTT verification uses the ping median),
**§13.29** (ping reply lines are quantised), **§13.30** (the loss-probe deadline), **§13.31** (the
one-segment-per-skb guard). When code and design disagree, the design wins (§9).

### 2.2 Top-level tree (verified)

| Path | What it is |
|---|---|
| `README.md`, `Makefile`, `pyproject.toml` | operator's guide; targets `venv build-core test-core certs test check-env check-env-full smoke sweep sweep-dry-run analyse list-runs watch watch-lan watch-demo clean`; the package + console script |
| `sweep.yaml` | the 15,000-trial default grid (latency {0,20,50,100,200} × loss {0,0.5,1,2,5} × 3 kex × 2 certs × depth 1 × 100 reps, `mtu: 1500`) |
| `sweep-cliff.yaml` | the MTU-boundary grid: `mtus: [1500,1450,1400,1360,1280]` × latency {20,100} × loss {0,0.5,1,2,5} × 3 kex × **`cert_profiles: [ecdsa_p256]`** × 30 reps |
| `sweep-arms.yaml` | the optimisation grid: `recovery_arms: [base, rto_low]`, `rto_min_us: 8000`, full latency/loss grid × **`kex_configs: [hybrid]`** × 2 certs × 100 reps |
| `sweep-smoke.yaml` | 30-trial end-to-end smoke grid (~25 s) |
| `results.db` | **77 MB. TWO runs — see §3.1. `run_id 1` = pre-fix, `run_id 2` = post-fix and aborted. Always filter by `run_id`** |
| `results.db.bak` | the pre-migration (schema v2) copy of the above. Gitignored |
| `cliff.db` | 19 MB, the MTU-boundary dataset (§3.2) |
| `results-arms.db` | 23 MB and growing — **the sweep in flight** (§3.3) |
| `smoke.db` + `*.calibration.json` | the smoke run and the duration-model calibration. **`smoke.db` is still schema v2 and current code will refuse to open it** (§8) |
| `runs/1/pcaps` (143 MB), `runs/2/pcaps` (37 MB) | one nanosecond-precision pcap per trial. **`runs/1/pcaps` is shared by every database's `run_id 1`** and currently holds the *arms* run's captures, having overwritten `cliff.db`'s (§3.2). Safe to delete once analysed — every number is already in the DB — but check which run's files you are looking at |
| `figures/smoke/` | the five figures for the *smoke* run only. **No real run has had its figures rendered** |
| `data/` | the shipped artefacts (the only outputs not gitignored): `run1-results.db.gz` (4.8 MB), `cliff-results.db.gz` (1.5 MB), `smoke-figures/*.csv`, `README.md` |
| `fixtures/certs/{ecdsa_p256,mldsa44}/depth{1,2,3}/` + `manifest.json` | generated chains. Runtime-generated, gitignored |
| `scripts/wsl-expose.ps1` | Windows-side, elevated: netsh portproxy + firewall rule so another device can reach `pqbench watch` |
| `tests/` | 20 files, **742 test functions → 878 tests** after parametrize |
| `.venv/` | **always use `/home/heliosfr/pqbench/.venv/bin/python`** |

### 2.3 `docs/`

`RESULTS-RUN-1.md`, `RESULTS-CLIFF.md`, `RESEARCH-DIRECTION.md`, `MLKEM768-BOTTLENECKS.md`,
`STRIPE-YOUNG-SCIENTIST.md`, `SPEC.md`, `DESIGN.md`,
`IMPLEMENTATION-NOTES.md`, `SETUP-WSL.md`, `SETUP-MACOS.md`, `DASHBOARD-DESIGN.md` (970),
`DEPENDENCIES.md` (56), `LIST-GROUPS.json` (a captured `pqbench-core list-groups`),
`research/{netns-netem,pcap-analysis,rust-api}.md` + `research/pcap_analysis_prototype.py`
(throwaway, superseded by `pqbench/capture.py`), and `qa/` — **27** dashboard QA screenshots.

> `docs/STRIPE-YOUNG-SCIENTIST.md`, `docs/RESULTS-CLIFF.md` and this file were written in the same
> documentation pass (2026-09-21 evening) and reconciled against each other and against the
> databases afterwards. **`docs/RESULTS-ARMS.md` does not exist yet** — it is where the in-flight
> arms run's results go (§7 action 4). `docs/RESULTS-RUN-2.md` is a *different* document that also
> does not exist: the post-fix re-run of run 1's full grid (§7 action 9). Do not conflate them.

### 2.4 `pqbench/` (the orchestrator)

| Module | Role |
|---|---|
| `cli.py` | every subcommand; `check-env` including the root self-test, `_selftest_drop_granularity()` (**the validity gate**) and the pure `first_pass_gaps` / `observed_mss` classifiers |
| `commands.py` | typed wrapper around every external command (`ip`, `tc`, `ethtool`, `tcpdump`, `ping`, `sysctl`) |
| `netns.py` | `NamespaceManager` (namespaces, veth, **`set_mtu`**, offloads, `verify_segmentation()`, `SEGMENTATION_GUARD_ID = "one_segment_per_skb/v1"`), `NetemController` |
| `profiles.py` | network profiles, the half-delay/per-direction-loss arithmetic, `MTU_RANGE = (1280, 1500)`, `effective_mss()` |
| `runner.py` | one trial: server → READY → tcpdump → client → collect → analyse → store |
| `sweep.py` | `SweepConfig` (YAML validation, `mtu` scalar **and** `mtus` list), the shuffled plan, resume, the duration model |
| `environment.py` | environment capture and the resume-time drift comparison |
| `capture.py` | pcap decode and flow analysis (`PcapFrameReader`, `FrameDecoder`, `TcpFlowAnalyzer`) |
| `codenames.py` | **single source of truth** for display labels/colours/descriptions — now **four** configs |
| `storage/` | `schema.sql`, `models.py`, `repository.py` (**`SCHEMA_VERSION = 3`**). All SQL lives here |
| `analysis/` | `queries.py` (numpy only — no pandas, no SQL): `ConditionQueries`, **`ArmQueries`** (base vs rto_low), **`BoundaryQueries`** (the MTU/split-state pooling); `plots.py` (five figures + `fig6_recovery_arms`) |
| `dashboard/` | `server.py` (stdlib HTTP, read-only), `data.py`, `demo.py`, `static/index.html`. **MTU- and arm-blind** — it shows neither (§8) |

### 2.5 `pqbench-core/` (the Rust core)

`Cargo.toml`, `Cargo.lock`, `build.rs`, `README-BUILD.md`, `tests/loopback.rs`, and `src/`:
`main.rs` (CLI), `config.rs` (kex/cipher/group mapping), `transport.rs`, `counting.rs` (the
`CountingStream` that yields wire bytes *below* TLS), `tcpinfo.rs` (`TCP_INFO`, the authoritative
retransmission counter), **`rto.rs` (new — the recovery arm; read its module doc, it contains the
whole non-obvious mechanism)**, `result.rs`, `error.rs`, `certs.rs` (rcgen, including ML-DSA-44),
`handshake/{mod,client,server}.rs`. **58 Rust tests** (46 unit + 12 loopback). The release binary
was last built 2026-09-21 14:25 — the arms sweep is running against **that** binary, so do not
rebuild it until the sweep ends.

---

## 3. The three datasets — and exactly what each can support

### 3.1 `results.db` — run 1 (the full grid) **and** run 2 (an aborted post-fix partial)

| | `run_id 1` | `run_id 2` |
|---|---|---|
| status | `finished`, 2026-09-20 18:51→21:53 (3 h 02 m 35 s) | **`aborted` (KeyboardInterrupt)**, 2026-09-21 12:13→13:01 |
| trials | 15,000 (1,500 warm-ups), **0 failed** | 4,033 (420 warm-ups), 0 failed |
| blocks verified | 25/25 `ok` | 7/7 `ok` |
| segmentation | **PRE-FIX** (`runs.notes` has no guard tag) | **POST-FIX** (`segmentation_guard=one_segment_per_skb/v1`) |
| coverage | the whole grid | 7 lossy cells only: (20 ms, 0.5/1/5 %), (50 ms, 2/5 %), (100 ms, 1 %), (200 ms, 2 %); the 20 ms/5 % cell is partial (433 of 600). No 0 % loss, no 0 ms |

> ### ⚠ RUN 1 IS PRE-FIX DATA. STATE THIS WHEREVER RUN 1 IS CITED.
> `net.ipv4.tcp_min_tso_segs` defaulted to 2 on this kernel, so `tcp_tso_autosize()` put two
> segments in every skb, and netem's qdisc runs *before* `validate_xmit_skb()` splits a GSO skb —
> one configured "per-packet" drop therefore deleted **2 MSS**. Measured over the whole finished
> run with `cli.first_pass_gaps`: of 1,004 trials with exactly one `netem_drops_s2c` and none c2s,
> 80 had a measurable first-pass hole — **50 of exactly 2 MSS, 30 of exactly 1 MSS, 0 ragged =
> 1.625 MSS per drop** (`RESULTS-RUN-1.md` §5.2, Appendix A8). Earlier partial slices gave
> 26-of-39, 19-vs-20, 13-vs-26, 1.67× — **quote 50/30 and 1.625×, not those.** The c2s direction
> is entirely ragged, so the defect is confined to s2c: the direction carrying the post-quantum
> bytes. **Consequence: this halves sensitivity to packet-count differences.** The certificate
> result (a ~4-segment difference, z = 5.75) survives. The key-exchange result (a ~1-segment
> difference) **must be reported as "NOT RESOLVED", never as "no effect".**

**Can support:** the certificate finding; the shape of the RTO cost; the zero-retransmissions-at-
0 %-loss baseline (which is the arms experiment's kill switch, §3.3); a pre-/post-fix comparison
against `run_id 2`.
**Cannot support:** any claim that post-quantum *key exchange* has no network effect. Any
per-packet-loss claim at 1-MSS resolution.

### 3.2 `cliff.db` — the MTU/packet-boundary experiment. **The project's strongest result.**

> **Full write-up: `docs/RESULTS-CLIFF.md`.** Every number below is re-derived there from the
> database with its query printed, plus three findings that are not in this summary: the
> fast-retransmit failure measured directly rather than argued (0 of 69 vs 30 of 72 duplicate-ACK
> rates by drop direction, z 6.04), `tcpi_total_rto` being a SYN-phase counter here rather than the
> timer discriminator `sweep-cliff.yaml` pre-registered, and a second larger target — 43.60 % of all
> connect time on lossy links goes to the 1 s initial SYN RTO. **Cite that document, not this
> section, when a number matters.**

4,500 trials (750 warm-ups, 3,750 measured) in 56 m 58 s, **1 failure** — a warm-up,
`server_timeout`, at MTU 1360 / 20 ms / 5 % / `pq_only`, which is *not* the grid's hardest cell
(that is 1280 / 100 ms / 5 %). 50/50 blocks verified `ok`. Collected **after**
the segmentation fix, with the gate passed. Design: MTU {1500,1450,1400,1360,1280} × latency
{20,100} × loss {0,0.5,1,2,5} × 3 kex, **certificate held constant at `ecdsa_p256` depth 1**, so
the key exchange is the only thing that varies.

**Findings.** Measured ClientHello sizes — re-verified in this DB, byte-exact in all 15
kex×MTU groups — are **220 B (Sparrow), 1372 B (Falcon), 1404 B (Osprey)** against an effective
MSS of **MTU − 52**, with the SYN's advertised MSS = MTU − 40 (1460/1410/1360/1320/1240). Crossing
points confirmed on the wire by the c2s packet count: **Osprey splits below MTU 1456** (7 → 9
frames at 1450), **Falcon below 1424** (still 8 frames at 1450, 9 at 1400), **Sparrow never
splits** at any tested MTU. Pooling on **split state** rather than MTU: when a post-quantum
ClientHello occupies **two** segments the retransmission rate rises from **8.50 % (n=600) to
11.93 % (n=1400), +3.43 pp, 95 % CI ±2.80, z = 2.40, SIGNIFICANT**; the classical control over the
same MTU range moves **−0.75 pp (z = −0.34)**, i.e. flat. Difference-in-differences **+4.18 pp**.
Falcon is the cleanest single demonstration: at MTU 1450 it still fits one segment and sits
**1.0 pp below** its own 1500 baseline; at 1400 it splits and goes **+2.0**, then **+4.5** at 1360
and **+3.0** at 1280. **The sign flips exactly at the packet boundary.**

**Mechanism (this is the contribution's hinge).** The ClientHello is the only flight in the
handshake that **cannot use fast retransmit**: fast recovery needs duplicate ACKs, duplicate ACKs
need data following the gap, and the ClientHello is the first thing on the connection so there is
none. Every ClientHello loss therefore falls back to a **retransmission timeout**. Measured on
this rig that timeout is `SRTT + max(2·SRTT, 200 ms)`: **p50 224 ms at 20 ms RTT and 304 ms at
100 ms RTT — not the 200 ms floor commonly quoted** (read back on 3,652 of 3,750 measured sockets).
Across `cliff.db`'s lossy trials, loss recovery accounts for **21.68 % of all handshake time**,
concentrated in **9.90 % of trials**. **Careful with "230 ms":** 229.78 ms is those trials' median
*total* handshake, not the median *cost* of the recovery, which is **129.00 ms** — 133 of the 297
affected trials lost a SYN and paid for it in `tcp_connect_ns`, which `handshake_ns` excludes.
**Quote 129 ms as added latency.** Timer-driven recovery alone is 3.50 % of trials and 13.98 % of the
time, at a median 305 ms.

**Mechanism, measured rather than argued.** Of the 164 trials whose handshake was delayed by a loss,
`dup_ack_count > 0` in **0 of 69** client→server (ClientHello-direction) losses against **30 of 72**
server→client losses: **+41.67 pp, z 6.04**. Same rig, same trials, same counter — the asymmetry is
the protocol's. **Do not use `tcpi_total_rto` as the timer-vs-fast discriminator**: in this dataset it
is > 0 on 135 client trials of which **133 are SYN-phase**, and **zero on 160 of the 164
handshake-phase-loss trials**. `sweep-cliff.yaml` pre-registered it and that criterion fails as
written; `RESULTS-CLIFF.md` §3.6 explains why, and the substantive claim survives on two
measurements that do not use it.

**Validity evidence in-DB:** the guard's own read-back identical in all 50 blocks
(`tcp_min_tso_segs=1` both namespaces, `gso_max_segs=1` both veths, `verified:true`); zero oversized
frames at every MTU (max frame = MTU + 14 exactly, 0 violations in 4,500 trials); a small one-sided
`netem_pkts − packet_count` residual (0 in 3,592 of 3,750, 1 in 151, 2 in 7, never negative);
`capture_ok` on 4,499 of 4,500. 61 trials carry a `FLIGHT_MISMATCH`
capture flag and 19 an `ICMP_SEEN`; `FLIGHT_MISMATCH` is **zero at 0 % loss** and rises
monotonically with loss (5/6/15/35 at 0.5/1/2/5 %), i.e. it tracks retransmission, not a bug —
but do not cite a per-trial `server_flight_bytes` from a flagged row.

> ### ⚠ THIS RUN'S 4,500 PCAPS NO LONGER EXIST.
> `cliff.db`'s `pcap_path` points at `runs/1/pcaps/`, but that path is derived from `run_id` and
> **`run_id` restarts at 1 in every database** — so `results.db` run 1, `cliff.db` and the in-flight
> `results-arms.db` all claim the same 4,500 filenames. The arms run has overwritten cliff's
> (`trial-000000.pcap` mtime 17:46:53, `trial-004499.pcap` 18:45:31, both *after* cliff finished at
> 14:43:47). **Every pcap-derived column in `cliff.db` is still valid** — it was computed at capture
> time — so no result is affected. What is lost is the ability to re-derive anything packet-level:
> the drop-granularity gate's 20-of-21 / 27-of-27 figures and the tail-loss-probe explanation are now
> unverifiable. **A naive re-analysis that trusted `pcap_path` would silently read a different
> experiment's packets.** Fix before the next sweep: derive the capture directory per database, and
> refuse to start a sweep into a non-empty capture directory. `RESULTS-CLIFF.md` §5.1.

**Can support:** the packet-boundary effect, the crossing points, the fast-retransmit failure on
the first flight, the RTO-cost decomposition.
**Cannot support:** anything about certificates (held constant), anything at 0 or 50 or 200 ms
RTT (not swept), Condor/ML-KEM-1024 (excluded).

### 3.3 `results-arms.db` — THE OPTIMISATION EXPERIMENT. **In flight. Do not report its results.**

`run_id 1`, status `running`, started 16:46 UTC, **7,904 of ~11,000 executions** (10,000 measured
+ 1,000 warm-ups; 3,947 `base` / 3,957 `rto_low`), 20 blocks verified `ok` so far, 0 failures.
Design: 25 profiles × **hybrid only** × 2 certs × depth 1 × **2 arms** × 100 reps.

* **`base`** — today's behaviour, byte-for-byte unchanged: **no `setsockopt` at all**.
* **`rto_low`** — lowers TCP's retransmission-timeout floor from 200 ms to **8 ms**
  (`TCP_RTO_MIN_US` = 45; 8 ms is the smallest this kernel can express at `CONFIG_HZ=250`, and
  ≤ 4000 µs is `EINVAL`) **for the duration of the handshake only**, restoring the default before
  close.

**The non-obvious part, which is the actual contribution.** Setting the floor on the accepted or
connected socket does **almost nothing**. Linux does not floor the RTO directly — it floors the
RTT-**variance** term (`tcp_rtt_estimator`: on the first sample `rttvar = max(mdev, rto_min)`,
then a quarter-per-window decay), and a connection's first variance sample comes from the
SYN/SYN-ACK exchange, which has already happened by the time `connect()` returns or `accept()`
hands over a socket. Measured with the floor set after `accept`, `tcpi_rto` over successive round
trips: **204000, 156000, 120000, 92000, 72000, 56000 µs — never reaching 8000.** The working
implementation installs the floor **on the LISTENING socket before `accept`** (accepted sockets
inherit it) and on a socket created **before `connect`**, then confirms the read-back. Verified:
effective RTO moves from **204 ms to 12 ms on both peers**. Full derivation: the module doc of
`pqbench-core/src/rto.rs`.

**What it will answer:** whether recovery-speed tuning scoped to the handshake removes a
measurable share of post-quantum loss cost, and at which RTTs. Early partial data at 26 % showed
the 90th percentile at 20 ms latency dropping **50.6 ms → 40.9 ms**, retransmission **rates
unchanged** between arms (the intervention changes recovery *speed*, not loss incidence), and **no
difference at 100/200 ms** where the round-trip term dominates the floor — all as theory predicts.

**SAFETY / KILL SWITCH — not yet read.** Run 1 saw **zero** retransmissions at 0 % loss, so any
spurious retransmission in the zero-loss cells means the lower floor is causing harm. The signal
is `*_tcpi_dsack_dups`. **This has not been checked yet.** It is next action #1 (§7).

**Can support:** nothing yet. Say "in flight" and describe what it will answer.

### 3.4 Codenames (display labels only)

Canonical names `classical | hybrid | pq_only | pq_only_1024` stay exactly as they are in YAML, on
the CLI, in `trials.kex_group`, and in every CSV column and JSON key. `pqbench/codenames.py` is
the single source of truth for label, colour and description.

| Codename | Config | Group | Codepoint | Slot/colour | In experiments? |
|---|---|---|---|---|---|
| **Sparrow** | `classical` | X25519 | `0x001d` | 1, blue `#2a78d6` | yes |
| **Osprey** | `hybrid` | X25519MLKEM768 | `0x11ec` | 2, orange `#eb6834` | yes |
| **Falcon** | `pq_only` | MLKEM768 | `0x0201` | 3, aqua `#1baf7a` | yes |
| **Condor** | `pq_only_1024` | MLKEM1024 | `0x0202` | 4, amber `#eda100` | **no — deliberately excluded** |

*Falcon is the pure post-quantum **key exchange** (ML-KEM-768) and is unrelated to the
FN-DSA/Falcon signature scheme; the codename carries that disclaimer wherever it appears.*
**Condor was added late and is excluded from every experiment on purpose:** its 1568-byte
encapsulation key makes its ClientHello two segments even at MTU 1500, which would confound
*algorithm* with *size* — the exact confound `cliff.db` was designed to break. Adding it to a
grid without saying so would invalidate the boundary result.

---

## 4. Current state — checklist

### Built and verified

- [x] **Rust core** — one handshake per process, nanosecond timings, wire-byte counters,
      `TCP_INFO`, and the recovery arm (`rto.rs`). 58 Rust tests + clippy `-D warnings` + fmt were
      clean before the sweep started.
- [x] **Python orchestrator** — namespaces, veth, **MTU (1280–1500)**, netem, ping verification,
      per-trial capture, SQLite, resume, root re-exec.
- [x] **878 Python tests passing** as of the last run before the sweep started.
      **Do not re-run them now** — the sweep is a latency benchmark.
- [x] **THE SEGMENTATION VALIDITY GATE HAS BEEN EXECUTED AND PASSED.** `check-env --full`'s
      `_selftest_drop_granularity()` drove 1 MiB each way through a 5 %-per-direction link and
      measured first-pass sequence holes: **s2c 20 of 21 gaps single-segment, c2s 27 of 27**.
      `verify_segmentation()` (`tcp_min_tso_segs=1` in both namespaces, `gso_max_segs 1` on both
      veth ends, both read back) took on a real kernel. Zero oversized frames at every MTU.
      The console output was **not** captured to a file, **and the captures it measured have since
      been overwritten** (§3.2), so the 20/21 and 27/27 figures are now recorded rather than
      re-derivable. What *is* re-derivable from `cliff.db` is the guard read-back in all 50 blocks,
      zero oversized frames at every MTU, and a one-sided netem-counter residual. Re-run the gate with
      its output redirected to a file — §7 action 7. **But do not write anywhere that the gate has
      never been run: that was true of an earlier state of this project and is false now.**
- [x] **ML-DSA-44 certificates** end to end (rcgen → rustls → webpki), depths 1–3, both profiles.
      Needs `rcgen` with `default-features=false, features=["aws_lc_rs","pem"]` — the default
      `ring` backend cannot do ML-DSA.
- [x] **Run 1** (15,000 trials, 0 failed, 25/25 blocks) and **`cliff.db`** (4,500 trials, 1 warm-up
      failure, 50/50 blocks), both internally consistent; all three working DBs at
      `PRAGMA user_version = 3`.
- [x] **Smoke path** and the **live dashboard** (`pqbench watch`, read-only, `--demo`), QA'd across
      light/dark/narrow — `docs/qa/` (27 screenshots).
- [x] **Four real bugs found and fixed**, all with evidence in `docs/IMPLEMENTATION-NOTES.md` (§8).

### Built but UNVERIFIED

- [ ] **The whole `rto_low` arm at scale** — verified on loopback and by per-trial read-back, but
      the sweep that tests it is still running and its **safety check (`*_tcpi_dsack_dups` in the
      0 %-loss cells) has never been read**. Until it is, `rto_low` is not known to be harmless.
- [ ] **`results.db`'s hand-migration.** It was migrated in place to schema v3 (backup:
      `results.db.bak`, still v2) and its columns match, but **its `UNIQUE` key was not migrated**:
      it still reads `(run_id, profile_id, kex_group, cert_profile, chain_depth, repetition_index)`
      with no `recovery_arm`, and `idx_trials_condition` also lacks it. Single-arm writes are fine;
      a two-arm run written into `results.db` would collide. Never write arms there.
- [ ] **`run_id 2` in `results.db`** — post-fix, but aborted at 4,033 trials and never analysed.
- [ ] **Figures for any real run.** `figures/` contains only `smoke/`.
- [ ] **No boundary/cliff figure exists.** `BoundaryQueries` is implemented and tested but has no
      `plots.py` renderer; `fig6_recovery_arms` exists for the arms comparison. The *write-up* now
      exists (`docs/RESULTS-CLIFF.md`); it is the **figure** that is missing, and the strongest result
      in the project currently has none.
- [ ] **The pcap directory is not unique per database.** `runs/<run_id>/pcaps/` collides across every
      database, and it has already destroyed `cliff.db`'s captures (§3.2). The *next* sweep will
      destroy the arms run's the same way.

### Known-broken / invalidated

- **Run 1's byte-level loss ran ≈1.63× the configured rate, in correlated pairs, at 2-segment
  granularity.** See the box in §3.1. Every existing check passed at the time because the *wire*
  frames were correctly ≤ 1514 B — they bound the frames, not the skb handed to the qdisc.
- **`smoke.db` is schema v2 and current code refuses to open it.** `check_schema` rejects any
  `user_version` that is neither 0 nor 3, with no automatic migration. `analyse`/`watch`/`list-runs`
  against `smoke.db` will error. Regenerate it (`make smoke`, needs root) or ignore it.
- **`docs/RESEARCH-DIRECTION.md` §1 and §4 are superseded in *substance*, not just in digits.**
  They quote *partial*-run numbers (9,501 trials: hybrid +0.29 pp z=0.21, pure PQ +0.96 pp z=0.68,
  cert +4.71 pp z=4.15, 2,160 zero-loss trials) where the finished run gives +0.56/+0.67/+3.24 pp and
  2,700 zero-loss trials — but worse, they conclude **"the key exchange is free"** and offer that as a
  publishable negative result. **Two things have since falsified that framing:** run 1 was pre-fix, so
  its key-exchange null is **NOT RESOLVED** rather than null; and `cliff.db` shows the key exchange
  costs **+3.43 pp once its ClientHello crosses the MSS**, which happens below MTU 1456. The document
  now carries a banner saying so. Read it for the prior-art survey and the FEC post-mortem, which
  stand; do not quote its §1 or §4 conclusions.
- **`README.md`'s Status block has been rewritten** (2026-09-21 evening) to cover all three datasets
  and the in-flight arms run. It previously said the segmentation gate had never been executed; that
  sentence is gone. If you find that claim anywhere else, it is stale.
- **The dashboard is MTU- and arm-blind.** `dashboard/data.py` and `static/index.html` contain no
  `mtu` or `recovery_arm` field, so watching the arms sweep shows aggregate progress only.

### Not built

- No HS-RTO policy proper (only the static `rto_low` ablation arm), no `probe1`/FLARE arm, no
  instrumentation-only phase.
- No chain-depth sweep (`chain_depths: [1]` everywhere; `[1,2,3]` = 45,000 trials).
- No `packets`-table data (`capture_packets: false` in every grid; the table is empty).
- No Condor in any dataset (deliberate, §3.4). No 0/50/200 ms MTU cells. No CI, no release
  packaging. *(The second phase **is** now committed — `de57e00`, §2.)*
- **No per-database pcap directory.** `runs/<run_id>/pcaps/` collides across databases and has already
  destroyed one dataset's captures (§3.2). §7 action 3.
- **No boundary figure**, and no figures at all for any real run (§7 actions 5–6).

---

## 5. Findings so far, in a few sentences

**The boundary result (`cliff.db`, post-fix — lead with this).** Post-quantum key exchange costs
nothing on the network *until its ClientHello crosses the MSS*; when it does, the retransmission
rate rises **+3.43 pp (8.50 % → 11.93 %, z = 2.40)** while the classical control over the same MTU
range stays flat (−0.75 pp, z = −0.34), difference-in-differences **+4.18 pp**, and the effect's
sign flips **exactly** at the packet boundary (Falcon: −1.0 pp at MTU 1450 where it still fits,
+2.0/+4.5/+3.0 at 1400/1360/1280 where it does not). The crossing points are **1456 B for Osprey
and 1424 B for Falcon** of link MTU. The cost is paid as a **retransmission timeout**, because the
ClientHello is the one flight that can never fast-retransmit — **measured** as 0 of 69 duplicate-ACK
responses to c2s losses against 30 of 72 to s2c losses (z 6.04) — and the timer is **p50 224 ms at
20 ms RTT / 304 ms at 100 ms RTT**, not the 200 ms floor usually quoted. Loss recovery is **21.68 %
of all handshake time** in the lossy cells, in 9.90 % of trials, at a median **cost** of 129 ms (not
the 230 ms total-handshake figure — see §3.2). → **`docs/RESULTS-CLIFF.md`**, then §3.2.

**The certificate result (run 1, pre-fix but robust).** An ML-DSA-44 chain raises the
retransmission rate from **7.87 % to 11.11 %, +3.24 pp ±1.10, z = 5.75**, because the server's
first flight grows from 2 to 6 wire data frames. **The key-exchange arm of run 1 is NOT RESOLVED**
(+0.56 pp z=0.81 hybrid, +0.67 pp z=0.97 pure): directionally consistent with theory but inside a
harness whose s2c sensitivity was halved. Median handshake time is identical across all three key
exchanges at every latency and loss (max spread 0.099 ms), and there are **zero** retransmissions
at 0 % loss anywhere. → `docs/RESULTS-RUN-1.md` (929 lines, every number re-derived with a
provenance tag; its §6.4 lists the six places the original brief disagreed with the database — the
database won all six).

**Compute is not the story, and this must be said plainly** (→ `docs/MLKEM768-BOTTLENECKS.md`):
ML-KEM-768's arithmetic is **cheaper** than the X25519 it ships beside — locally measured
**9.4 µs encapsulation vs 20.6 µs** — and Meta's widely-cited 40 % CPU increase is hybrid running
**both** algorithms. The compute delta in this project's own 0 ms-RTT cells is **+0.053 ms, or
0.0565 % of handshake time**; an earlier 0.2 ms figure was **wrong**. The "memory bandwidth /
cache / TLB bottleneck" claim has **no source** for x86 ML-KEM and was refuted locally with
controls (evicting all of L1 and most of L2 costs encapsulation **0.3 %**); it appears transplanted
from FPGA-accelerator literature. The high-concurrency claim measures at **~2.3 %** worst case.
**Most of the frightening popular numbers about congestion windows and throughput belong to ML-DSA
(FIPS 204, the signature), not ML-KEM (FIPS 203).**

---

## 6. The competition framing, and where the argument lives

**The brief requires a new algorithm or a substantial, novel improvement. A measurement study does
not qualify — and the measurement result is already published.** Paquin, Stebila & Tamvada
(PQCrypto 2020), Cloudflare (2021) and Kampanakis & Aggarwal (NIST PQC 2024) ran essentially this
grid, several with the same netns+veth+netem methodology, and reached the same conclusion. Run 1
is therefore **replication with the standardised algorithms** (ML-KEM / ML-DSA rather than Round-3
candidates) — say that first, in any write-up; leading with it as discovery is the fastest way to
lose a reviewer. Four candidate contributions were adversarially reviewed and scored **18, 15, 13
and 12 out of 30, best novelty 5/10**.

**What is genuinely unclaimed** (per `docs/MLKEM768-BOTTLENECKS.md`):

1. Google published a **4 % median latency increase** across all Chrome desktop handshakes from
   post-quantum and **never decomposed it**.
2. **Nobody has published the MTU crossing point** or the **fast-retransmit failure on the first
   flight**. This is `cliff.db`'s ground and it is the strongest card in the hand.
3. Meta reported **in prose, with zero numbers and no reproduction anywhere**, that ML-KEM-768's
   key share breaks **TCP Fast Open**.

**Prior art each contribution must survive — cite these *first* and distinguish honestly**
(`RESEARCH-DIRECTION.md` §2.3, §5.2):

* **Recovery-timer work:** RFC 8985 **RACK-TLP**; **Flach et al., SIGCOMM 2013, "Reducing Web
  Latency: the Virtue of Gentle Aggression"** (Reactive, not Proactive, is the closest work); the
  dummy-packet-to-elicit-ACKs primitive is **patented** (US 11902207 / 12445254; US 8819512 /
  9246636) — only its placement, layer and sizing are available as a claim.
* **Per-socket RTO tuning:** **TCP-BPF** `BPF_SOCK_OPS_TIMEOUT_INIT` / `TCP_BPF_RTO_MIN` (Brakmo,
  netdev 2017, **deployed at Google**) — the dangerous one; Vasudevan et al., SIGCOMM 2009; and
  the static/administrative versions (`ip route rto_min`, `net.ipv4.tcp_rto_min_us`,
  `tcp_metrics`) — these are the **ablation arms**, which is exactly what `rto_low` is.
* **Ground already taken, do not walk into it:** all certificate-size mitigation (Merkle Tree
  Certificates, Abridged Certs, suppressing intermediates, Trust Anchor IDs, raw public keys,
  KEMTLS); FEC in every form (and the physics: parity in the same TCP byte stream travels *behind*
  the hole it repairs, so it can never repair earlier than TCP does — this is why the original FEC
  plan was abandoned); record-size / flight re-segmentation (Cloudflare shipped it in 2015 **and
  reverted it**). Thin-stream options are a verified dead end on this kernel.

**Where the argument lives:** **`docs/STRIPE-YOUNG-SCIENTIST.md`** — the entry's own argument, what
is claimed as novel and against which prior art. Behind it: `docs/RESEARCH-DIRECTION.md` (§2 the
proposal, §2.3 prior art, §3 the backup and its switch trigger, §5.2 the taken ground) and
`docs/MLKEM768-BOTTLENECKS.md` (which claims are true, which are ML-DSA's, which are unsourced).

---

## 7. NEXT ACTIONS, in order

Every command runs from `/home/heliosfr/pqbench`. `sudo` needs an **interactive TTY** (§8). Open
every database read-only unless you are the sweep.

| # | Do this | Unblocks |
|---|---|---|
| **1** | **Read the arms kill switch, as soon as the sweep has 0 %-loss cells.** `.venv/bin/python -c "import sqlite3;c=sqlite3.connect('file:results-arms.db?mode=ro',uri=True);print(c.execute(\"select recovery_arm,count(*),sum(coalesce(client_tcpi_dsack_dups,0)+coalesce(server_tcpi_dsack_dups,0)),sum(client_tcpi_total_retrans+server_tcpi_total_retrans) from trials where run_id=1 and is_warmup=0 and loss_pct=0 group by 1\").fetchall())"` | **The experiment's safety verdict.** Run 1 saw zero retransmissions at 0 % loss; any DSACK/retransmission in `rto_low`'s zero-loss cells means the 8 ms floor is causing harm and the arm must be reported as unsafe. Nothing below matters if this fails. |
| **2** | Wait for the sweep, then `.venv/bin/python -m pqbench list-runs --db results-arms.db` and confirm `status=finished`, 10,000 measured trials, all 25 blocks `ok`, and `segmentation_guard=one_segment_per_skb/v1` in `runs.notes` | The optimisation result becomes citable. Do not analyse a `running` run as if it were complete. |
| **3** | **Before any further sweep: make the pcap directory unique per database** (`--pcap-dir` exists; better, derive it from the DB stem in `sweep.py`) **and refuse to start a sweep into a non-empty capture directory** | Stops the next sweep destroying the arms run's captures the way the arms run destroyed `cliff.db`'s (§3.2). This is the one *code* fix that is urgent, and it is small. |
| **4** | `.venv/bin/python -m pqbench analyse --run-id 1 --db results-arms.db --out figures/arms/ --arms`, then write **`docs/RESULTS-ARMS.md`** in the structure of `docs/RESULTS-CLIFF.md` (safety cells first, whatever they say) | `fig6_recovery_arms` + tidy CSVs: the base-vs-`rto_low` comparison, which is the entry's headline figure. `docs/STRIPE-YOUNG-SCIENTIST.md` §4.5 forward-references that exact filename. |
| **5** | `.venv/bin/python -m pqbench analyse --run-id 1 --db cliff.db --out figures/cliff/` and `--run-id 1 --db results.db --out figures/run1/` | **No real run has ever had its figures rendered.** The five standard figures for the boundary dataset and for run 1. |
| **6** | Add a boundary figure to `plots.py` from `BoundaryQueries` (the split-state step plot and the per-arm MTU walk) | The write-up landed (`docs/RESULTS-CLIFF.md`) but the strongest, least-claimed result still has **no figure at all**. |
| **7** | `sudo .venv/bin/python -m pqbench check-env --full 2>&1 \| tee docs/qa/check-env-full.log` | The gate passed but left no artefact, and the captures it measured are gone (§3.2). A reviewer will ask; "we ran it and it printed 20/21 and 27/27" is weaker than a log. |
| **8** | `.venv/bin/python -m pqbench sweep --config sweep.yaml --db results-run2.db` (≈3 h, needs a TTY for sudo), **or** resume the aborted post-fix run: `.venv/bin/python -m pqbench sweep --config sweep.yaml --db results.db --resume 2 --allow-env-drift` | **The post-fix full grid.** This is the only thing that can settle run 1's unresolved key-exchange arm at 1-MSS resolution. Prefer a **new DB file** — `results.db` carries the v2 `UNIQUE` key (§4) and should stay frozen as the pre-fix baseline. The resume needs `--allow-env-drift`: the binary was rebuilt at 14:25, after run 2 started at 12:13. |
| 8a | in a second shell, as your normal user: `.venv/bin/python -m pqbench watch --db results-run2.db` → `http://127.0.0.1:8787` | watch a 3 h run without tailing 15,000 log lines |
| **9** | Re-derive §5's headline numbers on post-fix data; add **`docs/RESULTS-RUN-2.md`** (a *different* document from `RESULTS-ARMS.md`) | Closes the one open scientific question in the measurement work. |
| ~~10~~ | ~~Commit the staged second phase~~ — **DONE**, as `de57e00` (48 files, +6,977/−548), 2026-09-21 19:39. What remains is the caveat in §2: `runs.git_commit` on the arms run still records `7f2e4e2`, which predates `rto.rs`. Record that in `docs/RESULTS-ARMS.md` | reproducibility |
| 11 | Optional: `rm -rf runs/2/pcaps` (37 MB) once analysed. **`runs/1/pcaps` is now the arms run's captures, not run 1's or cliff's** (§3.2) — check what you are deleting | disk; every number is already in the DB |

On a fresh machine, before any of the above: `README.md` §1 (apt packages, rustup **inside** WSL2,
the venv), §1.1 (the netem kernel gate — **if it fails, nothing in this project works**), then
`make build-core && make certs && pqbench check-env`, then `pqbench smoke`.

---

## 8. Gotchas a newcomer will otherwise rediscover painfully

| Trap | What actually happens | Where |
|---|---|---|
| **A benchmark may be running** | This machine's whole purpose is latency measurement. A `cargo build`, a `pytest` run or any load generator alongside a sweep **contaminates it** — that has already happened once. Check `list-runs` for a `running` status before doing anything CPU-heavy. | this file, the box at the top |
| **Offloads off ≠ one segment per skb** | `ethtool -K … tso off gso off gro off tx off` bounds the *wire frames* (≤ 1514 B) but **not** the skb handed to the qdisc. That is exactly how the 2-MSS drop bug hid from every check. A frame-size assertion can never see it; **hole sizes** can. The guard is `tcp_min_tso_segs=1` + `gso_max_segs 1`, both read back. | DESIGN §13.31, `netns.py` |
| **`aws-lc`'s lazy RNG seeding** | The first `SecureRandom::fill` in a process costs **~16.5 ms**; every call after costs ~2 µs. Every trial spawns a fresh server, so this landed *inside* the timed handshake and made every measurement read a constant ~17 ms. Fixed by warming crypto before READY/connect. **If handshake times look suspiciously uniform, suspect an un-warmed crypto path.** | IMPLEMENTATION-NOTES |
| **An RTO floor set after `accept`/`connect` does nothing** | Linux floors the RTT-**variance** term, not the RTO, and the first variance sample is the SYN exchange. Setting it late leaves `tcpi_rto` decaying 204000 → 156000 → … → 56000 µs and never reaching the floor. Install it on the **listening** socket before `accept` and on the client socket before `connect`, then read it back. | `pqbench-core/src/rto.rs` |
| **8 ms is the floor's floor** | `CONFIG_HZ=250` → 4 ms per jiffy; ≤ 4000 µs is `EINVAL`, 4001–8000 µs all read back as 8000, and the ceiling is `net.ipv4.tcp_rto_min_us` = 200000 (the option can only ever *lower* the floor). | `rto.rs` |
| **`ping`'s decimals are quantised** | iputils prints *fewer* decimals as RTT grows (whole ms at ≥ 100 ms) while its summary line keeps 3 dp; mixing the two stored a median **below the minimum**. Fixed by deriving resolution from the printed digits into `profile_verifications.rtt_quantum_ms`. This bumped the schema to v2. | DESIGN §13.29 |
| **`ping -i` is not honoured when replies are in flight** | The 1000-packet loss probe aborted a whole sweep seconds after launch: `ping` pays a flat **~+4.8 ms per send** when replies are outstanding, so the probe needed ~10 s against a 10.04 s timeout. Fixed with a hard 12 s `ping -w` deadline and by downgrading a failed probe to a recorded warning. | DESIGN §13.30 |
| **`latency_ms` is the RTT, not the one-way delay** | netem installs `latency_ms / 2` on **each** egress; installing the full value both ends silently doubles every latency number. This is why the ping verification before each block is mandatory and stored. `tc … delay 25000us`: always give the unit — a bare number is *nanoseconds*. | README §4, DESIGN §13.1 |
| **Loss is per direction** | `loss random p%` on both egresses; round-trip loss ≈ 2p, recorded as `runs.loss_model = 'per_direction'`. | README §4 |
| **The MSS is MTU − 52, not MTU − 40** | TCP timestamps take 12 bytes. The SYN advertises MTU − 40, but the payload that actually fits is MTU − 52 — which is why Osprey's 1404 B ClientHello splits at MTU 1450, not 1444. Getting this wrong moves every crossing point. | §3.2, `profiles.effective_mss` |
| **pcap retransmit counts are lower bounds** | The tap sits *after* the client egress qdisc, so netem-dropped frames never appear. The authoritative counters are `client_/server_tcpi_total_retrans` (from `TCP_INFO`) and `netem_drops_*`. | DESIGN §13.4 |
| **`pcap_path` lies across databases** | It is derived from `run_id`, and `run_id` restarts at 1 in **every** database, so run 1, `cliff.db` and `results-arms.db` all name `runs/1/pcaps/trial-<n>.pcap`. The arms run **has already overwritten `cliff.db`'s 4,500 captures.** Pcap-*derived columns* are safe (computed at capture time); re-reading a pcap from `pcap_path` is not — you may be reading a different experiment. | §3.2, `RESULTS-CLIFF.md` §5.1 |
| **`tcpi_total_rto` is mostly a SYN-phase counter** | On `cliff.db` it is > 0 on 135 client trials of which **133 lost a SYN**, and **zero on 160 of the 164 handshake-phase-loss trials**. It is *not* the timer-vs-fast-retransmit discriminator `sweep-cliff.yaml` pre-registered it as. Use `dup_ack_count` by netem drop direction, and the excess quantisation, instead. | `RESULTS-CLIFF.md` §3.6 |
| **"230 ms" is not the recovery's cost** | 229.78 ms is the median **total handshake** of a trial that retransmitted; the median **cost** of the recovery is **129.00 ms**, because 133 of 297 affected trials paid in `tcp_connect_ns`, which `handshake_ns` excludes. Quoting 230 ms as added latency overstates it by 1.8×. | `RESULTS-CLIFF.md` §3.8, §6.4 #3 |
| **Two `z` conventions are in circulation** | `RESULTS-RUN-1.md` uses the **pooled** two-proportion statistic; the brief and `STRIPE-YOUNG-SCIENTIST.md` use the **unpooled** one implied by the printed CI. Headline test: 2.25 pooled / 2.40 unpooled — significant either way. `RESULTS-CLIFF.md` prints both. Say which you mean. | `RESULTS-CLIFF.md` header, §6.4 #2 |
| **`results.db` holds two runs, one pre-fix and one post-fix** | `run_id 1` is pre-fix, `run_id 2` is post-fix and aborted. **Every query must filter by `run_id`.** An unfiltered aggregate mixes two different measurement regimes. | §3.1 |
| **`results.db` was hand-migrated and its `UNIQUE` key is still v2** | Columns match schema v3 and `check_schema` passes, but the table-level `UNIQUE` lacks `recovery_arm`, so a second arm cannot be stored there. `results.db.bak` is the pre-migration v2 copy. `smoke.db` was never migrated and current code **refuses** to open it. The docstring in `repository.py` says "there is no migration" — that is true of the code, not of what happened to `results.db`. | §4 |
| **A minimal ClientHello is not a browser's** | `hybrid` deliberately offers **exactly one** key share (DESIGN §13.6). A real browser sends ALPN, SNI, tickets, GREASE, ECH and often *two* key shares, so its ClientHello crosses the MSS at a **larger** MTU than 1456 — i.e. in more of the real internet than this grid shows. The boundary result is therefore a **lower bound** on how often the crossing happens in practice. | DESIGN §13.6, README §6 |
| **Condor is excluded on purpose** | ML-KEM-1024's ClientHello needs two segments even at MTU 1500. Including it would confound algorithm with size — the confound `cliff.db` exists to break. | §3.4 |
| **`/mnt/c` is forbidden** | The repo **must** live on the WSL2 filesystem. The 9p translation layer corrupts timing; the spec forbids it. Never write project files under `/mnt/c`. | README intro, SPEC |
| **`sudo` needs a TTY** | No NOPASSWD rule on this machine. `sweep`/`smoke` re-exec under `sudo` and prompt **once**; with no terminal the CLI prints the exact command and exits **3** rather than hanging. Agents and CI cannot run the root paths — a human must paste the command. `check-env` never escalates by itself. | README §5 |
| **`wsl --shutdown` wipes `/run/netns`** | Setup is idempotent (stale `ns_client`/`ns_server` and veths are deleted first). After a hard kill: `sudo ip netns del ns_client; sudo ip netns del ns_server`. It also changes the WSL2 IP, so re-run `scripts/wsl-expose.ps1`. | README §5, §9 |
| **Root-owned outputs** | Normal exits `chown` everything back. After a hard kill: `sudo chown $USER:$USER results.db`. `journal_mode=DELETE`, so no root-owned `-wal`/`-shm` linger. | README §5 |
| **`--resume` re-validates the environment** | A `make build-core`, a WSL update or a different checkout makes resume refuse with exit 2. `--allow-env-drift` continues and records the difference in `runs.notes`. **Relevant now:** the binary was rebuilt at 14:25, so resuming `run_id 2` (started 12:13) will need that flag. | DESIGN §13.12, README §3.1 |
| **Linux-only, and the core does not compile on macOS** | `tcpinfo.rs` is headed "Linux-only" but carries **no `#[cfg(target_os)]` guard** and uses `libc::tcp_info` / `SOL_TCP` / `TCP_INFO`, none of which exist on Apple targets in the pinned `libc 0.2.189`. Darwin's `tcp_connection_info` has no `tcpi_total_retrans` either, so the authoritative counter is unobtainable there in principle. | SETUP-MACOS §1 |
| **This Ubuntu's `python3` has no `ensurepip`** | The venv was made with `--without-pip` and pip bootstrapped from `get-pip.py`. | DEPENDENCIES.md |

---

## 9. Conventions

1. **Codenames are display labels only** (§3.4). Canonical `classical | hybrid | pq_only |
   pq_only_1024` everywhere in config, CLI, DB and CSV. `codenames.py` is the single source of
   truth; palette slots are **fixed** (a config added later takes the next free slot, never a
   re-rank), so the same config wears the same hue in every published chart.
2. **Medians and percentiles, never means.** p25/p50/p75/p95/p99. Network latency is right-skewed.
3. **No raw SQL outside `pqbench/storage/`.** `analysis/queries.py` is numpy-only — no pandas, no SQL.
4. **The design wins when code and design disagree.** `DESIGN.md` is authoritative; a deliberate
   deviation is not a deviation until it is written into `IMPLEMENTATION-NOTES.md`, and a resolved
   ambiguity belongs in DESIGN §13.
5. **Open every database read-only** unless you are the sweep:
   `sqlite3.connect('file:results.db?mode=ro', uri=True)`. The dashboard does this too, so
   watching can never corrupt a run in progress.
6. **Failures are data.** A failed trial is stored with its `error_kind` and skipped on resume like
   a success. Warm-ups are stored with `is_warmup = 1` and excluded from every statistic.
7. **Pre-fix and post-fix data never pool.** Post-fix runs are identifiable by
   `segmentation_guard=one_segment_per_skb/v1` in `runs.notes`. Check it before combining anything.
8. **Every deviation gets written down.** That discipline is why the bugs in §8 are recoverable
   facts rather than folklore — keep it.

---

## Appendix: what this handoff could not verify

- **The arms sweep's results** are deliberately not reported: it was `running` while this was
  written (7,904 of ~11,000). Every number in §3.3 is either theory, a loopback measurement, or
  early partial data at 26 % explicitly labelled as such.
- **The safety/kill-switch read has not been done** (§7 action 1). `rto_low` is not yet known to be
  harmless.
- **The validity gate's console output was not saved, and its captures are gone.** The pass is
  recorded here (s2c 20/21, c2s 27/27) and corroborated in-DB by the guard read-back in all 50
  blocks, zero oversized frames at every MTU, a one-sided netem-counter residual, and the post-fix
  tag in `runs.notes` — but there is no log file and the pcaps it measured have been overwritten
  (§3.2). Action 7 fixes the log; nothing can now recover the captures.
- **Test counts were not re-run** (the sweep forbids it): 878 Python tests and 58 Rust tests are
  the last recorded passing counts. Statically there are 742 Python test functions (parametrize
  expands them) and exactly 58 `#[test]` attributes — consistent.
- **The `cliff.db` statistics in §3.2 have since been re-derived** — in `docs/RESULTS-CLIFF.md`, from
  the database, with every query printed. The split-state figures (51/600 = 8.500 %, 167/1400 =
  11.929 %, +3.429 pp, CI ±2.796; classical control 17/200 vs 62/800, −0.750 pp; DiD +4.179 pp), the
  ClientHello sizes, SYN MSS values, crossing points, split counts, oversize check, the failed warm-up
  and the 21.68 % / 9.90 % decomposition all reproduce. **Two corrections came out of that pass** and
  are folded into §3.2 above: "230 ms" is a total handshake and not a recovery cost, and
  `tcpi_total_rto` is not the timer discriminator the pre-registration assumed.
- **Per-candidate research scorecards are not in the repo.** The 18/15/13/12-of-30 scores and "best
  novelty 5/10" come from the review process; `RESEARCH-DIRECTION.md` records the survivors and the
  dismissed families, not a score per named candidate.
- **The run-1 time budget's "one network RTT" term (1,001.457 s, 78.87 %)** is the clean-p50 path
  minus the 0 ms floor, as defined in `MLKEM768-BOTTLENECKS.md` §3.2 — **not** `sum(configured_rtt_ms)`,
  which is 999.0 s, nor `sum(measured_rtt_ms)`, which is 1,000.469 s over the same 13,500 trials. The
  three differ by ~0.1 % and the shares move in the second decimal place. Anyone re-deriving that
  table should use the §3.2 definition, not a plain RTT sum.
- **`docs/STRIPE-YOUNG-SCIENTIST.md`, `docs/RESULTS-CLIFF.md` and this file** were written in
  parallel in the same pass and reconciled against each other and against the databases afterwards.
  Where this file and the entry document disagree about what is being *claimed*, that document wins.
  Where either disagrees with `RESULTS-CLIFF.md` or `RESULTS-RUN-1.md` about a *number*, the results
  document wins — it holds the query.
