# pqbench — context handoff

**What this is:** the single orientation document for `pqbench` — state, datasets, verdicts, the
competition situation, the ordered next actions, the traps, and (§10) the checklist for moving the whole
thing to a Mac. §11 is a one-screen summary to re-read before writing anything.
**Companions:** **`docs/MOVING-TO-MAC.md`** — the day-one route on a Mac, including remote access to
this measurement box — and **`docs/ADDING-AN-OPTIMISATION.md`** — the recipe for the author's own
intervention, which is the project's actual contribution.
**For:** a person or a fresh AI session picking this project up cold.
**Written:** 2026-09-21 evening. **All three sweeps are finished; no sweep is running.**
**Read this file first, then §2.1's reading order.**

> ### The one distinction that governs every document here: BASELINE vs WORKED EXAMPLE
>
> **BASELINE — this is the project, and it is done.** The harness, run 1 (`results.db`, 15,000
> trials, pre-fix) and the cliff experiment (`cliff.db`, 4,500 trials, post-fix) establish that
> post-quantum key exchange has a **threshold, not a slope**: it costs nothing until its ClientHello
> crosses one segment boundary, and then it costs **+3.43 pp** of retransmitting handshakes while a
> classical control over the identical MTU range stays flat. The mechanism is that the ClientHello is
> the only flight that cannot fast-retransmit, so every loss of it pays a **224–304 ms timer**.
> → §3.1, §3.2, `docs/RESULTS-CLIFF.md`, `docs/RESULTS-RUN-1.md`.
>
> **WORKED EXAMPLE — scaffolding, not the contribution.** `results-arms.db` (10,000 trials) lowers
> TCP's retransmission-timeout floor to 8 ms for the duration of the handshake and measures it against
> a concurrent control. It works (−38.4 % of excess handshake time, kill switch clean) and it is
> **deliberately not presented as the project's optimisation**: its mechanism is prior art, and it
> exists to prove the rig can referee an intervention. → §3.3, `docs/RESULTS-ARMS.md`.
>
> **THE AUTHOR'S OPTIMISATION — not designed, not built, and the actual entry.** The competition
> requires a novel or substantial improvement, and **the author is designing that themselves.** Do not
> fill that hole with the worked example, in any document, in any summary, in any commit message.
> The constraints it has to meet are in `docs/STRIPE-YOUNG-SCIENTIST.md` §7.1.

> **The machine is free, and that is new.** No sweep is running, so `cargo build`, `cargo test`,
> `cargo clippy`, `pytest` and the figure renderers are all allowed again. Confirm before anything
> CPU-heavy: `.venv/bin/python -m pqbench list-runs --db results-arms.db` (and the same for
> `cliff.db`, `results.db`) must show **no** run with `status = running`. While a sweep *is* running it
> is a latency benchmark — a previous agent contaminated a run by rebuilding the binary alongside it.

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
requires a **new algorithm or a substantial, novel improvement** to an existing one. The measurement
layer is partly replication (§6) and is honest about that. The project is therefore split three ways,
and the split is the most important thing in this file:

1. **The baseline is finished and is the foundation:** a bottleneck located, priced, and demonstrated
   to be a threshold rather than a slope, with a placebo (§5).
2. **One intervention has been built and measured as a worked example** — evidence that the rig can
   evaluate a candidate honestly, not an answer to the brief (§3.3).
3. **The optimisation that answers the brief is the author's own, and is still to be designed.**
   Everything in the baseline exists to make that design tractable: it says where the cost lives, how
   to install a timer-side change so it is not a no-op, and how to referee the result in ~2 h of
   sweep. Nothing here should be written up as though step 3 were done.

**The three things that have changed most recently, if you last read this file before 2026-09-21:**

1. The **segmentation validity gate has been executed and it PASSED** (it used to be flagged here
   as never-run, and `README.md` and `docs/STRIPE-YOUNG-SCIENTIST.md` have both been corrected).
   Drop granularity is verified at **1 MSS in both directions** — but the gate wrote no log and the
   captures it measured are gone (§3.2), so the pass is *recorded*, not re-derivable. Re-run it with
   its output captured: §7 action 4.
2. **`cliff.db` exists and carries the project's strongest result** — the MTU/packet-boundary
   experiment (§3.2), now written up in full in **`docs/RESULTS-CLIFF.md`** with every number
   re-derived from the database and its query printed. This, not run 1, is the result to lead with.
3. **`results-arms.db` has FINISHED (10,000 trials, 0 failures) and `docs/RESULTS-ARMS.md` is
   written** — and the whole documentation set has since been **re-framed**: that run is a **worked
   example**, not the project's optimisation (§3.3). The kill switch was read and **passed**.
4. **`docs/STRIPE-YOUNG-SCIENTIST.md` exists** — the competition-facing argument, now organised around
   the **baseline** with the intervention confined to its §4 and the author's own optimisation named as
   future work in its §7.1. It is the document a judge reads; this file is the document an engineer
   reads.
5. **There is a real provenance defect: `cliff.db`'s 4,500 pcaps have been overwritten** by the arms
   run, because `pcap_path` is derived from `run_id` and `run_id` restarts at 1 in every database
   (§3.2, §8). Pcap-*derived columns* are unaffected. Fix it before the next sweep.

---

## 2. Map of the repository

Everything lives at `/home/heliosfr/pqbench` on the **WSL2 filesystem** (Ubuntu, kernel
6.18.33.2-microsoft-standard-WSL2, Python 3.14.4 in `.venv`). Verified against the tree on
2026-09-21. **Three commits, all on `main`:** `7f2e4e2` "pqbench: post-quantum TLS handshake benchmark
harness" (the first phase); **`de57e00`** "MTU cliff experiment, ML-KEM-768 bottleneck survey, and
the recovery-arm optimisation" (2026-09-21 19:39, 48 files, +6,977 / −548 — the second phase:
recovery arms, MTU axis, schema v3, `rto.rs`, the bottleneck survey and this documentation set);
`3bb51e8` (documentation consistency pass); and **`f054831`** (the arms write-up plus
`data/arms-results.db.gz`). **Two commit messages predate the baseline/worked-example re-framing and
read as though the intervention were the project's result — `f054831`'s subject line especially. Git
history cannot be rewritten after a push; the documents are authoritative on framing.**
Remote: `h1kv/pqbench`, private.

> **Reproducibility caveat on the arms run.** `runs.git_commit` on `results-arms.db` records
> **`7f2e4e2`**, which does **not** contain `rto.rs` — the sweep was started before the second phase
> was committed. The code it actually ran is what `de57e00` contains, but the dataset does not say so.
> This is recorded in `docs/RESULTS-ARMS.md` §9.1; do not let a reader resolve `runs.git_commit` and
> conclude the intervention does not exist.

### 2.1 Reading order

| # | File | Lines | Why |
|---|---|---|---|
| 1 | `docs/HANDOFF.md` | (this) | state, datasets, next actions |
| 2 | `docs/STRIPE-YOUNG-SCIENTIST.md` | 822 | **the competition entry's argument, BASELINE-first**: the framing box (what is the contribution and what is not), the seven-link chain, what is claimed as novel against which prior art, ten limitations, §4 = the worked example confined to one bounded section, §7.1 = what the author's own optimisation must satisfy. **Where that document and this one disagree about what is being claimed, it wins — it is the entry** |
| 3 | `docs/RESULTS-CLIFF.md` | 1293 | **THE BASELINE'S STRONGEST RESULT, re-derived with its queries**: the MTU/ClientHello-boundary run. Seven verdicts, the fast-retransmit measurement, the recovery decomposition, five threats to validity including the pcap provenance defect, a twelve-block query appendix |
| 4 | `README.md` | 604 | operator's guide: setup, build, sweep, the sudo model, every measured column, troubleshooting |
| 5 | `docs/RESULTS-RUN-1.md` | 975 | run 1's verdicts, every number re-derived from the DB with a provenance tag, §5 = the validity threat in full. **Baseline** |
| 5a | `docs/RESULTS-ARMS.md` | 1671 | **the WORKED EXAMPLE's write-up — an appendix to rows 3 and 5, not a peer of them.** `base` vs `rto_low`, safety cells first, the headline (−38.4 % excess), the two pre-registration errors it exposed, §1.8 = the Linux placement fact that makes a handshake-scoped timer work at all. **Read it as evidence about the instrument, and never quote it as the project's optimisation** |
| 6 | `docs/MLKEM768-BOTTLENECKS.md` | 398 | the bottleneck survey: which popular ML-KEM performance claims are true, which are ML-DSA's, which are unsourced. **Read before repeating any number about PQ cost.** Its §3.2 holds the authoritative run-1 time budget |
| 7 | `docs/RESEARCH-DIRECTION.md` | 598 | prior art, why a measurement study is not a contribution, HS-RTO and FLARE-minimal. **Its §1, §2, §4 and §6 are partly superseded** — §1/§4 on the numbers, and §2/§6 on what the contribution is: they recommend and pitch HS-RTO, of which only the minimal form was built, as the **worked example**. Read its own banner and §4 "Known-broken" below before quoting anything from it |
| 8 | `docs/SPEC.md` | 403 | what was originally asked for |
| 9 | `docs/DESIGN.md` | 2057 | **the contracts.** Every interface, CLI shape, DB column, and §13's decisions log |
| 10 | `docs/IMPLEMENTATION-NOTES.md` | 2062 | every deviation from the design and every bug found and fixed, with evidence |
| — | `docs/research/*.md` | 1047 / 782 / 720 | pre-build research: netns+netem mechanics, pcap analysis, rustls API |
| 5b | `docs/MOVING-TO-MAC.md` | 966 | **the Mac route document**: day-one order of operations, reaching this WSL2 box from a Mac over Tailscale, the macOS build's per-field refusals, and the alternatives ranked. Pairs with §10 of this file |
| 5c | `docs/ADDING-AN-OPTIMISATION.md` | 932 | **the recipe for the author's own intervention**: how to add one to this codebase, what to pre-register, what to gate on, and which mistakes here produced wrong answers. Read it before designing anything |
| — | `docs/SETUP-WSL.md` / `docs/SETUP-MACOS.md` | 1470 / 793 | standing up a machine: the reference WSL2 environment, and exactly what a Mac can and cannot do. **Read both plus §10 of this file before moving to a Mac** |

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
| `configs/sweeps/sweep-cliff.yaml` | the MTU-boundary grid: `mtus: [1500,1450,1400,1360,1280]` × latency {20,100} × loss {0,0.5,1,2,5} × 3 kex × **`cert_profiles: [ecdsa_p256]`** × 30 reps |
| `configs/sweeps/sweep-arms.yaml` | the **worked example's** grid, and its pre-registration in the header: `recovery_arms: [base, rto_low]`, `rto_min_us: 8000`, full latency/loss grid × **`kex_configs: [hybrid]`** × 2 certs × 100 reps. Copy this file's *shape* for any new intervention — interleaved arms, criteria written before the run |
| `configs/sweeps/sweep-smoke.yaml` | 30-trial end-to-end smoke grid (~25 s) |
| `results.db` | **77 MB. TWO runs — see §3.1. `run_id 1` = pre-fix, `run_id 2` = post-fix and aborted. Always filter by `run_id`** |
| `results.db.bak` | the pre-migration (schema v2) copy of the above. Gitignored |
| `cliff.db` | 19 MB, the MTU-boundary dataset (§3.2) |
| `results-arms.db` | 42 MB, **finished** — the worked example's dataset (§3.3). **Never write a second arm into `results.db`** (§4: its `UNIQUE` key lacks `recovery_arm`) |
| `smoke.db` + `*.calibration.json` | the smoke run and the duration-model calibration. **`smoke.db` is still schema v2 and current code will refuse to open it** (§8) |
| `runs/1/pcaps` (143 MB), `runs/2/pcaps` (37 MB) | one nanosecond-precision pcap per trial. **`runs/1/pcaps` is shared by every database's `run_id 1`** and currently holds the *arms* run's captures, having overwritten `cliff.db`'s (§3.2). Safe to delete once analysed — every number is already in the DB — but check which run's files you are looking at |
| `figures/smoke/` | the five figures for the *smoke* run only. **No real run has had its figures rendered** (§7) |
| `data/` | the shipped artefacts (the only outputs not gitignored): `run1-results.db.gz` (4.8 MB), `cliff-results.db.gz` (1.5 MB), **`arms-results.db.gz` (2.9 MB)**, `smoke-figures/*.csv`, `README.md`. **All three datasets ship, so a Mac can do every analysis without ever running a sweep** (§10) |
| `fixtures/certs/{ecdsa_p256,mldsa44}/depth{1,2,3}/` + `manifest.json` | generated chains. Runtime-generated, gitignored |
| `scripts/wsl-expose.ps1` | Windows-side, elevated: netsh portproxy + firewall rule so another device can reach `pqbench watch` |
| `tests/` | 20 files, **742 test functions → 878 tests** after parametrize |
| `.venv/` | **always use `/home/heliosfr/pqbench/.venv/bin/python`** |

### 2.3 `docs/`

`RESULTS-RUN-1.md`, `RESULTS-CLIFF.md`, `RESULTS-ARMS.md`, `ADDING-AN-OPTIMISATION.md`,
`MOVING-TO-MAC.md`, `RESEARCH-DIRECTION.md`, `MLKEM768-BOTTLENECKS.md`,
`STRIPE-YOUNG-SCIENTIST.md`, `SPEC.md`, `DESIGN.md`,
`IMPLEMENTATION-NOTES.md`, `SETUP-WSL.md`, `SETUP-MACOS.md`, `DASHBOARD-DESIGN.md` (970),
`DEPENDENCIES.md` (56), `LIST-GROUPS.json` (a captured `pqbench-core list-groups`),
`research/{netns-netem,pcap-analysis,rust-api}.md` + `research/pcap_analysis_prototype.py`
(throwaway, superseded by `pqbench/capture.py`), and `qa/` — **30** dashboard QA screenshots.

> `docs/STRIPE-YOUNG-SCIENTIST.md`, `docs/RESULTS-CLIFF.md` and this file were written in the same
> documentation pass (2026-09-21 evening), reconciled against each other and against the databases, and
> then re-framed in a second pass around the **baseline vs worked example** split. **`docs/RESULTS-ARMS.md`
> now exists** (≈1,650 lines) and is the worked example's write-up. `docs/RESULTS-RUN-2.md` is a
> *different* document that still does **not** exist: the post-fix re-run of run 1's full grid, a
> **baseline** item (§7). Do not conflate them.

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
was last built 2026-09-21 14:25, which is the binary the arms run used; no sweep is running now, so
rebuilding is safe — but a rebuild invalidates `--resume` on any older run without
`--allow-env-drift` (§8).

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
> timer discriminator `configs/sweeps/sweep-cliff.yaml` pre-registered, and a second larger target — 43.60 % of all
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
handshake-phase-loss trials**. `configs/sweeps/sweep-cliff.yaml` pre-registered it and that criterion fails as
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

### 3.3 `results-arms.db` — THE WORKED EXAMPLE. **Finished. Report it as a demonstration, never as the project's optimisation.**

> **Framing, before the numbers.** This run exists to show that the harness can evaluate an
> intervention against a control. **It is not the contribution** — its mechanism (per-socket RTO
> tuning) is prior art, its floor value is this kernel's minimum rather than a tuned optimum, and the
> author is designing the project's own optimisation separately. Write it up, cite it, reuse its arm as
> an **ablation or a baseline to beat** — and do not let any summary, slide or commit message say the
> project's achievement is −38 % of loss-recovery latency. Full write-up: **`docs/RESULTS-ARMS.md`**;
> the entry's bounded section on it is `docs/STRIPE-YOUNG-SCIENTIST.md` §4.

`run_id 1`, status **`finished`**, 2026-09-21 16:46 → 18:47 (2 h 01 m), **10,000 executions, 9,000
measured, 1,000 warm-ups, 0 failures**, 25/25 blocks verified `ok`, post-fix
(`segmentation_guard=one_segment_per_skb/v1`). Design: 25 profiles × **hybrid only** × 2 certs ×
depth 1 × **2 arms** × 100 reps, the arms **interleaved and shuffled inside every netem block** so
machine drift cannot land on one arm.

* **`base`** — today's behaviour, byte-for-byte unchanged: **no `setsockopt` at all** (one read-only
  `getsockopt`, so each control trial's floor is still recorded).
* **`rto_low`** — lowers TCP's retransmission-timeout floor from 200 ms to **8 ms**
  (`TCP_RTO_MIN_US` = 45; 8 ms is the smallest this kernel can express at `CONFIG_HZ=250`, and
  ≤ 4000 µs is `EINVAL`) **for the duration of the handshake only**, restoring the default before
  close, with the value **read back per trial** (`client_rto_min_us`, `server_rto_min_us`) so the
  dataset proves the floor instead of asserting it.

**SAFETY / KILL SWITCH: READ, AND IT PASSED.** Across **900 measured clean-link handshakes per arm**
at five RTTs: zero spurious retransmissions, zero retransmissions of any kind, zero timeouts, zero
duplicate-ACKed bytes — in **both** arms. Run 1's zero-retransmissions-at-0 %-loss baseline is what
made that a counting exercise rather than a statistical one. `RESULTS-ARMS.md` §2.

**Result (a demonstration that the instrument works, not a project claim).** On 3,600 measured lossy
trials per arm, mean excess handshake time falls **27.59 → 16.99 ms, −10.60 ms, −38.4 %, bootstrap
95 % CI [5.2, 16.0] ms** (analytic Welch agrees). **Medians do not move** (0.0187 → 0.0175 ms) — it is
a **tail** result and must always be quoted as one. Retransmission **rates are unchanged** (13.47 %
vs 13.50 %, z = +0.03), which was the pre-registered validity condition: the change buys recovery
speed, not less loss. `P(excess > 150 ms)` falls 6.22 % → 3.64 % (z = −5.06).

**It refuted two of its own pre-registered claims, and that is the most useful thing it did.**
(1) The floor does **not** bind above 100 ms RTT — measured `tcpi_rto` is 304,000 µs in *both* arms at
100 ms and 604,000 in *both* at 200 ms, because `rttvar = max(mdev, rto_min)` with `mdev = 2·RTT` on
the first sample, so the crossover is exactly 100 ms. (2) The high-latency gain therefore comes from
the **tail-loss-probe** timeout, where `rto_min` enters *additively* and its delta is smallest at
exactly 100 ms. Also established: the **1 s initial SYN timeout is not floored by `rto_min` and is
untouched**, and the connect phase costs more than the handshakes that follow it. `RESULTS-ARMS.md`
§6, §7, §10.4.

**The non-obvious implementation fact — the one part of this run that transfers on its own.** Setting
the floor on the accepted or connected socket does **almost nothing**. Linux does not floor the RTO
directly — it floors the RTT-**variance** term (`tcp_rtt_estimator`: on the first sample
`rttvar = max(mdev, rto_min)`, then a quarter-per-window decay), and a connection's first variance
sample comes from the SYN/SYN-ACK exchange, which has already happened by the time `connect()` returns
or `accept()` hands over a socket. Measured with the floor set after `accept`, `tcpi_rto` over
successive round trips: **204000, 156000, 120000, 92000, 72000, 56000 µs — never reaching 8000.** The
working implementation installs the floor **on the LISTENING socket before `accept`** (accepted sockets
inherit it) and on a socket created **before `connect`**, then confirms the read-back. Verified:
effective RTO **204 ms → 12 ms on both peers**. Full derivation: the module doc of
`pqbench-core/src/rto.rs`; §1.8 of `RESULTS-ARMS.md`. **Anyone building a timer-side optimisation —
including the author's own — gets this wrong by default and measures a convincing "no effect".**

**Can support:** that the harness can evaluate an intervention against a concurrent control with a
pre-registration and a zero-count safety gate; that a handshake-scoped 8 ms floor is harmless on clean
links **on this rig**; that it removes 38.4 % of this grid's excess handshake time; the two-timer
mechanism; the placement fact above.
**Cannot support:** that this is the project's novel optimisation (it is prior art in mechanism, and
the author's own is unbuilt); that 8 ms is the right floor (never swept, `RESULTS-ARMS.md` §8.5); the
effect at 20 or 100 ms individually (both CIs span zero, `RESULTS-ARMS.md` §8.1); anything about the **two-segment
ClientHello** (hybrid at MTU 1500 only — the arms grid never crosses the boundary the baseline found);
anything about application data after the handshake, or time-to-first-byte (the 1 s SYN timeout is
untouched — `RESULTS-ARMS.md` §6.6).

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
      `TCP_INFO`, and the worked example's recovery arm (`rto.rs`). **58 Rust tests + clippy
      `-D warnings` + `cargo fmt --check` clean** (last recorded before the arms sweep started; no
      sweep is running now, so re-running them is allowed and is the cheapest way to confirm the tree).
- [x] **Python orchestrator** — namespaces, veth, **MTU (1280–1500)**, netem, ping verification,
      per-trial capture, SQLite, resume, root re-exec.
- [x] **878 Python tests passing** as of the last run before the arms sweep started. **They may be
      re-run now** (`.venv/bin/pytest -q`) — nothing is measuring. Re-run them before trusting any
      edit, and *never* while a sweep is running.
- [x] **THE SEGMENTATION VALIDITY GATE HAS BEEN EXECUTED AND PASSED.** `check-env --full`'s
      `_selftest_drop_granularity()` drove 1 MiB each way through a 5 %-per-direction link and
      measured first-pass sequence holes: **s2c 20 of 21 gaps single-segment, c2s 27 of 27**.
      `verify_segmentation()` (`tcp_min_tso_segs=1` in both namespaces, `gso_max_segs 1` on both
      veth ends, both read back) took on a real kernel. Zero oversized frames at every MTU.
      The console output was **not** captured to a file, **and the captures it measured have since
      been overwritten** (§3.2), so the 20/21 and 27/27 figures are now recorded rather than
      re-derivable. What *is* re-derivable from `cliff.db` is the guard read-back in all 50 blocks,
      zero oversized frames at every MTU, and a one-sided netem-counter residual. Re-run the gate with
      its output redirected to a file — §7 action 4. **But do not write anywhere that the gate has
      never been run: that was true of an earlier state of this project and is false now.**
- [x] **ML-DSA-44 certificates** end to end (rcgen → rustls → webpki), depths 1–3, both profiles.
      Needs `rcgen` with `default-features=false, features=["aws_lc_rs","pem"]` — the default
      `ring` backend cannot do ML-DSA.
- [x] **Run 1** (15,000 trials, 0 failed, 25/25 blocks) and **`cliff.db`** (4,500 trials, 1 warm-up
      failure, 50/50 blocks), both internally consistent; all three working DBs at
      `PRAGMA user_version = 3`.
- [x] **Smoke path** and the **live dashboard** (`pqbench watch`, read-only, `--demo`), QA'd across
      light/dark/narrow — `docs/qa/` (27 screenshots).
- [x] **Four real bugs found and fixed**, all with evidence in `docs/IMPLEMENTATION-NOTES.md`, and summarised in §8 of this file.

### Built but UNVERIFIED

- [x] **The `rto_low` arm at scale (the worked example)** — 10,000 trials, 0 failures, floor proved by
      per-trial read-back, and the **safety check has been read: zero on every counter in both arms**
      across 900 measured clean-link handshakes per arm (§3.3). It is verified *as a demonstration*; it
      is **not** the project's optimisation, and its floor value was never swept.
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

- **THE AUTHOR'S OWN OPTIMISATION — not designed, not built.** This is the competition's required
  novelty and it is the author's work, deliberately not filled in by the `rto_low` arm. The
  constraints it must meet are `docs/STRIPE-YOUNG-SCIENTIST.md` §7.1; the arm in `rto.rs` is
  available to it as an **ablation / baseline to beat**, and `configs/sweeps/sweep-arms.yaml` as the template for a
  pre-registered two-arm grid.
- No HS-RTO policy proper (only the static `rto_low` ablation arm), no `probe1`/FLARE arm, no
  instrumentation-only phase.
- No chain-depth sweep (`chain_depths: [1]` everywhere; `[1,2,3]` = 45,000 trials).
- No `packets`-table data (`capture_packets: false` in every grid; the table is empty).
- No Condor in any dataset (deliberate, §3.4). No 0/50/200 ms MTU cells. No CI, no release
  packaging. *(The second phase **is** now committed — `de57e00`, §2.)*
- **No per-database pcap directory.** `runs/<run_id>/pcaps/` collides across databases and has already
  destroyed one dataset's captures (§3.2). §7 action 2.
- **No boundary figure**, and no figures at all for any real run (§7 action 3).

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
at 0 % loss anywhere. → `docs/RESULTS-RUN-1.md` (943 lines, every number re-derived with a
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

**The worked example (`results-arms.db`) — a fact about the instrument, not a finding about
post-quantum TLS** (→ `docs/RESULTS-ARMS.md`, §3.3 above). Lowering the retransmission-timeout floor to
8 ms for the duration of the handshake removes **38.4 %** of this grid's excess handshake time
(27.59 → 16.99 ms, CI [5.2, 16.0]), changes no median, changes no retransmission rate, and produces
**zero** spurious retransmissions on clean links in either arm. It also refuted two of its own
pre-registered claims (the floor stops binding on the RTO at exactly 100 ms; the high-latency gain is
the tail-loss probe's). **Quote this as "the harness can referee an intervention", never as the
project's optimisation** — the mechanism is prior art and the author's own optimisation is still to be
designed (§6).

---

## 6. The competition framing, and where the argument lives

> ### The split, stated once more because every write-up has to respect it
>
> | | What it is | Where it lives | May it be called the contribution? |
> |---|---|---|---|
> | **Baseline** | the harness + run 1 + the cliff experiment: a threshold rather than a slope, one segment on the client's first flight, a 224–304 ms timer, a classical placebo | `docs/RESULTS-CLIFF.md`, `docs/RESULTS-RUN-1.md`, argued in `docs/STRIPE-YOUNG-SCIENTIST.md` §1–§3 | **Yes — this is the foundation and the headline**, with the honest note that the measurement layer is partly replication |
> | **Worked example** | the `base` vs `rto_low` arms run | `docs/RESULTS-ARMS.md`, bounded to §4 of the entry | **No.** It is proof the rig can referee an intervention. Prior art in mechanism |
> | **The author's optimisation** | not designed, not built | constraints in `docs/STRIPE-YOUNG-SCIENTIST.md` §7.1 | **It will be — and it is the author's own design work.** Do not pre-empt it |
>
> The user's instruction on this project is explicit: **the baseline stands alone as the foundation,
> and the optimisation is theirs to design.** A document that blurs the three rows is wrong even if
> every number in it is right.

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
every database read-only unless you are the sweep. **No sweep is running**, so the CPU-heavy steps are
allowed — check `list-runs` first anyway.

**Actions 1–2 of the previous revision of this file are DONE:** the arms kill switch was read (zero on
every counter, both arms) and the run finished at 10,000 trials with `docs/RESULTS-ARMS.md` written.

| # | Do this | Unblocks |
|---|---|---|
| **1** | **DONE 2026-09-21, after the macOS platform split.** `export PATH="$HOME/.cargo/bin:$PATH"; cd pqbench-core && cargo build --release && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check`, then `.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/`. Measured: **46 + 12 = 58 Rust tests passed, 0 failed** (`pqbench_core` unit 46, `tests/loopback.rs` 12), **878 Python passed in 57.50 s**, clippy silent, `cargo fmt --check` exit 0. Re-run it after any change | Confirmed rather than remembered — and confirmed *after* `tcpinfo.rs`/`rto.rs` were `cfg`-split for Darwin, which is when it mattered most. |
| **2** | **Before any further sweep: make the pcap directory unique per database** (`--pcap-dir` exists; better, derive it from the DB stem in `sweep.py`) **and refuse to start a sweep into a non-empty capture directory** | Stops the next sweep destroying the arms run's captures the way the arms run destroyed `cliff.db`'s (§3.2). The arms captures are archived at `~/pqbench-archive/run-arms-pcaps.tar.gz` and are the only way to settle `RESULTS-ARMS.md` §8.7. This is the one *code* fix that is urgent, and it is small. |
| **3** | **Render the figures that do not exist.** `.venv/bin/python -m pqbench analyse --run-id 1 --db cliff.db --out figures/cliff/`; `--db results.db --out figures/run1/`; `--db results-arms.db --out figures/arms/ --arms`; then add a **boundary figure** to `plots.py` from `BoundaryQueries` (the split-state step plot and the per-arm MTU walk) | **The baseline's strongest result currently has no figure at all**, and no real run has had its five standard figures rendered. This is the cheapest credibility left on the table. |
| **4** | `sudo .venv/bin/python -m pqbench check-env --full 2>&1 \| tee docs/qa/check-env-full.log` | The segmentation gate passed but left no artefact, and the captures it measured are gone (§3.2). A reviewer will ask; "we ran it and it printed 20/21 and 27/27" is weaker than a log. |
| **5** | **The post-fix full grid.** `.venv/bin/python -m pqbench sweep --config sweep.yaml --db results-run2.db` (≈3 h, needs a TTY for sudo), then re-derive §5's headline numbers and write **`docs/RESULTS-RUN-2.md`** | The only thing that can turn run 1's key-exchange result from **NOT RESOLVED** into resolved either way. Prefer a **new DB file**: `results.db` carries the v2 `UNIQUE` key (§4) and should stay frozen as the pre-fix baseline. (Alternative: resume the aborted `run_id 2` with `--resume 2 --allow-env-drift`.) |
| 5a | in a second shell, as your normal user: `.venv/bin/python -m pqbench watch --db results-run2.db` → `http://127.0.0.1:8787` | watch a 3 h run without tailing 15,000 log lines |
| **6** | **A padded browser-size ClientHello arm** (~1,700–2,100 B) over the same MTU sweep | The baseline's biggest transferability gap: this rig's ClientHellos (220/1372/1404 B) never split at MTU 1500 while Chrome's population does. It converts "the mechanism should apply to Chrome" into a measurement, and it is what connects this project to Google's 4 %. `STRIPE-YOUNG-SCIENTIST.md` §6 limitation 3, §7 row 1. |
| **7** | **THE AUTHOR'S OPTIMISATION — design it.** Start with **`docs/ADDING-AN-OPTIMISATION.md`** (the operational recipe: plumbing, pre-registration, kill switch, the traps that produced wrong answers here), then `docs/STRIPE-YOUNG-SCIENTIST.md` §7.1 (the constraints), §5.1 (the prior art it must survive), `RESULTS-CLIFF.md` §7 (what the baseline hands forward). Then: write the pre-registration into a `configs/sweeps/sweep-*.yaml` header **before** running anything, copy `configs/sweeps/sweep-arms.yaml`'s interleaved two-arm shape, keep a zero-loss safety cell at every RTT, and install anything timer-side **before the SYN** (§3.3) | **This is the competition entry's required novelty, and it is the author's own work.** The rig can referee a candidate in ~2 h of sweep plus analysis. Do not substitute the `rto_low` arm for it — use that arm as an ablation or a baseline to beat. |
| **8** | Optional, and needed by *any* timer-side optimisation: **a post-handshake arm** (e.g. 64 kB server → client after the handshake, reporting time-to-last-byte per arm) | Converts the one safety claim that is still an argument into a measurement. The harness closes the connection at handshake completion, so it structurally cannot see congestion-state damage to application data. |
| 9 | Optional housekeeping: `rm -rf runs/2/pcaps` (37 MB) once analysed. **`runs/1/pcaps` now holds the *arms* run's captures** (§3.2) and they are the only copy outside `~/pqbench-archive/` — check what you are deleting | disk; every number is already in the DB |

On a fresh machine, before any of the above: `README.md` §1 (apt packages, rustup **inside** WSL2,
the venv) or `docs/SETUP-WSL.md`, §1.1 (the netem kernel gate — **if it fails, nothing in this project
works**), then `make build-core && make certs && pqbench check-env`, then `pqbench smoke`. **On a Mac:
§10 of this file, then `docs/SETUP-MACOS.md`.**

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
| **`tcpi_total_rto` is mostly a SYN-phase counter** | On `cliff.db` it is > 0 on 135 client trials of which **133 lost a SYN**, and **zero on 160 of the 164 handshake-phase-loss trials**. It is *not* the timer-vs-fast-retransmit discriminator `configs/sweeps/sweep-cliff.yaml` pre-registered it as. Use `dup_ack_count` by netem drop direction, and the excess quantisation, instead. | `RESULTS-CLIFF.md` §3.6 |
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
| **The core builds on macOS, but macOS can never produce a dataset row** | `tcpinfo.rs` is now `cfg`-gated per platform and every field is an `Option`; on Apple only `snd_mss` is mapped, and `rto_low` refuses to run off Linux. Darwin has **no retransmitted-segment counter**, so `tcpi_total_retrans` — this project's authoritative loss measurement — is unobtainable there in principle. A Mac row is recognisable by `total_retrans: null`, and two of the 58 Rust tests cannot pass there (56 of 58 expected). | `MOVING-TO-MAC.md` §1.1, `SETUP-MACOS.md` §1, DESIGN §13.4 |
| **An idle vCPU wakes its timers late (Lima/vz)** | In the Lima VM every netem delay ran 0..~5 ms late per direction (+5..7 ms median at 50 ms RTT, p90 ~+10) because a vCPU in WFI wakes from its timer late. `sweep --timer-keeper auto` (default) runs a 1 ms pinned sleeper per CPU (+0.2 ms) when it measures the lateness or `lima-guestagent` is active. It also shortens handshake wake-ups, so never pool keeper and non-keeper runs. VM runs made before that are not comparable. Lima's guest agent can also **step the wall clock** (journal `SyncTime`); the sweep refuses to start while that happens unless `--allow-clock-steps`. | DESIGN §13.41 |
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

## 10. Moving this to a Mac — the handover checklist

> **Three documents, three jobs.** **`docs/MOVING-TO-MAC.md`** is the **route**: day one, in order,
> including how to reach *this* Linux box from the Mac over Tailscale and the current state of the
> macOS build. **`docs/SETUP-MACOS.md`** is the **platform reference**: what runs natively, the
> per-option trade-offs, the register of unverified claims. **This section** is the **handover
> checklist**: what travels in the clone, what you must copy off this machine before you stop using
> it, and the comparability rule. Where this section and `MOVING-TO-MAC.md` disagree about a
> *procedure*, that document wins — it was written against the Mac.

**The short version: a Mac is a first-class analysis, documentation and design machine, and a
zero-class measurement machine.** macOS has no network namespaces, no `veth` and no `netem`.
Everything downstream of the SQLite database works natively; everything upstream of it needs a Linux
kernel you control. The core now *builds* on Darwin (§10.4) — which changes what you can develop and
test, and changes nothing about where a dataset may come from.

### 10.1 What travels in the clone, and what does not

The repository is `h1kv/pqbench` (private), **three commits on `main`, all pushed**. `git clone` gives
you every source file and every document. It does **not** give you these, because `.gitignore` excludes
them — know which ones you actually need:

| Not in the clone | Get it by | Do you need it? |
|---|---|---|
| `results.db`, `cliff.db`, `results-arms.db` | `gunzip` the shipped archives in `data/` (§10.3) | **Yes** — and they ship, so this is a one-liner each |
| `runs/*/pcaps/` (packet captures) | not shipped; the arms run's are archived **only on the reference machine** at `~/pqbench-archive/run-arms-pcaps.tar.gz` (94 MB) | Only for packet-level work (`RESULTS-ARMS.md` §8.7). **Copy that tarball off the WSL2 machine before you stop using it** — it is the one irreplaceable artefact outside the databases |
| `fixtures/certs/` | `pqbench generate-certs` — which needs the built core binary | Only to run trials or the 5 binary-dependent tests |
| `.venv/`, `target/` | rebuild (§10.2) | Yes |
| `figures/` | `pqbench analyse` (§7 action 3) | They have never been rendered for a real run anyway |
| `smoke.db`, `*.calibration.json` | `make smoke` (needs root, so: not on a Mac) | No |

**If you keep this box reachable** — `docs/MOVING-TO-MAC.md` §2 sets it up as a remote measurement
box over Tailscale, which is the recommended arrangement — then nothing has to be copied at all and you
keep the only environment that can produce a dataset. **Do the copy anyway**, because the captures are
the one thing no clone and no re-run can recover.

**Before you stop relying on the WSL2 machine, do these four things:** (1) confirm `git status` is clean and
`git log origin/main..HEAD` is empty; (2) copy `~/pqbench-archive/run-arms-pcaps.tar.gz` somewhere
durable; (3) note the reference environment's identity, because no Mac-produced dataset is comparable
with these (§10.5) — Ubuntu 26.04, kernel `6.18.33.2-microsoft-standard-WSL2`, i9-13900F,
Python 3.14.4, rustc/cargo 1.98.1, rustls 0.23.45, aws-lc-rs 1.18.1; (4) re-read §8's trap table once,
because half of it is about this machine's quirks and you will lose the context.

### 10.2 Mac setup, from nothing

**The full route, with the remote-measurement setup, is `docs/MOVING-TO-MAC.md` §2.** The minimum to
have a working analysis and development machine is:

```bash
# 1. toolchain (only needed if you intend to try building the Rust core at all -- see 10.4)
xcode-select --install
brew install cmake pkg-config

# 2. Rust, via rustup (same as on Linux)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# 3. the repo and the Python environment. Homebrew prefix is /usr/local on Intel Macs.
git clone https://github.com/h1kv/pqbench.git ~/pqbench && cd ~/pqbench
make venv SYS_PYTHON=/opt/homebrew/bin/python3.13
#   == /opt/homebrew/bin/python3.13 -m venv .venv && .venv/bin/python -m pip install -e '.[test]'
#   macOS Pythons have a working ensurepip, so the get-pip.py bootstrap that WSL2 needs is not needed.

# 4. what should work immediately
.venv/bin/pytest -q                      # all but 5 tests; the 5 need the binary + certs
.venv/bin/python -m pqbench check-env --no-loopback   # useful inventory; EXITS 1 on a Mac, expected
.venv/bin/python -m pqbench sweep --dry-run --config sweep.yaml   # plans a grid, runs nothing
.venv/bin/python -m pqbench watch --demo # the dashboard against synthetic data
```

`requires-python >= 3.11`; the reference machine runs 3.14.4 and `docs/SETUP-MACOS.md` §2 uses
Homebrew 3.13 — either is fine. `docs/DEPENDENCIES.md` pins every apt/cargo/pip version that was
verified on the reference machine; the Python and Rust halves are portable, the apt half is not.

### 10.3 The datasets, which is the point of having it on a Mac at all

```bash
gunzip -k data/run1-results.db.gz  && mv data/run1-results.db  results.db        # baseline, PRE-FIX
gunzip -k data/cliff-results.db.gz && mv data/cliff-results.db cliff.db         # baseline, post-fix
gunzip -k data/arms-results.db.gz  && mv data/arms-results.db  results-arms.db  # WORKED EXAMPLE
.venv/bin/python -m pqbench list-runs --db cliff.db
.venv/bin/python -m pqbench analyse --run-id 1 --db cliff.db --out figures/cliff
```

Same rules as everywhere: open read-only (`file:cliff.db?mode=ro`), filter by `run_id`, exclude
`is_warmup = 1`, and **never pool pre-fix with post-fix** (§3.1, and §9's conventions, item 7). The shipped `results.db`
archive contains only `run_id 1`; the reference machine's copy also has the aborted `run_id 2`.

### 10.4 What a Mac can and cannot do, stated plainly

1. **The core builds on macOS now — and a Mac still cannot produce a dataset row.** `tcpinfo.rs` was
   `cfg`-gated into per-platform modules for this handover (Linux `TCP_INFO`; Apple
   `TCP_CONNECTION_INFO`; nothing elsewhere), every `TcpInfoSummary` field became `Option`, and on
   Apple **exactly one** field is mapped (`snd_mss`). `rto.rs` gained
   `RTO_MIN_US_SUPPORTED = cfg!(target_os = "linux")`, so the `rto_low` arm **refuses to run** off
   Linux instead of silently running at the kernel default. **The authoritative retransmission
   counter — `tcpi_total_retrans`, which every loss result in this project rests on (DESIGN
   §13.4) — does not exist on Darwin at all**, so a Mac build is for functional testing and
   development only, and a row from one is recognisable by `total_retrans: null`. Details and the
   field-by-field refusals: `docs/MOVING-TO-MAC.md` §1.1, and `docs/SETUP-MACOS.md` §0–§1 for the
   per-capability table (both were updated for this change; `MOVING-TO-MAC.md` §1.1 is authoritative on
   build status). Two of the 58 Rust tests concern the Linux RTO floor and cannot pass on Darwin:
   expect **56 of 58** there.
2. **No sweep, ever, natively.** `ip netns`, `veth`, `tc netem`, `ethtool -K`, `sysctl net.ipv4.*` and
   namespaced `tcpdump` have no macOS equivalents; `pf`/`dummynet` is a different mechanism in a
   different place in the stack with no per-namespace drop counters and no `gso_max_segs` clamp — and
   that clamp is exactly what the segmentation validity gate depends on (§8, DESIGN §13.31).

**To measure from a Mac, the recommended arrangement is to keep *this* WSL2 box as a remote
measurement box over Tailscale — `docs/MOVING-TO-MAC.md` §2, which is written step by step — and to fall
back on the options in `docs/SETUP-MACOS.md` §5 otherwise (a native-arch Ubuntu VM under Lima being the
lightest local choice, Docker/Podman the weakest). Whichever you choose, run the **SPEC §1.1 netem
kernel gate first**
(`pqbench check-env`), because if it fails nothing in this project works, and read §4 of that document
on timing fidelity under a hypervisor before you trust a number.

### 10.5 The comparability rule, which matters more than the setup

**A dataset produced on a Mac VM is not comparable with anything in `data/`, and a dataset produced
on a Mac *natively* is not a dataset at all** (§10.4: `total_retrans` is `null` there). Different CPU,
different kernel, different virtualisation, different clock. `docs/SETUP-MACOS.md` §8 is the full
argument. Practical consequences: a new sweep elsewhere is a **new baseline**, not an extension of
run 1; and any arm comparison must be **internal to that run** — which the harness already forces, by
interleaving arms inside every netem block (§3.3). That design decision is what makes the project
portable at all: **the control travels with the experiment.**

---

## 11. Final handoff — the one screen to re-read before writing anything

1. **The baseline is the project, and it is finished.** Post-quantum key exchange has a **threshold,
   not a slope**: nothing until the ClientHello crosses one segment, then **+3.43 pp** of
   retransmitting handshakes against a flat classical placebo (DiD **+4.18 pp**), because the
   ClientHello is the only flight that cannot fast-retransmit and therefore pays a **224–304 ms
   timer**. Crossing points **MTU 1456** (hybrid) and **1424** (pure ML-KEM). → §3.2,
   `docs/RESULTS-CLIFF.md`.
2. **The certificate result is run 1's, and run 1 is PRE-FIX.** +3.24 pp, z = 5.75 survives; run 1's
   **key exchange is NOT RESOLVED, never "no effect"**. → §3.1.
3. **Compute is not the story** — ML-KEM-768's arithmetic is *cheaper* than X25519's. → §5,
   `docs/MLKEM768-BOTTLENECKS.md`.
4. **The arms run is a worked example**: −38.4 % of excess handshake time, kill switch clean, two of
   its own pre-registered claims refuted. **It is evidence about the instrument, not the project's
   optimisation.** → §3.3, `docs/RESULTS-ARMS.md`.
5. **The author's optimisation is unbuilt and is the entry's required novelty.** Nothing may stand in
   for it. → §6, `docs/ADDING-AN-OPTIMISATION.md`, `docs/STRIPE-YOUNG-SCIENTIST.md` §7.1.
6. **The honesty load-bearing items:** run 1 is pre-fix (§3.1); the validity gate passed but left no
   log (§4); `cliff.db`'s captures are gone and `pcap_path` lies across databases (§3.2); the
   ClientHello here is minimal, not browser-realistic, so the boundary result is a **lower bound**
   (§8); the measurement layer is partly replication (§6).
7. **Next three things to do:** confirm the tree is green, make the pcap directory per-database, render
   the figures. Then the post-fix grid re-run, then the author's optimisation. → §7.
8. **On a Mac:** §10, then `docs/SETUP-MACOS.md`. Analysis and design: yes. Measurement: no.

---

## Appendix: what this handoff could not verify

- **The arms run's results are now reported** (§3.3) and re-derived with their queries in
  `docs/RESULTS-ARMS.md`; the earlier partial figures in previous revisions of this file (the 26 %
  sanity check) are superseded by the finished numbers. What that document itself cannot verify is the
  **tail-loss-probe channel**, which is an inference rather than a packet-level measurement
  (`RESULTS-ARMS.md` §8.7) — settling it needs the archived captures at
  `~/pqbench-archive/run-arms-pcaps.tar.gz`.
- **The safety/kill-switch read has been done and it passed**: zero on every counter, both arms, 900
  measured clean-link handshakes per arm. What it cannot cover is application data after the
  handshake, which this harness structurally cannot observe (§7 action 8).
- **The author's own optimisation does not exist**, so nothing in this file verifies anything about it.
  Every framing statement here is about keeping that hole visible rather than filling it (§6).
- **The validity gate's console output was not saved, and its captures are gone.** The pass is
  recorded here (s2c 20/21, c2s 27/27) and corroborated in-DB by the guard read-back in all 50
  blocks, zero oversized frames at every MTU, a one-sided netem-counter residual, and the post-fix
  tag in `runs.notes` — but there is no log file and the pcaps it measured have been overwritten
  (§3.2). Action 7 fixes the log; nothing can now recover the captures.
- **Test counts HAVE now been re-run** (2026-09-21, on the free machine, after the macOS platform
  split landed): **58 Rust** (46 unit + 12 loopback) and **878 Python** passing, `cargo clippy
  --all-targets -- -D warnings` silent, `cargo fmt --check` clean. Statically there are 742 Python test
  functions (parametrize expands them) and **59** `#[test]` attributes, of which **58** compile on Linux
  (one is `#[cfg(not(target_os = "linux"))]`) and **52** on macOS (seven are `#[cfg(target_os =
  "linux")]`) — consistent with both counts. §7 action 1 is
  closed; nothing else in this appendix is affected.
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
