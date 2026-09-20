# pqbench — context handoff

**What this is:** the single orientation document for `pqbench` — state, verdicts, the research
situation, the ordered next actions and the traps.
**For:** a person or a fresh AI session picking this project up cold.
**Written:** 2026-09-21, after run #1 completed and after the prior-art/research review.
**Read this file first, then §2's reading order.**

---

## 1. Orientation (read this paragraph even if you read nothing else)

`pqbench` asks one question: **what does post-quantum cryptography cost TLS 1.3 on the network,
as opposed to in the CPU?** The mechanism under test is packetisation — a post-quantum
ClientHello carries a 1216-byte ML-KEM-768 key share, and an ML-DSA-44 certificate chain pushes
the server's first flight well past the initial congestion window, so both may cost extra
packets, and extra packets cost retransmissions and timeouts on a lossy link. The approach is a
measurement harness with packet boundaries preserved end to end: a Rust core
(`pqbench-core`, rustls 0.23 + aws-lc-rs) performs exactly **one** instrumented handshake per
process and prints a JSON `TrialResult`; a Python orchestrator (`pqbench`) drives thousands of
those across a grid of emulated network conditions built from two Linux network namespaces
joined by a veth pair and shaped with `netem`, verifies each emulation block with `ping`,
captures every trial with `tcpdump`, and stores everything in SQLite.
**The single most important thing to know: run #1 is complete (15,000 trials, 0 failures,
3 h 02 m 35 s) but it is PRE-FIX data.** A measurement-validity bug found *after* the run means netem was
dropping two TCP segments per "packet" drop, which roughly halves the harness's sensitivity to
exactly the packet-count differences the project exists to measure. The certificate result
survives that comfortably; the key-exchange null does not. The fix is implemented but
**its validity gate has never been executed** (see §3). A corrected re-run is the obvious next
step and costs about three hours of wall clock.

Secondary but load-bearing: a prior-art investigation established that the **measurement result
is already published** by three other groups, and the project brief requires a novel algorithm.
§5 is therefore not optional reading.

---

## 2. Map of the repository

Everything lives at `/home/heliosfr/pqbench` on the **WSL2 filesystem**. The repo has a `.git`
directory but, as of this writing, **no commits at all** (`git log` → "does not have any commits yet").

### 2.1 Reading order

| # | File | Lines | Why |
|---|---|---|---|
| 1 | `docs/HANDOFF.md` | (this) | state, verdicts, next actions |
| 2 | `README.md` | 498 | the operator's guide: the Status block, the documentation index, setup, build, sweep, sudo model, every measured column, troubleshooting |
| 3 | `docs/RESULTS-RUN-1.md` | 929 | **run #1's verdicts**, every number re-derived from `results.db` with a provenance tag, and §5's validity threat in full |
| 4 | `docs/SPEC.md` | 403 | what was originally asked for |
| 5 | `docs/DESIGN.md` | 1995 | **the contracts.** Every interface, CLI shape, DB column, and §13's decisions log |
| 6 | `docs/IMPLEMENTATION-NOTES.md` | 1921 | every deviation from the design and every bug found and fixed, with the evidence |
| 7 | `docs/RESEARCH-DIRECTION.md` | 506 | prior art, why the original plan was abandoned, what to build instead |
| 8 | `docs/research/*.md` | 1047 / 782 / 720 | the pre-build research: netns+netem mechanics, pcap analysis, rustls API |
| — | `docs/SETUP-WSL.md` / `docs/SETUP-MACOS.md` | 1448 / 667 | only if you are standing up a machine: zero-to-sweep on Windows+WSL2, and what a Mac can and cannot do |

**Where the contracts live:** `docs/DESIGN.md`. Its **§13 decisions log holds 31 numbered
entries** — every ambiguity in the spec, resolved, with the reasoning. Entries you cannot work
here without: **§13.1** (`latency_ms` is the *round-trip* target, split half per direction),
**§13.2** (warm-up = first N *executions* of a cell after shuffling), **§13.4** (capture point is
`veth-c` post-qdisc, so pcap retransmit counts are lower bounds), **§13.7** (`server_flight_bytes`
= total bytes read during the handshake), **§13.13** (`trials.kex_group` holds the *config* name),
**§13.20** (RTT verification uses the ping median), **§13.29** (ping reply lines are quantised),
**§13.30** (the loss-probe deadline), and **§13.31** (the one-segment-per-skb guard — the
validity fix described in §3 below). When code and design disagree, the design wins (§8).

### 2.2 Top-level tree

| Path | What it is |
|---|---|
| `README.md` | operator's guide. §1 = WSL2 setup, §1.1 = the netem kernel gate, §4 = the half-delay rule, §5 = the sudo/root model, §6 = every measured column, §9 = troubleshooting table |
| `Makefile` | `venv build-core test-core certs test check-env check-env-full smoke sweep sweep-dry-run analyse list-runs watch watch-lan watch-demo clean` |
| `pyproject.toml` | the `pqbench` package + console script; `[test]` extra |
| `sweep.yaml` | the default 15,000-trial grid (SPEC §5), heavily commented — the best single explanation of the grid |
| `sweep-smoke.yaml` | 30-trial end-to-end smoke grid (~25 s) |
| `results.db` | **the run #1 dataset, 63 MB.** Open it **read-only**: `sqlite3.connect('file:results.db?mode=ro', uri=True)` |
| `smoke.db` | the smoke run's database |
| `calibration.json`, `smoke.db.calibration.json` | duration-model calibration produced by the smoke run |
| `runs/1/pcaps/` | 15,000 nanosecond-precision pcaps, one per trial, 138 MB. Safe to delete — every number is already in the DB |
| `figures/smoke/` | the five figures for the *smoke* run (PNG + SVG + tidy CSV). **Run #1's figures have not been generated yet** |
| `data/` | the shipped artefacts (the only outputs not gitignored): `run1-results.db.gz` (4.8 MB — the whole run #1 database), `smoke-figures/*.csv`, and `data/README.md` describing both |
| `fixtures/certs/` | generated chains: `{ecdsa_p256,mldsa44}/depth{1,2,3}/{ca,chain,leaf}.pem + leaf.key` + `manifest.json`. Runtime-generated, gitignored |
| `scripts/wsl-expose.ps1` | Windows-side, run elevated: netsh portproxy + firewall rule so another device can reach `pqbench watch` |
| `docs/` | see below |
| `tests/` | 20 files: 16 × `test_{analysis,capture,cli,codenames,commands,dashboard_data,dashboard_demo,dashboard_page,dashboard_server,environment,integration_loopback,netns,profiles,runner,storage,sweep}.py` + `conftest.py`, `fake_core.py`, `pcap_synth.py`, `__init__.py` |
| `.venv/` | the Python 3.14.4 virtualenv. **Always use `/home/heliosfr/pqbench/.venv/bin/python`** |

### 2.3 `docs/`

| Path | What it is |
|---|---|
| `RESULTS-RUN-1.md` | run #1's findings and verdicts, re-derived from `results.db` with `[DB]` / `[BRIEF]` / `[BRIEF≠DB]` provenance tags. Read this before citing any number |
| `SETUP-WSL.md` | zero-to-sweep on Windows 11 + WSL2 — the long form of `README.md` §1–§3, with a 17-entry troubleshooting section |
| `SETUP-MACOS.md` | what a Mac can and cannot do (the Rust core does **not** compile on macOS as shipped) and four ways to run the sweep elsewhere |
| `SPEC.md` | the original brief |
| `DESIGN.md` | the authoritative contracts + §13's 31 decisions |
| `IMPLEMENTATION-NOTES.md` | per-area implementation notes, then every fix in chronological order. The last four sections are the four bugs of §7 |
| `RESEARCH-DIRECTION.md` | the decision document: §1 where the project stands, §2 HS-RTO, §3 the backup + switch trigger, §4 what the measurement work is now for, §5 risks and taken ground, §6 the two-sentence pitch |
| `DASHBOARD-DESIGN.md` | the `pqbench watch` page design (970 lines) |
| `DEPENDENCIES.md` | every apt/cargo/pip dependency with the exact version verified on the reference machine |
| `LIST-GROUPS.json` | a captured `pqbench-core list-groups` output: which named groups the linked provider actually offers |
| `research/netns-netem.md` | namespace + veth + netem mechanics, including the §11 self-test this harness's root check implements |
| `research/pcap-analysis.md` | the pcap analysis approach and the duration model |
| `research/rust-api.md` | rustls/aws-lc-rs API notes |
| `research/pcap_analysis_prototype.py` | throwaway prototype, superseded by `pqbench/capture.py` |
| `qa/*.png` | 24 dashboard QA screenshots (light, dark, narrow, chart crops, empty and error states) |

### 2.4 `pqbench/` (the orchestrator)

| Module | Role |
|---|---|
| `cli.py` | every subcommand, `check-env` (including the root self-test and the pure `first_pass_gaps` classifier), argument parsing |
| `commands.py` | the typed wrapper around every external command (`ip`, `tc`, `ethtool`, `tcpdump`, `ping`, `sysctl`) |
| `netns.py` | `NamespaceManager` (namespaces, veth, MTU, offloads, **the segmentation guard**), `NetemController` |
| `profiles.py` | network profiles and the half-delay/per-direction-loss arithmetic |
| `runner.py` | one trial: server → READY → tcpdump → client → collect → analyse → store |
| `sweep.py` | `SweepConfig` (YAML validation), the shuffled plan, resume, the duration model |
| `environment.py` | environment capture and the resume-time drift comparison |
| `capture.py` | pcap decode and flow analysis (`PcapFrameReader`, `FrameDecoder`, `TcpFlowAnalyzer`) |
| `codenames.py` | **single source of truth** for display labels, colours and descriptions |
| `storage/` | `schema.sql`, `models.py`, `repository.py` (`SCHEMA_VERSION = 2`). **All SQL lives here** |
| `analysis/` | `queries.py` (numpy only — no pandas, no SQL), `plots.py` (the five figures) |
| `dashboard/` | `server.py` (stdlib HTTP, read-only), `data.py`, `demo.py`, `static/index.html` (one self-contained page, no external resources) |

### 2.5 `pqbench-core/` (the Rust core)

`Cargo.toml`, `Cargo.lock`, `build.rs`, `README-BUILD.md`, and `src/`:
`main.rs` (CLI), `config.rs` (kex/cipher/group mapping), `transport.rs`, `counting.rs`
(the `CountingStream` that yields wire bytes *below* TLS), `tcpinfo.rs` (`TCP_INFO`, the
authoritative retransmission counter), `result.rs` (the `TrialResult` JSON), `error.rs`,
`certs.rs` (rcgen chain generation, including ML-DSA-44), and
`handshake/{mod,client,server}.rs`.

---

## 3. Current state — checklist

### Built and verified

- [x] **Rust core** — one handshake per process, nanosecond timings, wire-byte counters, `TCP_INFO`.
      `cargo build --release`, `cargo test --release` (35 unit + 10 loopback), `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`: all clean.
- [x] **Python orchestrator** — namespaces, netem, ping verification, per-trial capture, SQLite, resume, root re-exec.
- [x] **825 Python tests pass**: `.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/`
- [x] **ML-DSA-44 certificates work** end to end (rcgen → rustls → webpki), depths 1–3, both profiles.
      Requires `rcgen` with `default-features=false, features=["aws_lc_rs","pem"]` — the default `ring` backend cannot do ML-DSA.
- [x] **Run #1 complete and consistent** — `run_id 1`, status `finished`, 15,000 trials, **0 failed**, 1,500 warm-ups excluded, 25/25 emulation blocks verified `ok`, `capture_point = veth-c-post-qdisc`, `PRAGMA user_version = 2`.
- [x] **Smoke path** — `smoke.db` + `figures/smoke/` (all five figures, PNG + SVG + CSV) + calibration.
- [x] **Live dashboard** (`pqbench watch`) — read-only, `--demo` mode, QA'd across light/dark/narrow (`docs/qa/`).
- [x] **Four real bugs found and fixed** — see §7; all documented with evidence in `docs/IMPLEMENTATION-NOTES.md`.

### Built but UNVERIFIED — read this twice

> ### ⚠ THE SEGMENTATION VALIDITY GATE HAS NEVER BEEN EXECUTED.
>
> The fix for the 2-MSS drop bug is implemented (`pqbench/netns.py`:
> `net.ipv4.tcp_min_tso_segs=1` in both namespaces, `gso_max_segs 1` on both veth ends, both
> **read back** and `verify_segmentation()` raising `NetnsError` if either did not take), and the
> gate that would prove it works was added to `check-env --full`
> (`EnvChecker._selftest_drop_granularity()`: ~1 MiB each way through a 5 %-loss link, then assert
> that first-pass sequence holes of **one** MSS dominate in both directions).
>
> **Neither the fix nor the gate has ever run against a real kernel.** No namespace, `tc`,
> `tcpdump` or `sysctl` command was issued when they were written — root was unavailable and a
> sweep was in progress. Only the *pure* parts are unit-tested, against synthetic pcaps
> (`tests/pcap_synth.BulkTransferFixture`). Applying the gate's criterion to run #1's archived
> pcaps (50 two-MSS holes vs 30 one-MSS, server→client) does correctly **fail**, so the gate
> reproduces the bug it was written for — on paper.
>
> **Run it before you trust any new data.** It is next action #1.

- [ ] `verify_segmentation()` / `_limit_segmentation()` against a real kernel — never executed.
- [ ] `_selftest_drop_granularity()` (the drop-granularity gate) — never executed.
- [ ] Any **post-fix** dataset. Post-fix runs are identifiable by `segmentation_guard=one_segment_per_skb/v1` in `runs.notes`; run #1's notes read only `default grid; tcp_metrics_policy=flush_per_trial; calibration=…`, i.e. **pre-fix**, confirmed.

### Known-broken / invalidated

- **Run #1's byte-level loss ran ≈1.63× the configured rate, in correlated pairs, at 2-segment
  granularity.** `net.ipv4.tcp_min_tso_segs` defaults to 2 on this kernel, so
  `tcp_tso_autosize()` put two segments in every skb; netem's qdisc runs *before*
  `validate_xmit_skb()` splits a GSO skb, so one configured "per-packet" drop deleted **2 MSS**.
  Evidence, re-measured over the **whole finished run** with `cli.first_pass_gaps` (the
  authoritative measurement; `docs/RESULTS-RUN-1.md` §5.2, Appendix A8): of **1,004** trials with
  exactly one `netem_drops_s2c` and none c2s, **80** had a measurable first-pass hole — **50 of
  exactly 2 MSS (2,896 B), 30 of exactly 1 MSS, 0 ragged**, i.e. **1.625 MSS removed per drop**.
  Under *independent* per-packet loss a two-segment hole needs a second drop, and the slice is
  selected to contain exactly one, so at ≤ 5 % per direction a 2-MSS hole should be far rarer, not
  62.5 % of them. The client→server slice (1,178 trials, 143 holes) is *entirely* ragged (58/6/64 B),
  so the defect is confined to the s2c direction — the one carrying the post-quantum bytes.
  Earlier, smaller mid-run slices reported the same verdict with different counts (`IMPLEMENTATION-NOTES.md`:
  19 × 1 MSS vs 20 × 2 MSS of 39 holes; and 7 vs 14 from the original 1200-pcap scan; the handoff
  brief: 13 vs 26, and 1.67× rather than 1.63×). **Quote the full-run figures above, not those.**
  Every existing check passed, because the *wire*
  frames were correctly ≤ 1514 B and the ethtool features genuinely were off — they bound the
  frames, not the skb handed to the qdisc.
  **Consequence:** the certificate result (z = 5.75) survives; **the key-exchange null does not** —
  it sits exactly in the range where this artefact could mask a real effect.
- **`docs/RESEARCH-DIRECTION.md` §1 and §4 quote the *partial*-run numbers** (9,501 trials:
  hybrid +0.29 pp z=0.21, cert +4.71 pp z=4.15). The final 15,000-trial figures in §4 below
  supersede them. The *conclusions* are unchanged; the digits are not.
- **Run #1's figures were never rendered.** `figures/` contains only `smoke/`.

### Not built

- Nothing from `docs/RESEARCH-DIRECTION.md` §2.4 — no HS-RTO, no instrumentation phase, no
  per-trial arm factor, no `probe1`/FLARE arm, no safety arm.
- No chain-depth sweep (`chain_depths: [1]` in `sweep.yaml`; `[1,2,3]` = 45,000 trials).
- No `packets`-table data (`capture_packets: false` for the default grid; the table is empty).
- No git history, no CI, no release packaging.

---

## 4. Findings so far, in three sentences

Across 15,000 trials the median TLS 1.3 handshake is **exactly one RTT** for every one of the
three key exchanges at every latency and loss cell (max spread 0.099 ms), because all three
ClientHellos — 220 B classical, 1404 B hybrid, 1372 B pure-PQ — still fit inside one 1448-byte
segment, and ML-KEM's own computation costs only +0.05 ms, visible solely at 0 ms RTT
(0.510 ms → 0.563 ms p50). On lossy links the
key exchange shows **no significant retransmission effect** (Sparrow 9.08 %, Osprey +0.56 pp
±1.35 z=0.81, Falcon +0.67 pp ±1.35 z=0.97 — directionally consistent with theory but about half
the harness's resolution) while the **certificate does**: ECDSA-P256 7.87 % vs ML-DSA-44 11.11 %,
**+3.24 pp ±1.10, z = 5.75**. The cost, when a retransmission lands, is one retransmission
timeout — Δp50 +6.4 ms at 0 ms RTT rising to +458.3 ms at 200 ms RTT (2–3 RTTs at every real
latency), ≈ +15 ms (ECDSA) vs ≈ +22 ms (ML-DSA) averaged over a lossy link, a ratio of ~1.4–1.5×
that is more robust than the absolute milliseconds — and at 0 % loss there are **zero**
retransmissions across every trial and every configuration.

→ **Full numbers, per-cell tables and the caveats: `docs/RESULTS-RUN-1.md`** (929 lines; every
figure above is re-derived there from `results.db` and tagged with its provenance). Its §6.4 lists
the six places the original handoff brief disagreed with the database — the database won all six,
and the numbers in this section are the corrected ones.

---

## 5. The research situation (do not skip this)

**The project brief requires a new algorithm or a substantial novel improvement. A measurement
study is not sufficient — and the measurement result is already published.** Paquin, Stebila &
Tamvada (PQCrypto 2020), Cloudflare (2021) and Kampanakis & Aggarwal (NIST PQC 2024) ran
essentially this grid, several with the same netns+veth+netem methodology, and reached the same
conclusion. Run #1 is therefore **replication with the standardised algorithms** (ML-KEM / ML-DSA
rather than Round-3 candidates) — say that first, in any write-up, because leading with it as
discovery is the fastest way to lose a reviewer.

Four candidate contributions were generated and adversarially reviewed. **All four scored
poorly — 18, 15, 13 and 12 out of 30 — and the best managed novelty 5/10.** One grudging pass,
three rejections, plus real defects found in the shared evidence base. The outcome:

| | Direction | Status |
|---|---|---|
| **Primary** | **HS-RTO** — a handshake-scoped, flight-aware retransmission-timeout policy: because a TLS endpoint knows, at the instant it writes an authentication flight, exactly how many segments it is, that it is the whole transfer and that it is terminal, it can derive the timer from the flight's own recoverability rather than from RFC 6298's single-sample variance inflation, then restore standard behaviour at handshake completion | recommended (`RESEARCH-DIRECTION.md` §2) |
| **Backup** | **FLARE-minimal** — one proactive, protocol-legal, semantically void record after the server's Finished, converting timer-driven tail recovery into ACK-driven recovery for ~22–88 bytes. It is already arm `probe1` of the primary's evaluation, which is why it is the backup | on the shelf, with a data-driven switch trigger (§3) |

**Switch trigger (decided by data, by end of week 3):** switch to the backup if HS-RTO's pooled
mean-excess margin over `static_lo` at 100–200 ms RTT is under 10 ms *or* under 1.5× its bootstrap
standard error, or if it produces any spurious RTO / DSACK in the 0 %-loss cells.

**Prior art each must survive** (`RESEARCH-DIRECTION.md` §2.3 and §5.2 — cite these *first* and
distinguish honestly):

- **HS-RTO:** TCP-BPF `BPF_SOCK_OPS_TIMEOUT_INIT` / `TCP_BPF_RTO_MIN` (Brakmo, netdev 2017,
  deployed at Google) — *the dangerous one*; Vasudevan et al., SIGCOMM 2009 (eliminating the
  minimum RTO, with the safety argument); the static/administrative versions
  (`ip route rto_min`, `net.ipv4.tcp_rto_min_us`, `tcp_metrics`) — these are the ablation arms;
  RFC 6298 §2.2/§5 itself.
- **FLARE-minimal:** RFC 8985 RACK-TLP, RFC 3042, RFC 5827, RFC 9002 §6.2.4, and **Flach et al.,
  SIGCOMM 2013, "Reducing Web Latency: the Virtue of Gentle Aggression"** (Reactive, not
  Proactive, is the closest work). The ack-elicitation primitive is standardised, enabled on the
  measuring kernel, **and patented** (US 11902207 / 12445254; US 8819512 / 9246636). Only its
  placement, layer and sizing are available as a claim.

**Ground that is already taken — do not walk into it** (§5.2): all certificate-size mitigation
(Merkle Tree Certificates, Abridged Certs, suppressing intermediates, Trust Anchor IDs, raw public
keys, KEMTLS); FEC in every form (and the physics: parity in the same TCP byte stream travels
*behind* the hole it repairs, so it can never repair earlier than TCP does — this is why the
project's original FEC plan was abandoned); ack-elicitation as a primitive; per-connection RTO
from context; record-size / flight re-segmentation (Cloudflare shipped it in 2015 **and reverted
it**, and the arithmetic fails). Thin-stream options are a verified dead end on this kernel.

---

## 6. NEXT ACTIONS, in order

Every command runs from `/home/heliosfr/pqbench`. `sudo` needs an **interactive TTY** (see §7).

| # | Do this | Unblocks |
|---|---|---|
| **1** | `sudo .venv/bin/python -m pqbench check-env --full` | **Executes the never-run validity gate.** Proves (or refutes) that the segmentation fix works and that netem now drops one segment at a time. Nothing below is trustworthy until this passes. Expect `ok segmentation guard: one_segment_per_skb/v1 …` and `ok drop granularity s2c/c2s: … one-segment gaps dominate`. |
| **2** | `.venv/bin/python -m pqbench sweep --config sweep.yaml --db results-run2.db` | **The post-fix dataset** (~3 h). Re-runs the identical grid with 1-segment drop granularity, so the key-exchange null can finally be tested at full resolution. Verify afterwards that `runs.notes` contains `segmentation_guard=one_segment_per_skb/v1`. Use a **new** DB file — keep `results.db` frozen as the pre-fix baseline. |
| 2a | `.venv/bin/python -m pqbench watch --db results-run2.db` (second shell, as your normal user) → `http://127.0.0.1:8787` from Windows | watch the 3 h run without tailing 15,000 log lines |
| **3** | `.venv/bin/python -m pqbench analyse --run-id 1 --out figures/run1/` and the same for run #2 | The five figures + tidy CSVs, for both datasets. Run #1's figures were never rendered. Pre-/post-fix comparison is itself a result. |
| **4** | Re-derive the §4 headline numbers on the post-fix data and update `docs/RESULTS-RUN-1.md` / add `RESULTS-RUN-2.md` | Decides whether the key-exchange null is real or was an artefact of 2-segment drops — the one open scientific question in the measurement work. |
| **5** | Work `docs/RESEARCH-DIRECTION.md` §2.4 **Phase 0** (validity gate + netstat-counter recording), then Phase 1 (instrumentation, no behaviour change, ship and re-baseline) | The novel contribution. Phase 0 is mostly done by action #1; §5.1 lists what else must be re-fitted (the `C(ACK budget)` curve) or dropped before anything is built on it. |
| 6 | Commit the repository (there is **no git history at all**) | reproducibility; `runs.git_commit` currently records a commit-less tree |
| 7 | Optional: `rm -rf runs/1/pcaps` (138 MB) once run #1 is analysed | disk; every number is already in the DB |

Before any of this, on a fresh machine: `README.md` §1 (apt packages, rustup **inside** WSL2, the
venv), §1.1 (the netem kernel gate — **if it fails, nothing in this project works**), then
`make build-core && make certs && pqbench check-env`, then `pqbench smoke`.

---

## 7. Gotchas a newcomer will otherwise rediscover painfully

| Trap | What actually happens | Where |
|---|---|---|
| **aws-lc's lazy RNG seeding** | The first `SecureRandom::fill` in a process costs **~16.5 ms**; every call after costs ~2 µs. Every trial spawns a fresh server, so this landed *inside* the timed handshake and made every measurement read a constant ~17 ms. Fixed by warming crypto before READY/connect — loopback handshakes went from ~17 ms to 0.4–0.6 ms. **If handshake times look suspiciously uniform, suspect an un-warmed crypto path.** | `IMPLEMENTATION-NOTES.md` "Orchestrator fix: aws-lc one-time RNG seeding" |
| **`ping`'s decimals are quantised** | iputils prints *fewer* decimals as RTT grows (whole milliseconds at ≥ 100 ms) while its summary line keeps 3 dp. Mixing the two sources stored a median **below the minimum**. Fixed by deriving the resolution from the printed digits, recording it as `profile_verifications.rtt_quantum_ms`, and projecting order statistics onto the measured range. This bumped `SCHEMA_VERSION` to 2. | DESIGN §13.29 |
| **`ping -i` is not honoured when replies are in flight** | The 1000-packet loss probe aborted the whole sweep seconds after launch. `ping` pays a flat **~+4.8 ms per send** when replies are outstanding (5.03 ms/packet at 0 ms RTT vs 9.79 ms/packet at 24 ms — it saturates, it does not scale with RTT), so the probe needed ~10 s against a 10.04 s timeout. Fixed with a hard 12 s `ping -w` deadline, a timeout derived from it, and by downgrading a failed probe to a recorded warning instead of killing a 3-hour run. | DESIGN §13.30 |
| **`/mnt/c` is forbidden** | The repo **must** live on the WSL2 filesystem (`/home/...`). The 9p translation layer corrupts timing. The spec forbids it. Never write project files under `/mnt/c`. | `README.md` intro, SPEC |
| **`sudo` needs a TTY** | There is no NOPASSWD rule on this machine. `sweep` and `smoke` re-exec themselves under `sudo` and prompt **once**; without a terminal the CLI prints the exact command and exits **3** rather than hanging. Agents and CI cannot run the root paths — a human must paste the command. `check-env` never escalates by itself. | `README.md` §5 |
| **A minimal ClientHello fits one packet; a browser's may not** | This is the most important caveat on the headline result. `hybrid` deliberately offers **exactly one** key share (DESIGN §13.6), so 1404 B fits one 1448-byte segment and the key exchange costs nothing extra. A real browser sends ALPN, SNI, session tickets, GREASE, ECH and often *two* key shares — that ClientHello can exceed one segment, where the effect this project measures would finally appear. **The null result is scoped to a minimal ClientHello and may understate the real-world effect.** | DESIGN §13.6, `README.md` §6 |
| **Offloads off ≠ one segment per skb** | `ethtool -K … tso off gso off gro off tx off` bounds the *wire frames* (≤ 1514 B) but not the skb the sender hands the qdisc. This is exactly how the 2-MSS drop bug hid from every check. A frame-size assertion can never see it; hole sizes can. | DESIGN §13.31 |
| **`latency_ms` is the RTT, not the one-way delay** | netem installs `latency_ms / 2` on **each** egress. Installing the full value on both ends silently doubles every latency number — which is why the ping verification before each block is mandatory and stored. `tc … delay 25000us`: always give the unit, a bare number is *nanoseconds*. | `README.md` §4, DESIGN §13.1 |
| **Loss is per direction** | `loss random p%` on both egresses; the round-trip loss is ≈ 2p and is recorded alongside (`runs.loss_model = 'per_direction'`). | `README.md` §4 |
| **pcap retransmit counts are lower bounds** | The tap sits *after* the client egress qdisc, so netem-dropped frames never appear. The authoritative counters are `client_tcpi_total_retrans` / `server_tcpi_total_retrans` (from `TCP_INFO`) and `netem_drops_*`. | DESIGN §13.4 |
| **Linux-only, by construction — and the Rust core does not even compile on macOS** | Network namespaces, veth and netem do not exist on macOS or Windows, so a sweep is impossible there. Worse: `pqbench-core/src/tcpinfo.rs` is headed "Linux-only" but carries **no `#[cfg(target_os = …)]` guard** and uses `libc::tcp_info`, `libc::SOL_TCP`, `libc::TCP_INFO` — none of which exist on Apple targets in the pinned `libc 0.2.189` — so `cargo build --release` **fails to compile** on `aarch64-apple-darwin` / `x86_64-apple-darwin`. Darwin's `tcp_connection_info` has no `tcpi_total_retrans` either, so the project's authoritative counter is unobtainable there in principle. On a Mac, as shipped, you get the Python suite (820 run / 5 skip), `analyse`, `list-runs`, `sweep --dry-run` and `watch --demo` — nothing that needs the binary, until a cfg-gating patch lands. | `docs/SETUP-MACOS.md` §1 |
| **`wsl --shutdown` wipes `/run/netns`** | Setup is idempotent — stale `ns_client`/`ns_server` and veths are deleted first. After a hard kill: `sudo ip netns del ns_client; sudo ip netns del ns_server`. It also changes the WSL2 IP, so re-run `scripts/wsl-expose.ps1`. | `README.md` §5, §9 |
| **This Ubuntu's `python3` has no `ensurepip` and no `pip`** | The venv was created with `python3 -m venv --without-pip .venv` and pip bootstrapped from `get-pip.py`. Don't be surprised when `python3 -m venv` alone produces a pip-less venv. | `DEPENDENCIES.md` |
| **Root-owned outputs** | Normal exits `chown` everything back to the invoking user. After a hard kill: `sudo chown $USER:$USER results.db`. The DB uses `journal_mode=DELETE`, so no root-owned `-wal`/`-shm` linger. | `README.md` §5 |
| **`--resume` re-validates the environment** | A `make build-core`, a WSL update or a different checkout makes resume refuse with exit 2. `--allow-env-drift` continues and records the difference in `runs.notes`. | DESIGN §13.12, `README.md` §3.1 |

---

## 8. Conventions

1. **Codenames are display labels only.** `pqbench/codenames.py` is the single source of truth for
   label, colour and one-line description. The canonical names `classical | hybrid | pq_only` stay
   exactly as they are in the YAML, on the command line, in `trials.kex_group`, and in every CSV
   column and JSON key.

   | Codename | Config | Group | Codepoint | Colour |
   |---|---|---|---|---|
   | **Sparrow** | `classical` | X25519 | `0x001d` | blue `#2a78d6` |
   | **Osprey** | `hybrid` | X25519MLKEM768 | `0x11ec` | orange `#eb6834` |
   | **Falcon** | `pq_only` | MLKEM768 | `0x0201` | aqua `#1baf7a` |

   *Falcon here is the pure post-quantum **key exchange** (ML-KEM-768) and has nothing to do with
   the FN-DSA/Falcon signature scheme. The codename carries that disclaimer wherever it appears.*

2. **Medians and percentiles, never means.** p25/p50/p75/p95/p99. Network latency is right-skewed
   and a mean misleads. This applies to figures, the dashboard and any new analysis.

3. **No raw SQL outside the repository layer.** All SQL lives in `pqbench/storage/`
   (`schema.sql`, `repository.py`). `pqbench/analysis/queries.py` is numpy-only — no pandas, no SQL.

4. **The design wins when code and design disagree.** `docs/DESIGN.md` is authoritative; a
   deliberate deviation is not a deviation until it is written into
   `docs/IMPLEMENTATION-NOTES.md`, and a resolved ambiguity belongs in DESIGN §13.

5. **Open `results.db` read-only** unless you are the sweep:
   `sqlite3.connect('file:results.db?mode=ro', uri=True)`. The dashboard does this too, so
   watching can never corrupt a run in progress.

6. **Failures are data.** A failed trial is stored with its `error_kind` and is skipped on resume
   exactly like a success. Warm-ups are stored with `is_warmup = 1` and excluded from every statistic.

7. **Every deviation gets written down.** That discipline is why the four bugs of §7 are
   recoverable facts rather than folklore — keep it.

---

## Appendix: things this handoff could not verify

- **`docs/RESULTS-RUN-1.md` now exists** (929 lines) — it was a sibling deliverable written in
  parallel with this file, so §4's pointer was a forward reference at the time of writing and is
  not one any more. Where the two ever disagree, `RESULTS-RUN-1.md` wins: it recomputes from
  `results.db` and shows its queries.
- **The per-candidate research scorecards are not in the repo.** The scores 18/15/13/12 out of 30
  and "best novelty 5/10" come from the review process; `RESEARCH-DIRECTION.md` records the
  *survivors* and the dismissed families (§5.2), not a score per named candidate. Only HS-RTO and
  FLARE-minimal are named there.
- **The segmentation fix and its gate have never touched a real kernel** — the central unverified
  claim in this project. §3.
- **Run #1's figures have never been rendered**, so no figure in `figures/` reflects the full grid.
- **The 1-MSS-vs-2-MSS hole split was recorded inconsistently, and has since been settled.**
  `docs/IMPLEMENTATION-NOTES.md` gives 19 vs 20 (re-measured with `cli.first_pass_gaps` on a mid-run
  slice of 39 holes) and 7 vs 14 (original 1200-pcap scan); the handoff brief for this document gave
  13 vs 26 and an inflation factor of 1.67×. All of those were partial slices. `docs/RESULTS-RUN-1.md`
  §5.2 re-measured the **whole finished run** — 1,004 trials, 80 holes, **50 paired / 30 single /
  0 ragged, 1.625 MSS per drop** — and that measurement was independently reproduced while this
  handoff was integrated. **Quote 50/30 and 1.625×, not the earlier figures**; all of them support
  the same verdict.
- **`docs/RESEARCH-DIRECTION.md`'s own statistics are the partial-run ones** (9,501 trials) and
  disagree in digits with §4's final numbers. Conclusions match; treat §4 as current.
