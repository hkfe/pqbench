# pqbench — post-quantum TLS 1.3 handshake benchmark harness

`pqbench` measures the **network delivery cost** of post-quantum cryptography in TLS 1.3. A
post-quantum ClientHello (X25519MLKEM768: one 1216-byte key share) is 1404 bytes — it *just* fits
one segment at MTU 1500, and stops fitting below MTU 1456; and ML-DSA certificate chains grow the
server's first flight from ~750 B to ~7.8 kB at depth 1, and past the 14,480-byte initial congestion
window at depth 3. Both are **structural** boundaries rather than smooth costs, which is the thing
this harness is built to find: it quantifies what they cost across a grid of emulated network
conditions (**MTU** × RTT × loss), with **packet boundaries preserved end to end**:

* a Rust core (`pqbench-core`, rustls 0.23 + aws-lc-rs) that performs exactly **one** handshake per
  process and prints a JSON `TrialResult` with nanosecond timings and wire-byte counters;
* a Python orchestrator (`pqbench`) that builds two Linux network namespaces joined by a veth pair
  (**configurable MTU, 1280–1500**, offloads off, one segment per skb), shapes both ends with
  `netem`, verifies the emulation with `ping`, captures every trial with `tcpdump`, stores everything
  in SQLite and renders the figures;
* a read-only live dashboard (`pqbench watch`, §3.2) that serves progress, the emulation
  verdicts and three charts from the results database while the sweep runs.

Everything runs **inside WSL2** (Ubuntu). Nothing runs on Windows. Keep the repository on the
WSL2 filesystem (`~/pqbench`), never under `/mnt/c/`.

Read `docs/SPEC.md` (what was asked) and `docs/DESIGN.md` (every interface, column and decision)
before changing anything. This README is the operator's guide.

> ### What is established here, what is scaffolding, and what is still to be built
>
> | | | |
> |---|---|---|
> | **THE BASELINE — the project, and it is finished** | The harness plus two datasets: post-quantum key exchange has a **threshold, not a slope**. It costs nothing until the ClientHello stops fitting one segment, and then it costs **+3.43 pp** of retransmitting handshakes while a classical control over the identical MTU range stays flat. The mechanism: the ClientHello is the only flight in TLS 1.3 that cannot fast-retransmit, so every loss of it pays a **224–304 ms timer**. | `docs/RESULTS-CLIFF.md`, `docs/RESULTS-RUN-1.md`, argued in `docs/STRIPE-YOUNG-SCIENTIST.md` §1–§3 |
> | **SCAFFOLDING — a worked example, not the contribution** | One intervention (lower TCP's retransmission-timeout floor to 8 ms for the duration of the handshake) built and measured against a concurrent interleaved control, with a pre-registration and a zero-count safety kill switch. It exists to prove the rig can **referee** an intervention; its mechanism is prior art. | `docs/RESULTS-ARMS.md` |
> | **STILL TO BE BUILT — the author's own optimisation** | Not designed, not built. This is the competition entry's required novelty and it is the author's own design work. **The worked example does not stand in for it, anywhere.** | `docs/ADDING-AN-OPTIMISATION.md`, `docs/STRIPE-YOUNG-SCIENTIST.md` §7.1 |

---

## Status (2026-09-21, evening)

**The tree is green as of 2026-09-21:** 58 Rust tests (46 unit + 12 loopback) and 878 Python tests
passing, `cargo clippy --all-targets -- -D warnings` silent, `cargo fmt --check` clean — re-verified
after `tcpinfo.rs` and `rto.rs` were split per platform so the core also builds on macOS (where 52 of
the 59 Rust tests run, and **no dataset row may ever be produced**; `docs/MOVING-TO-MAC.md` §1).

**Three datasets exist, all three sweeps are finished, and no sweep is running.** Start at
**`docs/HANDOFF.md`** for state, ordered next actions and the Mac migration (§10), and
**`docs/STRIPE-YOUNG-SCIENTIST.md`** for what is being claimed and why. Datasets **1 and 2 below are
the baseline — the project's result. Dataset 3 is the worked example, and is not the project's
optimisation.**

**1. `results.db` — run #1, the full grid, and a second aborted run.** `run_id 1`: 15,000 trials,
zero failures, 25/25 emulation blocks verified, 3 h 02 m 35 s. `run_id 2`: a post-fix partial,
**aborted** by Ctrl-C at 4,033 trials, 7 lossy cells only, never analysed. **Every query against
`results.db` must filter by `run_id`** or it pools two different measurement regimes. Run #1's two
headline results point in opposite directions. The **certificate** result is significant: an
ML-DSA-44 chain raises the probability that a handshake retransmits on a lossy link from 7.87 % to
11.11 % — **+3.24 pp ±1.10, z = 5.75** — because the server's first flight grows from 2 to 6 wire data
frames. The **key-exchange** result is **NOT RESOLVED**: Sparrow 9.08 %, Osprey +0.56 pp (z = 0.81),
Falcon +0.67 pp (z = 0.97), at this grid's fixed MTU of 1500 where all three ClientHellos still fit
one 1448-byte segment.

> **Run #1 is pre-fix data, and this must be said wherever run #1 is cited.** A measurement-validity
> bug found *after* the run — `net.ipv4.tcp_min_tso_segs` defaults to 2, so one netem drop removed two
> consecutive segments (measured over the whole run: **1.625 MSS removed per drop**, server→client) —
> roughly halves the harness's sensitivity to exactly that one-frame difference. The certificate
> verdict (~4 segments) survives it comfortably. The key-exchange comparison (~1 segment) sits exactly
> in the range the artefact could mask, so it must be read as **NOT RESOLVED**, never as *no effect*.

**2. `cliff.db` — the MTU/packet-boundary experiment, post-fix. THE BASELINE'S STRONGEST RESULT, and
the project's headline.**
4,500 trials in 56 m 58 s, one failed warm-up, 50/50 blocks verified, certificate held constant so
the key exchange is the only thing varying. Measured ClientHellos are **220 B (Sparrow) / 1372 B
(Falcon) / 1404 B (Osprey)** against an effective MSS of **MTU − 52**; Osprey splits below MTU
**1456**, Falcon below **1424**, Sparrow never. Pooling on **split state** rather than MTU: a
two-segment post-quantum ClientHello raises the retransmission rate from **8.50 % to 11.93 %,
+3.43 pp (CI ±2.80, z 2.25 pooled / 2.40 unpooled)**, while the classical control over the identical
MTU range moves **−0.75 pp** — difference-in-differences **+4.18 pp**. The cost is a **retransmission
timeout**, because the ClientHello is the one flight in the handshake that cannot fast-retransmit
(measured: 0 of 69 client→server losses produced a duplicate ACK, against 30 of 72 server→client,
z 6.04); that timeout is **224 ms at 20 ms RTT and 304 ms at 100 ms**, not the 200 ms floor usually
quoted. **So the key exchange is not free — it is free above a threshold and costs several percentage
points below it, and the threshold sits inside ordinary VPN, tunnel and mobile MTUs.** Full
write-up with every query: **`docs/RESULTS-CLIFF.md`**.

**3. `results-arms.db` — THE WORKED EXAMPLE, finished. Not the project's optimisation.** 10,000
trials in 2 h 01 m, zero failures, hybrid only, two interleaved arms: `base` (today's behaviour,
byte-for-byte unchanged, no `setsockopt` at all) and `rto_low` (TCP's retransmission-timeout floor
lowered from 200 ms to 8 ms **for the duration of the handshake only**, then restored, with the value
read back per trial). **Safety first, because it was pre-registered first:** across 900 measured
clean-link handshakes per arm at five RTTs there were **zero** spurious retransmissions, zero
retransmissions of any kind, zero timeouts and zero duplicate-ACKed bytes — in both arms. On lossy
paths mean excess handshake time falls **27.59 → 16.99 ms, −38.4 %, 95 % CI [5.2, 16.0] ms**, with
**medians unchanged** (it is a tail result) and retransmission **rates unchanged** (13.47 % vs
13.50 %). It also refuted two of its own pre-registered claims: the floor stops binding on the RTO at
exactly 100 ms RTT, and the high-latency gain comes from the tail-loss-probe timeout instead.

> **Read that result as evidence about the instrument, not as the project's achievement.** The
> mechanism (per-socket RTO tuning) is prior art, the 8 ms floor is this kernel's minimum rather than a
> tuned optimum, and the safety evidence stops at the handshake's last byte. **The optimisation this
> project will be judged on is still to be designed and built by the author** — see
> `docs/ADDING-AN-OPTIMISATION.md` and `docs/STRIPE-YOUNG-SCIENTIST.md` §7.1. Full write-up:
> **`docs/RESULTS-ARMS.md`**.
>
> **While a sweep runs, this machine is a latency benchmark: do not `cargo build`, `cargo test`,
> `pytest` or start any load generator** — that has already contaminated a run once. Nothing is running
> now; confirm with `pqbench list-runs` before anything CPU-heavy.

**The segmentation fix is implemented (`pqbench/netns.py`), gated in `check-env --full`, and the gate
has been executed under root and PASSED** — 1 MSS in both directions. It wrote no log file, and the
captures it measured have since been overwritten (see below), so the pass is *recorded* rather than
re-derivable; re-running it with `2>&1 | tee` is `docs/HANDOFF.md`'s §7 action 4.

> **Known provenance defect.** `runs/<run_id>/pcaps/` is derived from `run_id`, and `run_id` restarts
> at 1 in every database — so run #1, `cliff.db` and `results-arms.db` all claim the same filenames,
> and **the arms run has overwritten `cliff.db`'s 4,500 captures.** Pcap-*derived columns* in the
> database are unaffected (computed at capture time) and no published number changes, but nothing
> packet-level can be re-derived from those runs. Make the capture directory unique per database
> before the next sweep.

---

## Documentation

| document | what it is | who should read it |
|---|---|---|
| `docs/HANDOFF.md` | project state, the **baseline / worked example / still-to-be-built** split, all three datasets with an explicit can-support / cannot-support verdict each, the ordered next actions with exact commands, twenty-four gotchas, §10 **the Mac migration checklist** and §11 a one-screen final handoff | **start here** — anyone, human or AI, picking the project up cold |
| `docs/STRIPE-YOUNG-SCIENTIST.md` | **the competition entry's argument, baseline-first**: a framing box saying what is and is not claimed, the question, a seven-link attackable chain of reasoning with the statistics for each link, §4 = the worked example confined to one bounded section, an eight-row prior-art table with what each source leaves open, ten stated limitations, and §7.1 = what the author's own optimisation must satisfy | a judge, a supervisor, or anyone who wants to know what is claimed as novel and where to attack it |
| `docs/RESULTS-CLIFF.md` | `cliff.db`'s findings: seven verdicts, the crossing points, the split-state test with its classical placebo, the fast-retransmit failure measured directly, the recovery-mode decomposition, five threats to validity, and a query appendix so every number can be re-derived | anyone who wants to cite, review or re-derive **the project's strongest result** |
| `docs/RESULTS-RUN-1.md` | run #1's findings and verdicts, every number re-derived from `results.db` with a provenance tag, per-cell tables, the pre-fix validity threat in full | anyone who wants to cite, review or re-derive a run-#1 result |
| `docs/RESULTS-ARMS.md` | **the worked example's write-up — an appendix to the two results documents above, not a peer of them**: `base` vs `rto_low`, safety cells first, the headline (−38.4 % excess handshake time), the two-timer mechanism, the two pre-registration errors it exposed, and §1.8's Linux placement fact (a floor set after `accept` is a no-op) | anyone citing or reviewing the intervention — and anyone about to build one, as the template. **Never cite it as the project's optimisation** |
| `docs/ADDING-AN-OPTIMISATION.md` | the operational recipe for designing, building, running and defending **your own** intervention on this harness: the plumbing, the pre-registration, the kill switch, and the mistakes here that produced wrong answers | **the author of the next intervention** — which is the project's actual contribution |
| `docs/MLKEM768-BOTTLENECKS.md` | the bottleneck survey: which widely-repeated ML-KEM performance claims are REAL, CONDITIONAL, FOLKLORE or actually about ML-DSA — each with its source and, where possible, a local control. §3.2 holds the authoritative run-#1 time budget | **read before repeating any number about post-quantum cost**, including your own |
| `docs/SETUP-WSL.md` | the long form of §1–§3 below: zero-to-sweep on Windows 11 + WSL2, with a 17-entry troubleshooting section built from the real failures | anyone building the reference environment from nothing |
| `docs/MOVING-TO-MAC.md` | **the Mac route document / final handoff**: what to do on day one and in what order, how to reach this WSL2 measurement box from a Mac over Tailscale, what the macOS build of the core does and does not report, and the alternatives ranked | anyone continuing this project from a Mac — read it with `docs/HANDOFF.md` §10 |
| `docs/SETUP-MACOS.md` | the macOS platform reference: what runs natively, why the measurement path is Linux-only line by line, timing fidelity under a hypervisor, four ways to get a real sweep from a Mac, and a register of unverified claims. The core now builds on Darwin but cannot report `total_retrans`, so **no dataset row may ever come from a Mac** | Mac users, and anyone choosing where to run the corrected re-run |
| `docs/SPEC.md` | the original brief: what was asked for, the environment mandate, the §1.1 kernel gate | anyone questioning *why* something is the way it is |
| `docs/DESIGN.md` | **the contracts.** Every interface, CLI shape and DB column, plus §13's 31-entry decisions log | anyone changing code — the design wins when code and design disagree |
| `docs/IMPLEMENTATION-NOTES.md` | every deviation from the design and every bug found and fixed, with the evidence | anyone debugging, or wondering whether a surprise is already known |
| `docs/RESEARCH-DIRECTION.md` | prior art, why a measurement study alone is not a contribution, the FEC post-mortem, and the HS-RTO / FLARE-minimal proposals. **Its §1, §2, §4 and §6 are partly superseded — it opens with a banner saying which parts and why, including that its HS-RTO recommendation and supervisor pitch do not settle what the contribution is** | anyone planning the next phase of work |
| `docs/research/netns-netem.md` | namespace + veth + netem mechanics, including the §11 self-test the root check implements | anyone touching `netns.py` or the emulation |
| `docs/research/pcap-analysis.md` | the pcap analysis approach and the duration model | anyone touching `capture.py` or the duration estimates |
| `docs/research/rust-api.md` | rustls / aws-lc-rs API notes gathered before the build | anyone touching `pqbench-core` |
| `docs/DASHBOARD-DESIGN.md` | the `pqbench watch` page design | anyone changing the dashboard |
| `docs/DEPENDENCIES.md` | every apt, cargo and pip dependency at the exact version verified on the reference machine | anyone reproducing the environment |
| `data/README.md` | the shipped datasets: what each contains, how to gunzip it, and the caveat that travels with it | anyone about to analyse a database instead of running a sweep |
| `docs/LIST-GROUPS.json`, `docs/qa/` | a captured `pqbench-core list-groups` (the provider's real group codepoints) and 30 dashboard QA screenshots | anyone verifying the group mapping or the dashboard |
| `pqbench-core/README-BUILD.md` | how to build the Rust core on its own, outside the Makefile | anyone building the core by hand |

`data/README.md` describes the shipped datasets — `data/run1-results.db.gz` (4.8 MB) and
`data/cliff-results.db.gz` (1.5 MB), the **baseline**, plus `data/arms-results.db.gz` (2.9 MB), the
**worked example** — and the tidy CSVs behind the smoke figures. All three gunzip to a database that
every analysis command reads, so nothing has to be re-measured to re-derive any published number
(including on a Mac: `docs/HANDOFF.md` §10).

---

## 1. WSL2 setup

```bash
# 1. system packages (inside the WSL2 shell)
sudo apt update
sudo apt install -y build-essential cmake pkg-config git python3-venv \
                    iproute2 tcpdump ethtool iputils-ping

# 2. Rust toolchain — via rustup, INSIDE WSL2 (a Windows-side Rust produces .exe files the
#    orchestrator cannot run). Installs into ~/.cargo/bin.
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

# 3. Python virtualenv with the orchestrator (editable) and the test dependencies.
#    Python >= 3.11 is required (Ubuntu 24.04 ships 3.12; on 22.04 `python3` is 3.10 — install
#    python3.11 python3.11-venv from the deadsnakes PPA and use `python3.11 -m venv .venv`).
cd ~/pqbench
python3 -m venv .venv                          # or: make venv SYS_PYTHON=python3.11
.venv/bin/python -m pip install -e '.[test]'
```

The exact versions this build was verified with are listed in `docs/DEPENDENCIES.md`.

### 1.1 The netem kernel check (do this first)

WSL2 runs a Microsoft-supplied kernel, not the stock Ubuntu one. Network emulation needs the
`sch_netem` qdisc; if the kernel lacks it **nothing else in this project works**. Check:

```bash
sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root && echo NETEM_OK
```

* Prints `NETEM_OK` → the kernel has netem (the Microsoft kernel 6.x ships `sch_netem.ko` as a
  module under `/lib/modules/$(uname -r)/kernel/net/sched/` and autoloads it). Continue.
* Fails with `Error: Specified qdisc kind is unknown.` / `Specified qdisc not found` → the kernel
  has no netem. You must build a custom WSL2 kernel with

  ```
  CONFIG_NET_SCH_NETEM=y   CONFIG_NET_SCH_TBF=y   CONFIG_NET_SCH_PRIO=y
  CONFIG_NET_NS=y          CONFIG_VETH=y
  ```

  (clone `https://github.com/microsoft/WSL2-Linux-Kernel`, start from
  `Microsoft/config-wsl`, enable the options above, `make -j$(nproc)`, copy the resulting
  `arch/x86/boot/bzImage` somewhere the Windows host can see it, then add a `kernel=` line
  pointing at that file to the `.wslconfig` file in your Windows user profile — the key takes a
  Windows-style path with backslashes doubled; see Microsoft's `.wslconfig` documentation for the
  exact syntax — and run `wsl --shutdown`). Re-run the check. Do not proceed until it passes.

  Editing `.wslconfig` is the single unavoidable Windows-side step in this project: SPEC §1.1
  mandates the custom-kernel fallback and a custom kernel can only be activated through that file.
  Everything else — including building the kernel — happens inside WSL2.

`pqbench check-env` inspects `/proc/config.gz` and `/lib/modules` for these options without root
and prints the command above for the definitive gate.

---

## 2. Build and verify (in this order)

```bash
make build-core              # cargo build --release  (first build compiles aws-lc-sys: several minutes)
make certs                   # pqbench generate-certs → fixtures/certs/{ecdsa_p256,mldsa44}/depth{1,2,3}/
pqbench check-env            # everything that needs no root + one loopback handshake per (kex, cert)
sudo $(pwd)/.venv/bin/python -m pqbench check-env --full     # netem gate + namespace self-test (root)
pqbench smoke                # 30-trial end-to-end sweep + figures (asks for your password once)
```

(`pqbench` is the console script installed into `.venv/bin`; `python -m pqbench` is equivalent
and is what the root re-exec uses. Activate the venv or use `.venv/bin/pqbench`.)

### 2.1 `check-env`

Without root it reports, and exits 0 iff nothing that was checked failed:

| check | what |
|---|---|
| python version | interpreter >= 3.11 (FAIL below: the package uses `enum.StrEnum`, `typing.Self`, `datetime.UTC`); emitted first, so on Ubuntu 22.04's 3.10 the cause is named instead of a cascade of "not importable" SKIPs |
| kernel config | `CONFIG_NET_SCH_NETEM/TBF/PRIO`, `NET_NS`, `VETH` from `/proc/config.gz` (`=y` or `=m`) |
| netem module | `sch_netem.ko` on disk under `/lib/modules/$(uname -r)/kernel/net/sched/`, loaded, or built in |
| tools | `ip tc tcpdump ethtool ping` on PATH (FAIL if missing); `cargo cc cmake pkg-config git` (WARN) |
| python deps | scapy, dpkt, matplotlib, numpy, PyYAML importable |
| pqbench-core | runs `pqbench-core list-groups` and prints **every named group the linked provider offers**, which of `classical / hybrid / pq_only` are available, and whether ML-DSA certificates can be generated. **FAIL** if `classical` (X25519) or `hybrid` (X25519MLKEM768) is missing — SPEC §3.1 requires them; WARN if only `pq_only` is |
| certificates | `fixtures/certs/manifest.json`: ECDSA and ML-DSA availability (with the reason if ML-DSA failed) |
| loopback handshake | one real handshake per available (kex, cert) over 127.0.0.1 — a **functional check, not a benchmark** |
| root checks | skipped; prints the exact `sudo` commands |

As root (`sudo … check-env --full`) it additionally runs the §1.1 gate through `tc`, then the
namespace self-test from `docs/research/netns-netem.md` §11 with throwaway names
(`pqb_st_c`/`pqb_st_s`, `10.99.0.0/24`): namespaces + veth + MTU 1500 + offloads off, baseline
RTT, netem 50 ms RTT → ping median within tolerance, 20 % loss → netem drop counters increase,
qdisc back to `noqueue`, tcpdump readiness and **max captured frame ≤ 1514 bytes** (a larger
frame means segmentation offload is still on and packet boundaries are fake).

### 2.1b Reaching the dashboard from Windows or another device

`pqbench watch` binds `127.0.0.1` by default. **That is already enough for the
Windows PC this WSL2 instance runs on**: WSL2 forwards localhost, so

```
http://127.0.0.1:8787
```

opens the dashboard in a Windows browser with no extra setup (verified with
Windows `curl.exe` against a loopback-only bind).

Other devices - a phone, a second laptop - cannot reach it that way, because
WSL2 sits behind a NAT on a private Hyper-V network. Two steps bridge it:

1. In WSL, bind every interface:

   ```bash
   pqbench watch --host 0.0.0.0 --port 8787
   ```

2. In a Windows PowerShell **running as administrator**, point a port-proxy at
   the current WSL2 address and open the firewall:

   ```powershell
   powershell -ExecutionPolicy Bypass -File \\wsl.localhost\Ubuntu\home\heliosfr\pqbench\scripts\wsl-expose.ps1
   ```

   The script prints every URL the machine is reachable on. Undo it with
   `-Remove`, and pass `-Port N` for a different port.

The WSL2 address changes on every `wsl --shutdown`, so re-run the script after
a restart. The firewall rule it adds is scoped to private networks.

**The JSON API is unauthenticated.** It is read-only and never writes to the
results database, but it does expose the run configuration and results to
anyone who can reach the port. Keep the default loopback bind unless you need
another device, and prefer a trusted network (or a Tailscale/VPN address) over
a public one.

### 2.2 `smoke`

`pqbench smoke` = `sweep --config sweep-smoke.yaml` (3 RTTs × 2 kex × 1 cert × 5 reps = 30
trials, warm-up 1, packets captured) followed by `analyse`. It must complete end to end
(populated `smoke.db`, five figures in `figures/smoke/`) **before the full sweep is attempted**.
It prints the measured-vs-configured RTT table for every profile block and writes
`smoke.db.calibration.json` + `calibration.json`, which calibrates the duration estimate of later
sweeps. Estimated duration ≈ 25 s.

---

## 3. Running a sweep

```bash
pqbench init-db [--db results.db]                    # optional: create the empty schema up front (sweep does it too)
pqbench sweep --config sweep.yaml --dry-run          # plan size, first trials, duration estimate — no root
pqbench sweep --config sweep.yaml                    # the real thing (re-execs under sudo)
pqbench sweep --config sweep.yaml --resume           # continue the most recent unfinished run (§3.1)
pqbench analyse --run-id 1 --out figures/            # five figures as PNG (300 dpi) + SVG + tidy CSV
pqbench list-runs                                    # what is in results.db
```

Every subcommand that touches the database takes `--db PATH` (default `results.db`; `smoke` uses
`smoke.db`). `init-db` also accepts `--path`, the SPEC §5 spelling, for the same argument.

`sweep.yaml` is the SPEC §5 default grid: latency `[0, 20, 50, 100, 200]` ms × loss
`[0, 0.5, 1, 2, 5]` % × `[classical, hybrid, pq_only]` × `[ecdsa_p256, mldsa44]` × 100
repetitions = **15,000 trials** (`chain_depths: [1]`; set `[1, 2, 3]` for the chain-depth study,
45,000 trials). The uncalibrated estimate on the reference machine is
**≈ 2.8 h (range 2.4–4.2 h)**: fixed per-trial overhead 1.67 h, network round trips 0.78 h, loss
recovery 0.33 h, per-profile setup 0.05 h. The estimate is printed (and re-estimated as the sweep
progresses) before anything runs.

Four sweep grids ship with the repository:

| config | grid | what it is for |
|---|---|---|
| `sweep.yaml` | latency {0,20,50,100,200} × loss {0,0.5,1,2,5} × 3 kex × 2 certs × depth 1 × 100 reps, `mtu: 1500` | the SPEC §5 default grid, 15,000 trials, ≈3 h. Produced run #1 |
| `sweep-cliff.yaml` | `mtus: [1500,1450,1400,1360,1280]` × latency {20,100} × loss {0,0.5,1,2,5} × 3 kex × **`cert_profiles: [ecdsa_p256]`** × 30 reps | the MTU/packet-boundary experiment, 4,500 trials, ≈57 min. Holds the certificate constant so the key exchange is the only thing varying. Produced `cliff.db` |
| `sweep-arms.yaml` | `recovery_arms: [base, rto_low]`, `rto_min_us: 8000`, full latency/loss grid × **`kex_configs: [hybrid]`** × 2 certs × 100 reps | the optimisation experiment, 10,000 trials, ≈1.9 h. The two arms are interleaved and shuffled inside every netem block, so machine drift cannot land on one arm only |
| `sweep-smoke.yaml` | 3 RTTs × 2 kex × 1 cert × 5 reps | the 30-trial end-to-end check, ≈25 s (§2.2) |

`mtu` (a scalar) and `mtus` (a list) are both accepted; `MTU_RANGE = (1280, 1500)`. **The effective
data MSS is MTU − 52, not MTU − 40** — TCP timestamps take 12 bytes — while the SYN advertises
MTU − 40. Getting that wrong moves every crossing point.

Two YAML keys govern packet data (both are printed in the `plan:` line):

| key | default | effect |
|---|---|---|
| `pcap` | `true` | `tcpdump` on `veth-c` + pcap analysis for **every** trial: fills `packet_count_*`, `data_packet_count_*`, `max_packet_size`, `retransmit_count`, `capture_ok` and arms the pcap emulation guards (`MTU_OVERSIZE`, `MSS_MISMATCH`, `IP_FRAGMENTS`, `HRR`, pcap `KEX_MISMATCH`). **Disk: budget ~0.5 GB for the default grid under `runs/<run_id>/pcaps/`; run #1 actually wrote 138 MB for 15,000 trials (~9 KB per trial — the 30 KB/trial figure the estimate was built on is an upper bound)** (delete the directory after `analyse` if space matters; every number is already in the database). `false` = no tcpdump at all: the packet-level `trials` columns are NULL, figure 4 has no data, the guards are off and the run records `runs.capture_point = 'none'` plus `pcap=off` in `runs.notes` |
| `capture_packets` | `false` | additionally store one row per captured packet in the `packets` table (SPEC §4.4 opt-in; ~15–20 rows per trial, ≈ 250,000 rows for the default grid). Requires `pcap: true`. The per-trial packet columns above do **not** need it |

The smoke grid sets both to `true`; the default grid captures every trial but leaves `packets` empty.

A sweep, step by step:

1. Load the YAML; capture the environment (git commit, `list-groups` versions, kernel, CPU).
2. Check the grid against the provider and the certificate manifest. `classical` and `hybrid` are
   **required** (SPEC §3.1): if the linked provider lacks either, the sweep stops with exit 2 before
   anything is planned. `pq_only` and `mldsa44` may be unavailable: they are dropped (logged and
   written into `runs.notes` / `runs.cert_profiles_json`) — never silently substituted.
3. Build the plan: every (profile × kex × cert × depth) cell × repetitions, **shuffled** with a
   recorded seed (thermal/background drift is spread over all conditions), grouped by profile so
   netem is configured once per profile block.
4. Re-exec as root (§5). Create the run row.
5. For each profile block: install netem on both veth ends, **verify the RTT with ping** (median
   of 20+ replies within `max(2 ms, 10 %)`), run a 1000-ping loss probe on loss profiles, store the
   verification, abort the sweep if the emulation is off (wrong emulation ⇒ untrustworthy data).
6. For each trial: flush the TCP metrics cache in both namespaces, start the server in
   `ns_server`, wait for its `READY ip:port` line, start `tcpdump` on `veth-c` (unless
   `pcap: false`), run the client in `ns_client`, collect both JSON results, stop the capture,
   analyse the pcap, **write the row immediately** (a crash three hours in loses nothing).
7. Tear down netem and namespaces (guaranteed, also on Ctrl-C), `chown` outputs back to you.

### 3.1 Resume

`pqbench sweep --config sweep.yaml --resume [RUN_ID]` continues an interrupted run under the
**same `run_id`**: the YAML must be identical to the stored `sweep_config_json` and the stored
`plan_seed` is reused, so the plan is reconstructed exactly; every trial already stored (success
**or** failure — failures are data) is skipped. Without `RUN_ID` the most recent unfinished run is
resumed.

The **environment is re-validated** too, because a run must be homogeneous (SPEC §4.3 records the
toolchain once per run): the freshly captured environment is compared with the run's stored
`environment_json`. If the rustls / aws-lc-rs / `pqbench-core` version, the kernel, the WSL build,
the CPU model, the available kex configs or certificate profiles, `initcwnd` or the git commit SHA
differ (typically after `make build-core`, a WSL update or a checkout), the resume is refused with
exit 2 — start a new run, or pass `--allow-env-drift` to continue anyway; then, as for harmless
differences (a `-dirty` flip of the commit, AC power, tool or Python versions), a dated line
`resumed <time> with environment drift: field: old -> new; …` is appended to `runs.notes`, so the
dataset says so itself. The check runs before the sudo prompt and again in the root process.

### 3.2 Watching a run live

A sweep prints one line per trial, which is fine for a log and useless for watching 15,000
handshakes. `pqbench watch` serves a small dashboard that **only reads** the database:

```bash
make watch                      # http://127.0.0.1:8787, DB=results.db, PORT=8787
.venv/bin/python -m pqbench watch --db results.db          # the same, explicit
.venv/bin/python -m pqbench watch --demo                   # a synthetic run, no root, no sweep
```

Run it **as your normal user** in a second WSL2 shell (it refuses to run as root — it needs no
privileges) while the root sweep writes. Then open the URL **in your Windows browser**: WSL2
forwards `localhost`, so `http://127.0.0.1:8787` works from Windows unchanged. Ctrl-C stops the
server. A database that does not exist yet is not an error: the page says *waiting for sweep to
start* and picks the run up as soon as `sweep` creates it.

What the page shows, all from medians and percentiles, never averages:

| section | content |
|---|---|
| header | run id, status, database path, time of the last refresh |
| progress tiles | trials done / planned with a percentage meter, trials per minute, ETA, elapsed, failures, the block currently running |
| legend | the three codenames (below), their IANA group, codepoint and one-sentence description |
| emulation | one row per network profile: configured vs measured RTT, Δ, tolerance, the `✓ pass` / `✗ fail` / `… pending` verdict, loss, capture health, netem drops, trials done |
| charts | median handshake time vs RTT (with the p25–p75 band), handshake bytes per group, and the data-packet-count distribution per codename; each chart has a table view toggle |
| feed | the last 40 trials, newest first, failures highlighted |

Options: `--run-id N` (default: the latest run), `--refresh SECONDS` (default 2, minimum 0.5),
`--port` / `--host` (default `127.0.0.1`; any other address exposes the unauthenticated read-only
JSON API to your network and prints a warning), `--open` (best-effort `webbrowser.open`; a WSL2
shell often has no handler), `--once` (print one JSON snapshot of the state to stdout and exit —
the same document `/api/state` serves), and `--demo [--demo-rate N] [--demo-config PATH]`.

`--demo` writes a deterministic synthetic run — realistic byte counts, RTT-proportional
handshake times, one deliberately failed RTT verification so the red row is visible — into a
temporary database that is deleted on exit (or into `--db PATH`, which must not exist yet). It
never touches `results.db`, and the dashboard itself opens every database `mode=ro`, so watching
can never corrupt a sweep in progress.

---

## 4. The half-delay rule (read before editing netns.py or sweep.yaml)

`latency_ms` in the YAML is the **target round-trip time**. Every packet crosses the veth pair
once per direction, and netem is an *egress* qdisc, so `NetemController` installs
`latency_ms / 2` on **each** end:

```
ns_client veth-c  ── netem delay latency_ms/2 ──►  veth-s ns_server
                  ◄── netem delay latency_ms/2 ──
                                                    configured RTT == latency_ms
```

`tc … netem … delay 25000us` (explicit unit — a bare number is *nanoseconds* in tc) on both
ends gives a 50 ms RTT. Installing the full value on both ends silently doubles every latency
number, which is why the ping verification before each profile block is mandatory and stored
(`profile_verifications`, `trials.measured_rtt_ms`). Jitter follows the same RTT-level
convention. **Loss is configured per direction** (`loss random p%` on both egresses,
`runs.loss_model = 'per_direction'`); the end-to-end round-trip loss is ≈ 2p and is recorded
alongside. netem is installed for *every* profile, including the 0 ms/0 % one, so every cell
traverses the same qdisc path.

---

## 5. The sudo / root model

Namespaces, `tc`, `ethtool -K` and `tcpdump` need root; the Rust build and the analysis do not.

* `sweep` and `smoke` plan and print the estimate **as you**, then re-exec themselves:
  `sudo env PYTHONUNBUFFERED=1 <venv python> -m pqbench <subcommand> … --invoker-uid U --invoker-gid G --repo-root R --git-commit SHA --invoked-via-sudo`.
  Every path is made absolute first, output directories are created by you (so they stay yours),
  and the plan seed is pinned so the root process runs the same plan. One long-lived root process
  runs the whole sweep — the 15-minute sudo timestamp never matters.
* Everything root creates (the SQLite database, pcaps written by `tcpdump -Z root`, figures,
  CSVs, the calibration file) is `chown`ed back to `--invoker-uid/--invoker-gid` (fallback
  `SUDO_UID/SUDO_GID`, then the owner of the repo root). The database uses
  `journal_mode=DELETE`, so no root-owned `-wal`/`-shm` sidecars linger.
* `check-env` **never** escalates. It prints the exact `sudo` commands for the gate and the
  self-test. `build-core` refuses to run as root (`~/.cargo/bin` is not on sudo's `secure_path`,
  and a root-owned `target/` is a nuisance).
* Without a TTY sudo cannot ask for a password: the CLI prints the exact command and exits
  with code 3 instead of hanging.
* `wsl --shutdown` wipes `/run/netns`. Setup is idempotent — stale `ns_client`/`ns_server` and
  veths are deleted first — so nothing has to survive a restart.

---

## 6. What is measured

Timings come from `std::time::Instant` in the Rust processes (nanoseconds); byte counts from a
`CountingStream` wrapped around the `TcpStream` *below* the TLS layer (wire bytes); packet-level
facts from the pcap. The client's values are the headline numbers; the server's are stored
separately (`server_*` columns) and never mixed into figures.

| column (`trials`) | definition |
|---|---|
| `tcp_connect_ns` | duration of the client's `connect()` — SYN → SYN/ACK (one RTT) |
| `handshake_ns` | first TLS byte **written** by the client → handshake complete (ClientHello → server flight → Finished; ≈ 1 RTT + crypto when the flight fits the initial window) |
| `total_ns` | connect start → handshake complete (`tcp_connect_ns` + `handshake_ns` + queuing gap) |
| `bytes_c2s`, `bytes_s2c` | wire bytes written / read by the client during the handshake (TLS records incl. 5-byte headers; no TCP/IP headers) |
| `client_hello_bytes` | bytes written before the first read = the ClientHello record (5-byte header + body). Classical ≈ 230 B, hybrid/pq ≈ 1.4 KB |
| `server_flight_bytes` | **total** bytes the client read during the handshake = the server's first flight (ServerHello … Finished). Exact because tickets are disabled and the server sends nothing else before the client's Finished |
| `peer_cert_chain_bytes`, `cert_chain_len` | DER bytes and count of the certificates the server sent (the root is never sent) |
| `kex_group` / `kex_group_name` / `kex_codepoint` | the **config name** (`classical|hybrid|pq_only`) / the negotiated IANA group (`X25519`, `X25519MLKEM768`, `MLKEM768`) and its codepoint |
| `packet_count_c2s/s2c` | every in-flow TCP frame per direction (SYN, ACKs, data, FIN…) as captured on `veth-c` |
| `data_packet_count_c2s/s2c` | payload-bearing, non-retransmitted frames — the packet-boundary quantity (figure 4) |
| `max_packet_size` | largest Ethernet frame on the wire (1514 expected; larger ⇒ offloads on ⇒ trial flagged `MTU_OVERSIZE`) |
| `retransmit_count` | retransmissions seen in the pcap (a lower bound: the tap is after the client egress qdisc, so netem-dropped frames never appear); `client_tcpi_total_retrans` / `server_tcpi_total_retrans` (from `TCP_INFO`) and `netem_drops_*` are the authoritative counts |
| `client_hello_record_bytes`, `server_flight_payload_bytes` | the same two flights measured independently from the pcap; a mismatch flags `FLIGHT_MISMATCH` |
| `measured_rtt_ms` | ping **median** of the profile block (p95/min/mdev alongside) vs `configured_rtt_ms` |
| `mtu`, `syn_mss` | the link MTU of the profile, and the MSS the SYN advertised (MTU − 40). The *data* MSS is `client_tcpi_snd_mss` = MTU − 52 |
| `dup_ack_count` | duplicate ACKs seen in the pcap — the fast-retransmit evidence. Zero on a ClientHello loss by construction, which is the mechanism `docs/RESULTS-CLIFF.md` measures |
| `recovery_arm` | `base` or `rto_low` (schema v3). `base` performs **no** `setsockopt` at all |
| `client_rto_min_us`, `server_rto_min_us` | the RTO floor **read back** off the socket, so the row proves the floor it ran with rather than asserting it. A floor the kernel refuses fails the trial |
| `client_tcpi_rto_us`, `*_tcpi_total_rto`, `*_tcpi_total_rto_time_ms` | the effective RTO and the timer counters. **`tcpi_total_rto` is mostly a SYN-phase counter** — see `docs/RESULTS-CLIFF.md` §3.6 before using it as a timer-vs-fast discriminator |
| `client_tcpi_dsack_dups`, `server_tcpi_dsack_dups` | the **safety signal** for the recovery arms: run #1 saw zero retransmissions in its 0 %-loss cells, so any D-SACKed duplicate in a zero-loss cell means an aggressive timer is causing harm |
| `is_warmup` | the first `warmup` executions of each cell in shuffled execution order; kept in the DB, excluded from every statistic |
| `success`, `error_kind`, `error_message` | `error_kind ∈ config, io, tls, timeout, hello_retry_request, kex_mismatch, protocol, emulation:<CODE>` |

Statistics are **medians and percentiles (p25/p50/p75/p95/p99), never means** — network latency
is right-skewed and a mean misleads. Every figure is written as PNG (300 dpi) + SVG + a tidy CSV
holding exactly the plotted numbers:

1. `fig1_handshake_vs_latency` — handshake time vs RTT, one line per kex, p25–p75 error bars
2. `fig2_handshake_vs_loss` — handshake time vs loss, per kex
3. `fig3_bytes_on_wire` — bytes on the wire by kex × cert profile (grouped bars)
4. `fig4_packet_count_distribution` — data-packet count histogram per kex (the packet-boundary thesis)
5. `fig5_tail_latency` — p50/p95/p99 by condition

Key-exchange configurations: `classical` = X25519, `hybrid` = X25519MLKEM768 (**one** key share,
so the ClientHello size isolates the group under test), `pq_only` = MLKEM768. Cipher suite fixed
to `TLS13_AES_128_GCM_SHA256`; resumption, tickets, early data and HelloRetryRequest are disabled
or treated as measurement failures.

Figures and the live dashboard label the three configurations with **codenames** so a reader never
has to decode a group string in a legend. They are display labels only: `pqbench/codenames.py` is
the single source of truth for label, colour and description, while `classical | hybrid | pq_only`
stay exactly as they are in the YAML, on the command line, in `trials.kex_group` and in every CSV
column and JSON key.

| codename | config (YAML/DB/CSV) | named group | codepoint | colour (light / dark) |
|---|---|---|---|---|
| **Sparrow** | `classical` | X25519 | `0x001d` | `#2a78d6` / `#3987e5` |
| **Osprey** | `hybrid` | X25519MLKEM768 | `0x11ec` | `#eb6834` / `#d95926` |
| **Falcon** | `pq_only` | MLKEM768 | `0x0201` | `#1baf7a` / `#199e70` |
| **Condor** | `pq_only_1024` | MLKEM1024 | `0x0202` | `#eda100` / `#c98500` |

Falcon here is the pure post-quantum *key exchange* (ML-KEM-768) and has nothing to do with the
FN-DSA/Falcon signature scheme. The colour is fixed per configuration in every chart, so the same
hue always means the same key exchange — palette slots are assigned once and never re-ranked, so a
configuration added later takes the next free slot.

**Condor is deliberately excluded from every experiment.** It was added late, and its 1568-byte
encapsulation key makes its ClientHello two segments even at MTU 1500 — which would confound
*algorithm* with *size*, the exact confound the MTU sweep exists to break. Adding it to a grid
without saying so would invalidate the boundary result.

---

## 7. Outputs and files

| path | content |
|---|---|
| `results.db` / `smoke.db` | SQLite: `runs`, `trials`, `packets` (opt-in via `capture_packets`), `profile_verifications`; `runs.capture_point` is `veth-c-post-qdisc`, or `none` when the run had `pcap: false` |
| `runs/<run_id>/pcaps/trial-<n>.pcap` | one nanosecond-precision pcap per captured trial (`pcap: true`, the default): ~9 KB each as measured on run #1 (138 MB for the 15,000-trial default grid; budget 0.5 GB, the planning upper bound); safe to delete once analysed. **⚠ This path is derived from `run_id`, and `run_id` restarts at 1 in every database, so different experiments collide here — `cliff.db`'s captures have already been overwritten by `results-arms.db`. Pass `--pcap-dir` a per-database path, or check the file mtimes before trusting a capture.** |
| `figures/**` | PNG + SVG + CSV per figure |
| `fixtures/certs/<profile>/depth<N>/{ca.pem,chain.pem,leaf.pem,leaf.key}` + `manifest.json` | generated certificate chains (depth N = N certificates sent; root never sent) |
| `*.calibration.json`, `calibration.json` | duration-model calibration from the smoke run |

`Makefile` targets: `venv` (`SYS_PYTHON=python3.11` to pick the interpreter that creates `.venv`),
`build-core`, `test-core`, `certs`, `test`, `check-env`, `check-env-full`, `smoke`, `sweep`
(`CONFIG=`, `DB=`), `sweep-dry-run`, `analyse` / `analyze` (`RUN_ID=`, `OUT=`), `list-runs`, `watch`
(`DB=`, `PORT=`), `watch-lan` and `watch-demo` for the live dashboard of §3.2, `clean`. Tests:
`make test` (Python, no root needed; loopback functional tests of the real
binary run when it is built) and `make test-core` (cargo test + clippy + fmt). **Never run either
while a sweep is in progress** — this machine's whole purpose is latency measurement, and a build or
a test suite alongside a sweep contaminates it.

---

## 8. Decisions that differ from or sharpen the spec

The full log is `docs/DESIGN.md` §13. The ones an operator must know:

* **`latency_ms` is the RTT**, split half per direction (§4). Loss is per direction.
* **Warm-up** = the first `warmup` *executions* of each cell after shuffling (not the first
  pre-shuffle indices), stored with `is_warmup=1`.
* **`server_flight_bytes`** = total bytes read during the handshake, not "bytes before the second
  write" (rustls queues the client CCS mid-flight).
* **Hybrid offers one key share**, cipher suite fixed, root certificate never sent.
* **`classical` and `hybrid` are required, `pq_only` is optional** (SPEC §3.1). Group availability is a
  property of the linked provider, so it is verified where the binary is interrogated: `check-env`
  reports FAIL and `sweep`/`smoke` exit 2 when X25519 or X25519MLKEM768 is missing from the grid's
  provider; a missing MLKEM768 is dropped and recorded in `runs.notes`. (`cargo test` also asserts
  every config maps to a provider group; `cargo build` alone cannot — the lookup is by codepoint at run time.)
* **pcap per trial is the default** (`pcap: true`; 138 MB measured for the default grid, budget 0.5 GB); only the `packets`
  table is opt-in (`capture_packets`). `pcap: false` records `runs.capture_point = 'none'`.
* **ML-DSA-44 certificates are implemented** (rcgen → rustls → webpki chain verified); the
  generator still probes at runtime and records `available:false` with the reason if anything
  fails, and the sweep then drops the profile and says so.
* **Capture point** is `veth-c` post-qdisc: Rust timers are the timing authority, pcap
  retransmit counts are lower bounds, `TCP_INFO` + netem drop counters are authoritative.
* **Per-trial `ip tcp_metrics flush`** in both namespaces (the kernel otherwise seeds a new
  connection's RTO from the previous trial) — the one deliberate state reset.
* **Server binds port 0** and reports the kernel-assigned port in `READY ip:port`.
* Exit codes of `pqbench-core`: 0 ok, 1 trial failure, 2 configuration, 3 timeout; three
  consecutive configuration failures abort the sweep. CLI: 0 ok, 1 failure/aborted, 2 usage or
  configuration, 3 "sudo needs a TTY".
* **`--db` is the database option of every subcommand**; `init-db` additionally accepts the SPEC §5
  spelling `--path` for the same destination.
* **`--resume` also checks the environment** (§3.1); `--allow-env-drift` overrides and records.
* The custom-kernel fallback (§1.1) necessarily mentions the Windows-side `.wslconfig` file — the
  one place a Windows-side step cannot be avoided.

---

## 9. Troubleshooting

| symptom | cause / fix |
|---|---|
| `Error: Specified qdisc kind is unknown.` | no netem in the kernel → §1.1 |
| `ERROR: Package 'pqbench' requires a different Python: 3.10.x not in '>=3.11'` (or `check-env` → `python version FAIL`, `ImportError: cannot import name 'UTC'`) | the venv was created with Python 3.10 (Ubuntu 22.04): install `python3.11 python3.11-venv` (deadsnakes PPA), `rm -rf .venv`, `make venv SYS_PYTHON=python3.11` |
| `required kex config(s) unavailable in the linked provider: hybrid` (exit 2) or `check-env` → `pqbench-core FAIL` | the built `pqbench-core` links a rustls/aws-lc-rs without X25519MLKEM768 (or X25519); SPEC §3.1 forbids running without them. Check `docs/DEPENDENCIES.md` for the verified versions, `cargo update -p rustls -p aws-lc-rs` in `pqbench-core`, `make build-core`, re-run `pqbench check-env` |
| `--resume N: the environment differs from the one the run was started in` (exit 2) | `make build-core`, a WSL/kernel update or a different checkout since the run started → start a new run, or `--resume N --allow-env-drift` to continue and record the difference in `runs.notes` (§3.1) |
| `check-env` says `MTU_OVERSIZE` / max frame > 1514 in the self-test | offloads still on: `ethtool` missing or `-K … tso off gso off gro off tx off` failed |
| sweep aborts with `RTT_OUT_OF_TOLERANCE` | netem not applied / applied twice / host under heavy load; run `sudo … check-env --full` |
| `sudo … needs a terminal` (exit 3) | run from an interactive shell or paste the printed command |
| root-owned `results.db` after a hard kill | `sudo chown $USER:$USER results.db` (normal exits chown automatically) |
| `cargo: not found` under sudo | expected: build as your user (`make build-core`), never as root |
| leftover namespaces after a crash | `sudo ip netns del ns_client; sudo ip netns del ns_server` (the next sweep does this itself) |
