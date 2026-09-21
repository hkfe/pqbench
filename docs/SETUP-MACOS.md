# SETUP-MACOS.md — working on `pqbench` from a Mac

**What this is:** the macOS *reference* — an honest account of what `pqbench` can and cannot do on
macOS, what the Rust core's platform split costs you there, and five concrete ways to get a real
sweep run from a Mac with a recommendation between them.
**Who it is for:** anyone whose main machine is a Mac, and anyone deciding where to run the next
sweep. (Reference environment: `docs/SETUP-WSL.md`. Project state: `docs/HANDOFF.md` — and
**`docs/HANDOFF.md` §10 is the migration checklist this document backs up**: what travels in the
clone, what does not, and what to verify on arrival.)

> ### Where this document sits
>
> **Route vs reference. Sitting down at a Mac for the first time? Read `docs/MOVING-TO-MAC.md` first
> and come back here for detail.** That document is the *route*: day one, in order — the recommended
> setup with exact commands (the existing Windows/WSL2 box kept as a remote measurement box over
> Tailscale), a first-day checklist, the edit-on-Mac / run-on-Linux workflow, and what to do first on
> the measurement box. **This** document is the
> *reference*: what runs natively, why the measurement path is Linux-only, the per-option trade-offs,
> and the register of unverified claims. `docs/HANDOFF.md` §10 is the *handover checklist*: what travels
> in the clone, what must be copied off the old machine, and the comparability rule.
>
> **What you are picking up.** The **baseline** — the harness plus the run-1 and cliff datasets — is the
> finished foundation and the project's headline. The `base` vs `rto_low` arms run is a **worked
> example** proving the rig can referee an intervention. **The optimisation the competition asks for is
> still to be designed by the author**, and a Mac is a perfectly good machine for that design work.
> `docs/HANDOFF.md` §6 has the table; `docs/ADDING-AN-OPTIMISATION.md` is the recipe.

> **The measurement path does not run on macOS, and no amount of setup will change that.**
> `pqbench` measures packet-level TLS behaviour by putting two Linux network namespaces on
> either end of a `veth` pair, shaping both egress paths with `tc`'s `netem` qdisc, and tapping
> the wire with `tcpdump` *inside* one of those namespaces. macOS has no network namespaces, no
> `veth`, and no `netem`. Its traffic shaper is `pf`/`dummynet` — a different mechanism with
> different semantics, different placement in the stack, and no equivalent of the per-namespace
> drop counters and `gso_max_segs` clamp the harness depends on for validity.
>
> A Mac is a perfectly good machine for **developing** `pqbench`, **reading** its results and
> **driving** a sweep that runs elsewhere. It is not a machine that can produce a dataset.

This document says exactly what works natively, what does not, what the Rust core's platform split
does and does not give you on macOS (§1 — including the one field Darwin cannot supply and what that
forbids), and five concrete ways to get the real sweep run from a Mac, with the timing-fidelity
consequences of each stated up front.

Companions: `docs/MOVING-TO-MAC.md` (the route, and the recommended remote-box setup),
`docs/SETUP-WSL.md` (the reference environment, which is what every dataset was produced on),
`docs/HANDOFF.md`, `docs/SPEC.md` §1 (the environment mandate), `docs/DESIGN.md`,
`docs/IMPLEMENTATION-NOTES.md`.

---

## Table of contents

- [0. What works natively / what does not](#0-what-works-natively--what-does-not)
- [1. The Rust core on macOS: it builds, and it cannot count retransmissions](#1-the-rust-core-on-macos-it-builds-and-it-cannot-count-retransmissions)
- [2. Native macOS setup (analysis, dashboard, tests)](#2-native-macos-setup-analysis-dashboard-tests)
- [3. Why the measurement path is Linux-only, line by line](#3-why-the-measurement-path-is-linux-only-line-by-line)
- [4. Timing fidelity under a hypervisor — read before choosing an option](#4-timing-fidelity-under-a-hypervisor--read-before-choosing-an-option)
- [5. Five ways to run the real sweep from a Mac](#5-five-ways-to-run-the-real-sweep-from-a-mac)
- [6. Recommendation](#6-recommendation)
- [7. Apple Silicon specifics](#7-apple-silicon-specifics)
- [8. Comparability with run #1](#8-comparability-with-run-1)
- [9. Register of unverified claims](#9-register-of-unverified-claims)

---

## 0. What works natively / what does not

"Natively" means: on macOS, no VM, no container. The middle column assumes the platform split of §1
is in place — it landed for this handoff, so unlike earlier versions of this document the Rust core is
expected to *build* on a Mac. **Verify that by building; §9 row 1 says why.**

| Capability | Natively on macOS | Notes |
|---|---|---|
| `git clone`, editing, reading the docs | **Yes** | Nothing in the repo is path-sensitive to Linux. |
| `cargo build --release` of `pqbench-core` | **Yes** — verify by building | `src/tcpinfo.rs` is `cfg`-split into Linux / Apple / fallback `platform` modules; `src/rto.rs` carries `RTO_MIN_US_SUPPORTED = cfg!(target_os = "linux")`. §1. One residual risk is named in §1.4. |
| `pqbench-core list-groups` | **Yes** | Pure crypto-provider introspection; no sockets, no kernel features. |
| `pqbench-core gen-certs` / `pqbench generate-certs` | **Yes** | `rcgen` + `aws-lc-rs`; ECDSA P-256 and ML-DSA-44 are provider features, not OS features. |
| `pqbench-core server` / `client` over `127.0.0.1` | **Yes, functionally** | Real handshake, real byte counts, real `Instant` timings. `tcp_info` is present but **`total_retrans` is `null`** — §1.2. Never a benchmark (SPEC §2 forbids benchmarking over loopback). |
| `cargo test --release` | **Yes — 52 of 59 run on macOS, and all should pass** | 59 `#[test]`s exist; 7 are `#[cfg(target_os = "linux")]` and 1 is `#[cfg(not(target_os = "linux"))]`, so **Linux runs 58 and macOS runs 52**. The Linux-only ones are *not run* rather than failing. §1.3. |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | **Yes** | Clippy needs the crate to type-check, so it depends on the same platform split. |
| Python venv + `pip install -e '.[test]'` | **Yes** | Easier than on Ubuntu 26.04: Homebrew/python.org Pythons have a working `ensurepip`, so the `get-pip.py` bootstrap of `SETUP-WSL.md` §5 is not needed. |
| Python test suite (**878 tests** as last recorded on Linux) | **Yes — all but 5 run; those 5 skip** | See §2.4. The 5 skips are the tests that need the built binary **and** generated certificates. |
| `pqbench check-env` | Runs, **exits 1** | Useful report, three expected failures: `tools` (no `ip`/`tc`/`ethtool`), `netem module`, and `kernel config` SKIPs (`/proc/config.gz` does not exist). |
| `pqbench check-env --full` | **No** | Its whole purpose is the root-only `tc … netem` gate and a namespace self-test. |
| `pqbench sweep --dry-run` | **Yes** | Plans the grid, prints the estimate. Needs neither root, nor `ip`, nor a built core. |
| `pqbench sweep` / `pqbench smoke` | **No** | `ip netns`, `veth`, `tc netem`, `ethtool -K`, `sysctl net.ipv4.*`, namespaced `tcpdump`. §3. |
| `pqbench init-db`, `list-runs` | **Yes** | Stdlib `sqlite3` only. |
| `pqbench analyse` (five figures, PNG + SVG + CSV) | **Yes** | `pqbench/analysis/` is pure Python (`matplotlib` Agg + `numpy`); it contains no `subprocess` import and no tool lookups. |
| `pqbench watch` (live dashboard) | **Yes** | Stdlib `http.server` + read-only `sqlite3`. `--open` works better than on WSL2 (macOS has a real browser handler). |
| `pqbench watch --demo` | **Yes** | `pqbench/dashboard/demo.py` is pure Python; no core binary, no sweep, no root. |
| Reading **all three** datasets | **Yes** | `data/run1-results.db.gz` (4.8 MB), `data/cliff-results.db.gz` (1.5 MB) and `data/arms-results.db.gz` (2.9 MB) are all in the repo, so nothing has to be re-measured to analyse anything. §2.5. |
| `scripts/wsl-expose.ps1` | N/A | Windows-only, and unnecessary: macOS reaches a local bind directly. |

**Summary.** A Mac is a first-class *analysis and development* box and a zero-class *measurement*
box. Everything downstream of the SQLite database works natively. Everything upstream of it needs
a Linux kernel you control.

---

## 1. The Rust core on macOS: it builds, and it cannot count retransmissions

**This section replaces an earlier one that said the core did not compile on macOS at all.** A
platform split landed for this handoff. The good news is that `cargo build --release` is now expected
to succeed on `aarch64-apple-darwin`. The important news is what it still cannot give you, which is
the one number every loss result in this project rests on.

### 1.1 What the platform split does

`pqbench-core/src/tcpinfo.rs` is now divided into three `cfg`-gated `platform` modules behind one
unchanged public `read_tcp_info(fd)`:

| target | interface | what comes back |
|---|---|---|
| Linux | `getsockopt(SOL_TCP, TCP_INFO)` → `struct tcp_info` | every field |
| Apple (macOS, iOS) | `getsockopt(IPPROTO_TCP, TCP_CONNECTION_INFO)` → `struct tcp_connection_info` | **`snd_mss` only**; every other field `None` |
| anything else POSIX | — | the whole summary is `None` |

Two consequences of the shape, both deliberate:

* **Every field of `TcpInfoSummary` became `Option<u32>`.** `None` means *this kernel did not report
  it*, and is never a stand-in for zero. On Linux every field is populated, so the emitted JSON is
  byte-identical to before and `SCHEMA_VERSION` stays **2** — no key was added, renamed or removed.
* **`src/rto.rs` gained `pub const RTO_MIN_US_SUPPORTED: bool = cfg!(target_os = "linux")`.** The
  socket option number `TCP_RTO_MIN_US = 45` is Linux's (added in 6.11); Darwin's `IPPROTO_TCP`
  namespace has no `rto_min` knob of any kind. Off Linux, `read_rto_min_us` returns `None` and
  `set_rto_min_us` fails, which `apply` turns into a `RecoveryInfo::error` and the handshake into a
  hard configuration failure (exit 2) — because an `rto_low` trial that quietly ran at the kernel
  default would poison the comparison. The **`base` arm is unaffected**: it performs no `setsockopt`
  at all and simply records `default_us: null` off Linux.

This is a contract change, and it is recorded as a decision in `docs/DESIGN.md` §13 (the platform
split) alongside §13.31, the segmentation guard.

### 1.2 Only one field is mapped on Apple — and why each refusal is right

Darwin's `tcp_connection_info` is not a renamed `tcp_info`. Mapping a field across is only honest
when both kernels mean the same thing by it, so each was decided separately:

| `TcpInfoSummary` field | On Apple | Why |
|---|---|---|
| `snd_mss` | **`tcpi_maxseg`** | The one faithful equivalent: both are the connection's send MSS in bytes. |
| `total_retrans`, `retrans`, `lost` | `None` | Darwin has **no retransmitted-segment counter**. The nearest field, `tcpi_txretransmitbytes`, counts BYTES (and `tcpi_rxretransmitpackets` counts what the *peer* retransmitted to us). Dividing bytes by an MSS would invent the number. |
| `snd_cwnd` | `None` | Linux counts the congestion window in **segments**, Darwin in **bytes**. Same name, different quantity — a silent factor-of-MSS error. |
| `rtt_us`, `rttvar_us`, `rto_us` | `None` | Apple's `netinet/tcp.h` documents `tcpi_srtt`/`tcpi_rttvar`/`tcpi_rto` in **milliseconds**, not the microseconds these fields are named for. A unit that is only *probably* right is a silent 1000× error in a latency field — worse than an absent one. (§9 row 15.) |
| `dsack_dups`, `total_rto`, `total_rto_time_ms`, `total_rto_recoveries` | `None` | Linux `tcp_info` extensions (4.18 and 6.9). No Darwin counterpart exists. |

The JSON `tcp_info` block is therefore **always present** on Apple, with `null` for everything the
kernel does not report — so the JSON *shape* does not change per OS. A row produced on a Mac is
recognisable by `total_retrans: null`.

> **The consequence that governs everything.** `client_tcpi_total_retrans` is **the authoritative
> retransmission counter for this project**. `docs/DESIGN.md` §13.4 makes it so: the pcap tap sits
> *after* the client egress qdisc, so a netem-dropped frame never appears in a capture and the pcap
> retransmission count is explicitly a lower bound. It is the number behind run 1's certificate
> result (7.87 % vs 11.11 %, z = 5.75) and behind the baseline's MTU-cliff result (8.50 % → 11.93 %).
> **Darwin cannot supply it, in principle. So no row of any results database may ever come from a
> Mac.** A macOS build is for development and functional testing only.

Nothing on the Python side needed changing, and nothing does: `trials.client_tcpi_*` are all nullable
`INTEGER` columns, and `pqbench/runner.py` drops `None` entries out of the `tcp_info` dict rather
than failing.

### 1.3 The Rust test suite: 58 on Linux, 52 on macOS, all passing

The Linux-only tests are `#[cfg]`-gated **out** on macOS rather than left to fail. Counted from the
source: **59 `#[test]` attributes**, of which **7** are `#[cfg(target_os = "linux")]` and **1** is
`#[cfg(not(target_os = "linux"))]`. So **Linux runs 58, macOS runs 52**, and on either platform the
whole set should pass.

| Gated | Test | Why |
|---|---|---|
| Linux-only | `src/rto.rs`: `rto_min_us_round_trips_on_a_connected_socket`, `apply_and_restore_record_the_readback`, `a_rejected_floor_is_reported_not_swallowed`, `the_floor_only_moves_the_rto_when_installed_before_the_syn_exchange`, `confirm_records_the_socket_it_is_given` | All five read or write `TCP_RTO_MIN_US`, which exists only on Linux 6.11+. |
| Linux-only | `src/tcpinfo.rs`: `tcp_info_on_connected_socket` | Asserts every field is populated, which only Linux does. |
| Linux-only | `tests/loopback.rs`: `both_recovery_arms_handshake_over_loopback` | The end-to-end proof of the `rto_low` arm; there is no such arm off Linux. |
| **macOS-only** | `src/tcpinfo.rs`: `tcp_info_off_linux_is_absent_not_invented` | Asserts the *opposite* contract: off Linux a retransmission count must be **absent, not derived**. |

Two deliberate non-gates:

* **`an_impossible_rto_floor_fails_the_trial` runs everywhere.** Off Linux *every* `rto_low` floor is
  impossible, so the trial must fail the same way — exit 2, `config` — rather than silently degrade to
  the kernel default. Same test, same contract, both platforms.
* **`assert_success_pair` is `cfg`-split, not skipped.** On Linux it asserts `tcp_info.snd_mss > 0`;
  off Linux it asserts `tcp_info["total_retrans"]` is **null** — *"a retransmission count off Linux
  must be absent, not derived"*. `recovery.applied_us` likewise: the Linux default on Linux, `null`
  elsewhere.

**Verified on the reference Linux box after the split landed:** `46 passed` + `12 passed` = **58**,
`cargo clippy --all-targets -- -D warnings` clean, `cargo fmt --check` clean. **The macOS 52 is
counted from the source, not from an executed run** — §9 rows 1 and 3.

### 1.4 What was checked in `libc`, and what to expect if the build still breaks

The split exists because these names are absent for Apple targets in `libc` 0.2.189 — the version
pinned in `pqbench-core/Cargo.lock`. Verified by grepping the vendored crate source:

| Name | Linux | Apple targets |
|---|---|---|
| `SOL_TCP` | `unix/linux_like/mod.rs` | **absent** |
| `TCP_INFO` | present | **absent** — Darwin has `TCP_CONNECTION_INFO = 0x106` (`apple/mod.rs:2933`) |
| `struct tcp_info` | present | **absent** — Darwin has `struct tcp_connection_info` (`apple/mod.rs:1143`) |
| `SOCK_CLOEXEC`, `SOCK_NONBLOCK` | `unix/linux_like/mod.rs` (also `freebsdlike`, `openbsd`, `netbsd`, `hurd`, `cygwin`) | **absent** — so `connect_with_floor` uses plain `SOCK_STREAM` plus `fcntl` off Linux |

If the first macOS build still breaks, it will be another name of exactly this shape. **The fix is
another `#[cfg(target_os = "linux")]` branch beside the ones already there — never a value invented
for Darwin.** That rule is what makes §1.2's `None`s trustworthy, and it is the whole point of
`docs/DESIGN.md` §13.32.

---

## 2. Native macOS setup (analysis, dashboard, tests)

### 2.1 System prerequisites

```bash
# C/C++ toolchain — needed only if you intend to build the Rust core (§1)
xcode-select --install

# Homebrew, if you do not have it: https://brew.sh
brew install python@3.13        # any >= 3.11; pyproject.toml requires >= 3.11
```

**`cmake` is not required on macOS.** The reference Linux setup installs it for `aws-lc-sys`, but
this crate is pinned at `aws-lc-sys 0.45.0` (see `pqbench-core/Cargo.lock`) and is built
**non-FIPS** (`rustls` default `aws_lc_rs`, no `fips` feature anywhere in `Cargo.toml`). Upstream
documents that a non-FIPS macOS build needs only a C/C++ compiler — bindgen, CMake and Go are all
unnecessary, and both `aarch64-apple-darwin` and `x86_64-apple-darwin` ship pre-generated bindings.
Installing `cmake` anyway is harmless.

### 2.2 Rust, if you want it

Use rustup, as on Linux — the repo pins `edition = "2024"` and was built with rustc 1.98.1:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup component add rustfmt clippy
```

Do **not** target `x86_64-apple-darwin` on an Apple Silicon Mac (see §7).

### 2.3 The Python environment

```bash
cd ~/pqbench
make venv SYS_PYTHON=/opt/homebrew/bin/python3.13
# equivalently:
#   /opt/homebrew/bin/python3.13 -m venv .venv
#   .venv/bin/python -m pip install -e '.[test]'
```

Unlike Ubuntu 26.04 (`SETUP-WSL.md` §5), macOS Pythons have a working `ensurepip`, so
`--without-pip` and the `get-pip.py` bootstrap are not needed. On an Intel Mac Homebrew's prefix is
`/usr/local`, not `/opt/homebrew`.

### 2.4 The test suite: 873 pass, 5 skip on a fresh clone

Baseline re-verified on the reference Linux machine while writing this: **878 passed, 0 skipped,
61.41 s** (`.venv/bin/pytest`). Per-module collection, for orientation: `test_netns` 149,
`test_storage` 106, `test_cli` 98, `test_sweep` 76, `test_analysis` 74, `test_dashboard_page` 69,
`test_capture` 66, `test_profiles` 49, `test_runner` 37, `test_commands` 37, `test_dashboard_data` 30,
`test_dashboard_server` 23, `test_codenames` 22, `test_environment` 19, `test_dashboard_demo` 19,
`test_integration_loopback` 4.

The suite is designed around an injectable `CommandRunner`, so almost nothing touches the real
system. Everything Linux-shaped is either faked or tolerant — searched `tests/` for platform
dependence and this is all of it:

* `tests/test_netns.py` (149 tests, the largest module, 2 000+ lines of `ip`/`tc`/`ethtool`/`sysctl`
  behaviour) drives `FakeRunner` with recorded argv and canned output. **No real `ip` or `tc` is
  ever executed.**
* `tests/test_capture.py` (66 tests) analyses *synthetic* captures built by `tests/pcap_synth.py`;
  its three "real process" tests put a **fake `tcpdump`** Python script on `PATH` and pass `"lo"` as a
  plain argv string, so no interface is ever opened. Portable.
* `tests/test_cli.py` (98 tests) builds a fake `/proc/config.gz` under `tmp_path` and injects it via
  `proc_root=`.
* `tests/test_commands.py` (37 tests) runs real subprocesses, but only `sys.executable`.
* `pqbench/analysis/`, `pqbench/dashboard/` and `pqbench/storage/` contain no `subprocess` import
  and no `shutil.which` call at all (verified by grep), so all 215 tests over them are OS-agnostic.

Exactly **five** tests need the real binary plus generated certificates, via the
`core_binary_or_skip` / `certs_or_skip` fixtures in `tests/conftest.py`:

| Tests | File |
|---|---|
| 4 (the whole module) | `tests/test_integration_loopback.py` |
| 1 — `test_real_binary_loopback_trial` | `tests/test_runner.py` |

On a fresh Mac clone both fixtures skip, because `fixtures/certs/` is gitignored (it is generated
by `pqbench generate-certs`, which needs the core binary), so expect **873 passed, 5 skipped**, each
skip naming the missing binary or manifest. After `make build-core && make certs` all **878** should
run: those five drive real handshakes over `127.0.0.1` with namespaces disabled
(`LoopbackEnvironment`) and capture off, so they need no root and no Linux feature, and none of them
asserts on `tcp_info`. See §9 for what is unverified.

Two real-machine tests are worth knowing about because they assert on this host, not on fakes:

* `tests/test_cli.py::test_check_env_real_machine_report` — asserts `rc in (0, 1)` and that the
  two `sudo` hints are printed. On macOS `rc == 1`. The stricter `rc == 0` branch is guarded by
  `all(shutil.which(t) for t in EnvChecker.REQUIRED_TOOLS)`, and `ip`/`tc`/`ethtool` are absent, so
  it is skipped. **Passes.**
* `tests/test_environment.py::test_capture_on_this_machine` — the two claims that depend on macOS
  behaviour are `info.cpu_model not in ("", "unknown")` (falls back to `platform.processor()`, no
  `/proc/cpuinfo`) and, if `tcpdump` is on `PATH` (it is, macOS bundles it),
  `info.tcpdump_version.startswith("tcpdump version")`. Both are *expected* to hold and are flagged
  in §9. The `/sys/class/power_supply` branch correctly yields `ac_power == "unknown"` on macOS,
  and `initcwnd` falls back to the default 10 when `ip route show` cannot run.

### 2.5 Working with the shipped datasets, natively

This is the main reason to have the repo on a Mac at all. Nothing here needs Linux. **All three
datasets ship compressed**, so every analysis — including the baseline's strongest result and the
worked example — can be re-derived on a laptop that can never run a sweep:

```bash
cd ~/pqbench
gunzip -k data/run1-results.db.gz  && mv data/run1-results.db  results.db        # baseline, pre-fix
gunzip -k data/cliff-results.db.gz && mv data/cliff-results.db cliff.db         # baseline, post-fix
gunzip -k data/arms-results.db.gz  && mv data/arms-results.db  results-arms.db  # worked example

.venv/bin/python -m pqbench list-runs --db cliff.db
.venv/bin/python -m pqbench analyse --run-id 1 --db results.db       --out figures/run1
.venv/bin/python -m pqbench analyse --run-id 1 --db cliff.db         --out figures/cliff
.venv/bin/python -m pqbench analyse --run-id 1 --db results-arms.db  --out figures/arms --arms
.venv/bin/python -m pqbench watch --db results.db --port 8787      # http://127.0.0.1:8787
.venv/bin/python -m pqbench watch --demo                           # synthetic run, no data needed
```

`make analyse RUN_ID=1 DB=results.db OUT=figures/run1` and `make watch` do the same. Notes:

* **`--arms` adds the sixth figure**, `fig6_recovery_arms`, and is only meaningful for a run with more
  than one `recovery_arm` — i.e. the worked example, never the baseline. Verified on the reference
  machine: `cliff.db` renders five figures (fig1 18 rows, fig2 90, fig3 9, fig4 6, fig5 90) and
  `results-arms.db` renders six (fig6 600 rows), each as PNG + SVG + tidy CSV.
* **`list-runs` on `cliff.db`** prints exactly one row —
  `run 1  finished  4500 trials  reps 30  warm 5`, notes beginning
  `cliff: MTU sweep 1500-1280 with fixed ecdsa_p256/depth1` — which is the quickest confirmation that
  a gunzipped dataset arrived intact.

* Packet captures are **not** in the repo (~138 MB for run #1, 94 MB for the arms run); every
  packet-derived number is already a column in `trials`, so figures and the dashboard are complete
  without them. `pcap_path` is **not** trustworthy across databases — `run_id` restarts at 1 in each
  one, so three datasets name the same files (`docs/RESULTS-CLIFF.md` §5.1). The arms run's captures
  exist only on the reference machine, archived outside the repository at
  `~/pqbench-archive/run-arms-pcaps.tar.gz`; copy them across by hand if you need packet-level work.
* **Filter by `run_id`** on `results.db`: the reference machine's copy holds a second, aborted run.
  And never pool a pre-fix dataset with a post-fix one — the marker is
  `segmentation_guard=one_segment_per_skb/v1` in `runs.notes`.
* Always open the database read-only when poking at it by hand:
  `sqlite3.connect('file:results.db?mode=ro', uri=True)`.
* `pqbench watch` **refuses to run as root** (`cli.py`: *"run pqbench watch as your normal user;
  it only reads the database"*). Relevant in containers (§5c), not on a Mac.
* To reach the dashboard from a phone or another laptop: `--host 0.0.0.0` and allow the Python
  binary through the macOS firewall. There is no NAT to punch through, so nothing like
  `scripts/wsl-expose.ps1` is needed. **The JSON API is unauthenticated** — same caveat as
  `README.md` §2.1b.

### 2.6 What `check-env` says on a Mac

Run it; it is a useful inventory even though it exits 1:

```bash
.venv/bin/python -m pqbench check-env --no-loopback
```

Expected verdicts, from `EnvChecker`:

| check | macOS result | why |
|---|---|---|
| python version | PASS | >= 3.11 |
| kernel config | SKIP | `/proc/config.gz` does not exist; the code already handles this and says *"rely on the tc gate below"* |
| netem module | **FAIL** | no `/lib/modules/<release>/kernel/net/sched/sch_netem.ko*`, nothing in `/proc/modules`, no `/sys/module/sch_netem` |
| tools | **FAIL** | `REQUIRED_TOOLS = ("ip", "tc", "tcpdump", "ethtool", "ping")` — `tcpdump` and `ping` are present, `ip`, `tc`, `ethtool` are not |
| build tools | WARN or PASS | `cargo`, `cc`, `git` present after §2.1–§2.2; `cmake`/`pkg-config` only if you installed them |
| python deps | PASS | scapy, dpkt, matplotlib, numpy, PyYAML |
| pqbench-core / certificates / loopback handshake | SKIP on a fresh clone; **PASS** once the core is built and `generate-certs` has run | `check_core_binary` emits SKIP (not FAIL) when the binary is absent. After §1's build they should pass exactly as on Linux — `list-groups` and the loopback handshakes need no kernel feature. |

**There is no macOS guard in the CLI.** If you ignore this and run `pqbench sweep` anyway, it
re-execs under `sudo` and then fails inside namespace setup with exit code 127 from a missing `ip`
(`pqbench/commands.py` maps `FileNotFoundError` to `EXIT_COMMAND_NOT_FOUND = 127` rather than
raising), not with a clean "unsupported platform" message. Run `check-env` first; that is the
documented order and it names the real problem.

---

## 3. Why the measurement path is Linux-only, line by line

Not one dependency but six, each independently fatal:

1. **Network namespaces.** `pqbench/netns.py` builds `ns_client` and `ns_server` and runs every
   process through `ip netns exec`. macOS has no namespace primitive at all.
2. **`veth` pairs.** The whole topology is a single virtual cable whose two ends sit in different
   namespaces, with MTU pinned to 1500. No macOS analogue.
3. **`netem`.** `latency_ms / 2` per egress on both ends, `loss random p%` per direction, with the
   netem drop counters read back per profile block. macOS's `pf`/`dummynet` is a different
   mechanism: different queueing discipline, different placement relative to segmentation, and no
   per-qdisc drop counters of the kind `profile_verifications` records. It is not a drop-in and any
   result produced through it would not be comparable to run #1 or to the published literature.
4. **The segmentation guard — the bug fix that a corrected re-run exists for.** `netns.py` sets
   `net.ipv4.tcp_min_tso_segs=1` inside both namespaces and `gso_max_segs=1` on both `veth` ends,
   with read-back verification, and marks post-fix runs with
   `segmentation_guard=one_segment_per_skb/v1` in `runs.notes`. Both knobs are Linux-specific
   (`net.ipv4.*` sysctl, `ip link set … gso_max_segs`). **Without them one netem drop removes two
   consecutive segments and the harness loses roughly half its sensitivity to exactly the
   packet-count differences the project exists to measure.** There is nothing to set on macOS
   because there is no netem to be wrong about.
5. **`ethtool -K … tso off gso off gro off tx off`,** mandatory so that captured frames are real
   wire frames (the self-test fails a capture with any frame > 1514 B). No `ethtool` on macOS.
6. **`ping` output parsing.** `netns.py` parses iputils' summary line with
   `^rtt min/avg/max/mdev = …` and derives the reply-line print resolution from the number of
   decimals — the fix for the bug where the stored median fell below the minimum
   (`profile_verifications.rtt_quantum_ms`, `SCHEMA_VERSION = 2`). BSD `ping` on macOS prints
   `round-trip min/avg/max/stddev` and has no `-w` deadline flag, so the regex simply would not
   match and the deadline logic (added because a failed 1000-packet loss probe once aborted a
   three-hour sweep) has no flag to use.

Plus the `TCP_INFO` problem of §1.2, which removes the authoritative loss counter.

---

## 4. Timing fidelity under a hypervisor — read before choosing an option

**This is a measurement project. Read this before picking an option in §5.**

Every option below runs Linux in a virtual machine on macOS. That puts the netem delay timers, the
TCP retransmission timers and the `CLOCK_MONOTONIC` the Rust core reads inside a guest whose vCPUs
are scheduled by a hypervisor and whose clocks are virtualised. Three things follow.

**What is genuinely at risk.** netem delay is implemented with kernel high-resolution timers; the
delay a packet actually experiences is the programmed delay *plus* whatever scheduling latency the
guest suffers before the timer callback runs and the softirq drains the qdisc. Under vCPU
preemption that added latency is a jittery, host-load-dependent quantity. It inflates the tail
(p95/p99, `fig5_tail_latency`) and it widens the p25–p75 band of `fig1`. For an effect the size of
the key-exchange difference in run #1 — **+0.56 pp and +0.67 pp, against a ±1.35 pp resolution,
z = 0.81 and z = 0.97** — added variance is not a cosmetic problem: it is the difference between a
result and a null.

**What is not at risk, and a fact that should calm the panic.** Timings come from
`std::time::Instant`, i.e. `CLOCK_MONOTONIC`, not wall-clock time — so wall-clock *drift* and the
step corrections used to fix it do not corrupt a single measurement. And **run #1 was itself
collected inside a VM**: WSL2 is a Hyper-V guest. So "it is a VM" is not a disqualification, or
there would be no dataset. What is disqualifying is (a) a guest whose timer behaviour is materially
worse than the baseline's, and (b) mixing hosts inside one dataset.

**The magnitude is not hypothetical.** Docker's own engineering writeup on Docker Desktop for Mac
measured the helper VM's clock losing *~2 ms per 3 s of host time*, about **666 ppm** — so far
outside the ±500 ppm that `adjtimex` can correct that they had to add an SNTP client that steps the
clock every 30 s, leaving ~20 ms of residual drift per 30 s window. That specific number is
wall-clock drift on the older Intel/Hypervisor.framework stack, not `CLOCK_MONOTONIC` jitter on
Apple Silicon, and it is not evidence about netem. It *is* evidence that hypervisor timekeeping on
macOS has been badly wrong before and must be measured, never assumed.

**The good news: the harness already refuses to trust a bad emulator.** Before every profile block
`pqbench` pings across the veth pair and requires the median of 20+ replies to land within
`max(2 ms, 10 %)` of the configured RTT, stores the verdict in `profile_verifications`, and
**aborts the sweep** if the emulation is off. So you do not have to reason about your hypervisor in
the abstract — you run `check-env --full` and then `smoke`, and the harness tells you. Do exactly
that before committing three hours.

**Practical mitigations, in order of value.** Run the sweep on an idle Mac, on AC power (the
harness records `ac_power`), with nothing else on the machine — no browser, no Docker Desktop, no
Spotlight indexing pass; give the VM fewer vCPUs than the host has physical cores so the hypervisor
never has to preempt them; do not suspend the host mid-run; and **never** nest — no container
engine inside the VM that runs the sweep, no VM inside a VM. And check the p25–p75 spread of a
smoke run against `data/smoke-figures/` before believing a full run.

---

## 5. Five ways to run the real sweep from a Mac

All five give you a Linux kernel. They differ in how much you trust its timers, and how much
ceremony there is. **(e) is the recommendation** — it is (d) specialised to the machine that produced
every dataset this project has, and `docs/MOVING-TO-MAC.md` §2 is its step-by-step setup.

In all five: **keep the repository on the Linux side's own filesystem.** `docs/SPEC.md` §1 forbids
the repo on a host-translated filesystem in as many words — *"Files on `/mnt/c/` go through a
translation layer that is dramatically slower and has inconsistent permissions, which will corrupt
your timing measurements"*. A Lima `virtiofs` home mount, a UTM shared folder and a Docker bind
mount of your Mac's `~` are all exactly that trap wearing a different hat. Check inside the guest:

```bash
findmnt -no FSTYPE .      # want ext4/xfs; virtiofs, 9p or fuse means move the repo
```

### (a) Lima — a native-arch Ubuntu VM, the lightest local option

Lima runs a Linux VM through Apple's Virtualization.framework (`vz`) and defaults to it on
macOS >= 13.5 for native-architecture guests; QEMU is only used for cross-architecture guests.
Colima is the same engine with a container-oriented front end — if you want a VM, use Lima
directly.

```bash
brew install lima
limactl create --list-templates                 # see what is available
limactl create --name=pqbench --vm-type=vz \
        --cpus=8 --memory=12 --disk=60 template://ubuntu-lts
limactl start pqbench
limactl shell pqbench
```

Then, **inside the VM**, follow `docs/SETUP-WSL.md` from §3 onward with the WSL-specific parts
dropped (no `wslinfo`, no `.wslconfig`, no `wsl --shutdown`):

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config git python3-venv \
                    iproute2 tcpdump ethtool iputils-ping
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# The SPEC §1.1 gate — do this FIRST, before building anything
sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root && echo NETEM_OK

cd ~   # then CHECK this is the VM's own disk, not a host mount — see below
git clone <your remote> pqbench && cd pqbench
findmnt -no FSTYPE .                            # must say ext4; NOT virtiofs/9p/fuse
make venv && make build-core && make certs
.venv/bin/python -m pqbench check-env
sudo env PYTHONUNBUFFERED=1 "$PWD/.venv/bin/python" -m pqbench check-env --full
.venv/bin/python -m pqbench smoke
```

**netem availability:** good. Verified from Ubuntu's own package contents index —
`sch_netem.ko.zst` ships in the base `linux-modules-<ver>-<flavour>` package (checked across
`generic`, `virtual`-class and cloud flavours), **not** in `linux-modules-extra`. A standard Ubuntu
cloud image therefore has netem on disk, autoloaded by `tc` on first use, exactly as the Microsoft
WSL2 kernel does. If a stripped image surprises you, `sudo apt install linux-modules-extra-$(uname -r)`
and re-run the gate.

Trade-offs: lightest local setup, native arch, no licence, `limactl shell` is a one-word entry.
Against: one hypervisor level (unquantified timer jitter — §4); Lima's templates share host
directories into the guest over **virtiofs** (the default mount type for the `vz` driver since Lima
0.17), which is the §5-preamble trap if your repo or your shell's cwd lands inside one — hence the
`findmnt` check above, which is the thing to trust rather than any claim about which paths are
shared by default. Lima instances also tend to come with passwordless `sudo`, diverging from the
reference environment's *"sudo requires a password, no NOPASSWD rule"*; harmless in itself, but the
`--invoker-uid` / `chown`-back path then gets less exercise than on the reference machine. (Both
Lima specifics are flagged in §9.)

### (b) UTM / Parallels / VMware Fusion — a full Ubuntu VM

Install Ubuntu Server ARM64 (Apple Silicon) or AMD64 (Intel) from an ISO into UTM's *Virtualize*
backend (Virtualization.framework, free), or Parallels Desktop / VMware Fusion. Then the guest is
an ordinary Ubuntu box: follow `SETUP-WSL.md` §3 onward as in (a).

Trade-offs: the most conventional, most predictable Linux — a stock distribution kernel with
`sch_netem` certainly present, real `sudo` with a password, and a VM you can pin CPUs and memory
for and leave running for three hours. Against: heaviest to set up, GUI-driven, Parallels is paid,
and the timer-jitter question of §4 is identical to (a) — you have not escaped the hypervisor, only
changed its packaging.

### (c) Docker Desktop or Podman — convenient, and the weakest choice for this project

Understand the stack first: **Docker Desktop on macOS is itself a Linux VM.** Containers do not get
their own kernel; they share the VM's. So the question is not "does the container support netem" but
"does the VM's kernel have `sch_netem`, and can a container ask for it".

* **Kernel.** Docker Desktop's VM kernel is LinuxKit-derived. Upstream LinuxKit's 6.12.x
  `config-aarch64` has `CONFIG_NET_SCH_NETEM=m`, `CONFIG_NET_SCH_TBF=m`, `CONFIG_NET_SCH_PRIO=m`,
  `CONFIG_NET_NS=y`, `CONFIG_VETH=y`, `CONFIG_HZ=1000` — i.e. exactly what
  `EnvChecker.KERNEL_REQUIRED` asks for. **I verified the upstream config, not the kernel your
  Docker Desktop actually ships** (version and config may differ). Do not assume; run the gate in
  the container.
* **Capabilities.** The namespace/`tc`/`ethtool` work needs `--privileged`, or at minimum
  `--cap-add=NET_ADMIN`; loading `sch_netem` on demand from inside a container is the part that
  typically needs full privilege. `--privileged` is the pragmatic answer.
* **Two `pqbench` gotchas specific to containers.** You are UID 0 by default, and **`pqbench
  build-core` and `pqbench watch` both refuse to run as root** by design
  (*"refusing to build Rust as root"*, *"run pqbench watch as your normal user"*). Create an
  unprivileged user in the image for those two, or run them outside the container. `sweep` and
  `smoke` are fine: they skip the `sudo` re-exec when already root (`cli.py`: `if os.geteuid() != 0`).
* **Filesystem.** A bind mount of your Mac repo lands on virtiofs — the §5-preamble trap. Put the
  repo in a Docker volume or clone inside the container.

```bash
docker run --rm -it --privileged ubuntu:24.04 bash
# inside:
apt update && apt install -y iproute2 tcpdump ethtool iputils-ping \
                             build-essential cmake pkg-config git python3-venv curl
tc qdisc add dev lo root netem delay 10ms && tc qdisc del dev lo root && echo NETEM_OK
```

If `NETEM_OK` does not print, stop: this path is closed on your machine and no container flag fixes
a missing kernel module. Podman on macOS is the same shape (`podman machine` is a Linux VM) with a
different default kernel; the same gate is the only way to know.

Trade-offs: fastest to try, and the only option here where you are **two** layers from the metal in
spirit if not always in fact — a container inside a VM, on an engine tuned for throughput and file
sharing rather than timer fidelity, with a kernel you do not control and cannot rebuild. Fine for
running the Python test suite and for checking that `sweep` gets off the ground. **Not where a
dataset you intend to publish should come from.**

### (d) A remote Linux box over SSH — edit on the Mac, measure on Linux

A physical Linux machine (or a bare-metal cloud instance) that you SSH into. Bare metal removes the
hypervisor question of §4 entirely; a normal cloud VM does not, but at least it is a stable,
idle-able one you are not also using as a desktop.

```bash
# one-time, on the Linux box: docs/SETUP-WSL.md §3 onward, as in (a)

# from the Mac, push your working tree (never the outputs)
rsync -av --delete \
  --exclude '.venv/' --exclude 'target/' --exclude '__pycache__/' \
  --exclude 'runs/' --exclude '*.db' --exclude 'figures/' --exclude 'fixtures/certs/' \
  ~/pqbench/ linuxbox:~/pqbench/

# run it there, in a session that survives a dropped connection
ssh -t linuxbox 'cd ~/pqbench && tmux new -As pqbench'
#   inside tmux:  .venv/bin/python -m pqbench sweep --config sweep.yaml --db results.db

# watch it from the Mac's browser — forward the dashboard port
ssh -N -L 8787:127.0.0.1:8787 linuxbox
#   and on the box, in a second shell, as your normal user:
#     .venv/bin/python -m pqbench watch --db results.db --port 8787

# pull the dataset back and analyse natively on the Mac (§2.5)
rsync -avz linuxbox:~/pqbench/results.db ~/pqbench/results.db
```

Notes. Use `tmux`/`screen` — a 3-hour sweep must not die with your Wi-Fi, and `--resume` exists but
costs you the interrupted block. Pull `results.db` (63 MB for run #1, 4.8 MB gzipped) rather than
`runs/` (138 MB of pcaps — that *is* the default grid; `README.md` budgets 0.5 GB as a planning
upper bound); every packet-derived number is already a column. The `sudo` password prompt needs the `-t` on `ssh`, which is why the sweep runs
inside an interactive tmux rather than as `ssh box 'pqbench sweep'` — without a TTY the CLI
deliberately prints the command and exits 3 instead of hanging.

Trade-offs: the only option that can eliminate hypervisor timing risk (on bare metal), the only one
where the machine can be dedicated and idle, and the one that keeps the Mac doing what it is good
at — editing and reading figures. Against: you need the box, and the edit/run loop has a
`rsync` in it. Mount the box over SSHFS if you prefer, but then run the sweep from a clone on its
local disk, not from the mount.

### (e) The existing Windows/WSL2 box, reached over Tailscale — **the recommendation**

This is (d) with the box already chosen, already set up, and already the machine that produced run 1,
`cliff.db` and `results-arms.db`. Full step-by-step setup, with every command and its verification, is
**`docs/MOVING-TO-MAC.md` §2**. In outline:

1. `apt install openssh-server` and `systemctl enable --now ssh` on the WSL2 side. `systemd` is PID 1
   there (`/etc/wsl.conf` has `[boot] systemd=true`, verified), so this is the ordinary systemd dance.
   Nothing currently listens on port 22 and `openssh-server` is not installed — both verified.
2. Install Tailscale **inside** WSL2, not only on the Windows host. That gives the distro its own
   stable `100.x` address and avoids Windows `netsh portproxy` forwarding entirely: `tailscaled`
   establishes the tunnel *outbound*, so WSL2's NAT stops mattering. The preconditions are verified
   present (`/dev/net/tun`, `tun` module loaded, `CONFIG_TUN=m`). Pass `--hostname=pqbench-wsl` — the
   Windows host is already a tailnet node with the same hostname.
3. Put the Mac's public key in `~/.ssh/authorized_keys` and turn password auth off.
4. Handle the one WSL2 quirk: the VM is not running after a Windows logon or reboot. Once started it
   stays up, because `systemd=true` keeps processes running — so a Windows scheduled task at logon
   (`wsl.exe -d <Distro> -u root -e /bin/true`) is enough, or simply leave a WSL terminal open.

Trade-offs: **the only option whose datasets are directly comparable to the three that exist** — same
CPU, same kernel, same crypto assembly path, same hypervisor (§8; and note that `--resume` refuses to
touch an existing run from a different machine). No new hardware, no new hypervisor, and the validity
gate has already passed there once. Against: it is a Windows laptop, so it must be awake and on a
network, and `wsl --shutdown` / sleep / reboot all break the connection — which is why every sweep runs
inside `tmux`.

---

## 6. Recommendation

**Run the real sweep on (e), the existing Windows/WSL2 box over Tailscale. If that machine is
unavailable, (d) a remote Linux box — ideally bare metal. Use (a) Lima for local development, and (b) a
full VM if you want one machine that does both. Do not produce a dataset from (c).**

The reasoning is comparability first, timing fidelity second.

**Comparability.** All three existing datasets came off that WSL2 box. `--resume` re-captures the
environment and refuses (exit 2) when the kernel, CPU model, `initcwnd`, the rustls / aws-lc-rs /
`pqbench-core` versions or the available kex configs differ — and a Mac-hosted Linux VM differs in
nearly all of them at once (§8). A sweep on any option other than (e) is a *new* dataset. That can be
scientifically valuable as an independent replication; it is not a continuation, and it may not be
pooled with what you have.

**Timing fidelity.** The baseline's headline effect is +3.43 pp with a 95 % CI of ±2.80 pp
(`docs/RESULTS-CLIFF.md`), beside a certificate result at a comfortable z = 5.75. Added hypervisor
jitter in the ±3 pp range is not cosmetic: it is the difference between a result and a null. Run 1 was
itself collected inside a VM — WSL2 is a Hyper-V guest — so "it is a VM" is not disqualifying. What is
disqualifying is a guest whose timer behaviour is *worse* than the baseline's, which is unquantified
for every option in §5(a)–(c), and mixing hosts inside one dataset.

Second: **any comparison that must hold the environment constant belongs on the reference WSL2
machine** — a pre-fix/post-fix re-run, and equally **your own optimisation measured against the
baseline.** A Mac-hosted Linux VM is the right place for a new, self-contained study and the wrong
place for a controlled comparison, because such a comparison is only clean when the only thing that
changed is the thing under test. So: measure your optimisation on the box that produced the baseline it
is being compared against, and interleave its arms within one run as `docs/RESULTS-ARMS.md` describes,
rather than running them on different days or different hosts. `docs/ADDING-AN-OPTIMISATION.md` is the
recipe.

Third: **if you do produce a dataset under nested virtualisation anyway, record that fact.** Pass
`--notes "host=<option>, nested virtualisation, timing fidelity unverified"` — it is stored verbatim in
`runs.notes`, and `runs.environment_json` records the *guest*, not the host, so nothing else will
capture it.

Third, in all cases: **`check-env --full` then `smoke` before `sweep`, every time, on every new
host.** That root-only validity gate — which sets and reads back `tcp_min_tso_segs=1` and
`gso_max_segs=1` and then measures first-pass hole sizes — **has been executed once, on the reference
WSL2 machine, and it passed** (1 MSS in both directions: s2c 20 of 21, c2s 27 of 27). It has **never
been executed on macOS under any virtualisation option**, and even the reference run left no log file.
So treat its output as the real go/no-go on whatever host you pick, **capture it**
(`… check-env --full 2>&1 | tee check-env-full.log`), and record the result in the handoff notes —
because a captured artefact still does not exist for any machine.

---

## 7. Apple Silicon specifics

* **Architecture is not a crypto problem.** `aws-lc-rs 1.18.1` / `aws-lc-sys 0.45.0` support
  `aarch64-apple-darwin` as a first-class target with pre-generated bindings; ML-KEM-768 and
  ML-DSA-44 are provider algorithms, not architecture-specific ones. `rustls 0.23.45`'s
  `prefer-post-quantum` default feature and `rcgen 0.14.10`'s `aws_lc_rs` backend are pure Rust.
  Nothing in this stack is x86-only.
* **Build requirements are lighter, not heavier.** Non-FIPS on macOS: a C/C++ compiler (Xcode
  Command Line Tools) and nothing else — no CMake, no Go, no bindgen. Contrast
  `docs/DEPENDENCIES.md`, which lists `cmake` for the Linux build.
* **Architecture *is* a timing problem.** The absolute microbenchmarks in run #1 are properties of
  an Intel i9-13900F: ML-KEM's **+0.05 ms** of computation (p50 handshake at 0 ms RTT / 0 % loss —
  Sparrow 0.510 ms vs Osprey 0.563 ms; `docs/RESULTS-RUN-1.md` §3.5, which also records that the
  handoff brief's "0.56 vs 0.77 ms, ~0.2 ms" is not reproducible from run #1 under any slicing) and
  the ~16.5 ms first-`SecureRandom::fill` cost that caused the aws-lc lazy-seeding bug.
  aws-lc dispatches to different assembly on aarch64 (NEON, ARMv8 crypto extensions) than on
  x86-64 (AVX2), so **do not compare a number measured on Apple Silicon with one from run #1.**
  The protocol byte counts (ClientHello 220 / 1404 / 1372 B; the +1184 B key / +1088 B ciphertext
  ML-KEM-768 deltas) are wire facts and are architecture-independent.
* **Rosetta: do not.** Rosetta 2 translates x86-64 userspace, and Lima/Docker can expose "Rosetta
  for Linux" to run amd64 binaries in an arm64 guest. Both are wrong here: you would be timing a
  binary translator, and the whole point is measuring a cryptographic handshake's cost. Build
  `aarch64-apple-darwin` natively, run an arm64 Linux guest, and leave Lima's `rosetta` setting off
  and `--vm-type=vz` on (the `vz` driver requires the native architecture anyway; asking for a
  foreign arch silently drops you to QEMU emulation, which would be worse still).
* **16 KB pages.** Apple Silicon's page size differs from x86-64's 4 KB. No part of `pqbench`
  depends on page size, and TCP behaviour is governed by MSS and the MTU-1500 veth, not pages. Noted
  only so it is not a surprise; unverified in practice, like everything else macOS-side here.

---

## 8. Comparability with run #1

Two things to know before anyone runs a sweep on a Mac-hosted Linux VM and tries to compare.

**You cannot `--resume` run #1 there — by design.** `--resume` re-captures the environment and
compares it with the stored `environment_json`, refusing with exit 2 if the kernel, the WSL build,
the CPU model, `initcwnd`, the rustls / aws-lc-rs / `pqbench-core` versions, the available kex
configs or the git commit differ. A different machine differs in nearly all of them.
`--allow-env-drift` exists and appends a dated drift line to `runs.notes`, but using it to splice a
Mac VM's trials into run #1 would produce a dataset that is inhomogeneous in exactly the dimension
SPEC §4.3 records per run precisely so it stays homogeneous. Don't.

**A Mac-run sweep is a new dataset, not a continuation.** It would differ from run #1 in CPU
microarchitecture, crypto assembly path, kernel (Ubuntu vs Microsoft-WSL2), hypervisor (Apple
Virtualization.framework vs Hyper-V), and — if it is post-fix, as it should be — in the
segmentation guard. That is fine and can be scientifically useful: a post-fix run on independent
hardware is a genuine replication. It is just not the pre-fix/post-fix comparison, which needs
everything except the guard held constant. Label it as what it is, and check `runs.notes` for
`segmentation_guard=one_segment_per_skb/v1` to tell the two generations apart.

---

## 9. Register of unverified claims

**No macOS machine was available while this document was written.** Everything in §0–§3 about the
*repository* is verified by reading the code, by grepping the pinned `libc 0.2.189` source as vendored
in the local cargo registry, and by running both suites on the reference Linux box (**878 Python tests
passed in 61.41 s; 46 + 12 = 58 Rust tests passed**). The facts about the Windows/WSL2 measurement box
in `docs/MOVING-TO-MAC.md` §2.1 were verified from inside WSL2. Everything below is reasoned or
second-hand, and is flagged in place above.

| # | Claim | Status |
|---|---|---|
| 1 | `cargo build --release` succeeds on `aarch64-apple-darwin` (§1, and every §0 row that depends on the binary) | **Not built — no Mac was available, and the Apple code path has never been compiled by anyone.** What *is* verified, on Linux, after the split landed: `cargo test --release` → 46 + 12 = **58 passed**, `cargo clippy --all-targets -- -D warnings` clean, `cargo fmt --check` clean. The `cfg` structure was read directly from `src/tcpinfo.rs`, `src/rto.rs`, `src/result.rs` and `tests/loopback.rs`. Expect to fix something small on the first macOS build (§1.4). |
| 2 | The `libc` names in §1.4 are genuinely absent on Apple targets | **Verified** by grepping the vendored `libc` 0.2.189 source, name by name. This is the one macOS-side claim in this document that rests on evidence rather than on reasoning. |
| 3 | The Python suite is **873 pass / 5 skip** on macOS (§2.4) | Reasoned from reading every real-system test path, against a verified 878-pass Linux baseline; **not executed on macOS.** |
| 4 | 52 of 59 Rust tests run on macOS, and all pass (§1.3) | **The count is verified** by parsing every `#[test]` and its attributes in `pqbench-core/`: 7 `#[cfg(target_os = "linux")]`, 1 `#[cfg(not(target_os = "linux"))]`. That they *pass* is **not executed** — see row 1. |
| 5 | `test_capture_on_this_machine` passes: `platform.processor()` is non-empty on macOS, and `tcpdump --version`'s first line starts with `"tcpdump version"` | Expected (macOS ships tcpdump 4.99.x, whose banner begins `tcpdump version 4.99.1 -- Apple version …`), but `--version` vs `-h` output and `platform.processor()` were not checked on a Mac. Two assertions, both in one test. |
| 6 | `check-env` exits 1 with the failures of §2.6 | Reasoned from `EnvChecker`'s code paths. **The non-root run on the reference Linux box is verified** — `check-env: OK (9 passed, 0 warnings, 1 skipped, 0 failed)`, exit 0 — but the macOS run was not executed. |
| 7 | Docker Desktop's shipped VM kernel has `sch_netem` | **Only upstream LinuxKit 6.12.x `config-aarch64` was verified.** Docker Desktop's actual kernel version and config were not. Run the gate. |
| 8 | Lima's / Colima's / Podman's default guest images have `sch_netem` | Verified that Ubuntu ships it in the base `linux-modules-<ver>-<flavour>` package (noble contents index, several flavours). The specific kernel flavour in each tool's current default image was not checked. Run the gate. |
| 9 | netem's delay accuracy under Virtualization.framework passes the harness's `max(2 ms, 10 %)` ping gate | **Never tested on macOS, under any option.** `check-env --full` has been run once on the reference WSL2 machine and passed, but it left no log, and nothing has been run under Virtualization.framework. |
| 10 | Parallels Desktop / VMware Fusion behaviour | Not investigated beyond "a full Ubuntu VM is a normal Ubuntu". |
| 11 | Darwin `tcpi_srtt` / `tcpi_rttvar` / `tcpi_rto` units | Believed to be milliseconds; **not checked against xnu**. This is precisely why `tcpinfo.rs` leaves them `None` (§1.2) rather than guessing — do not map them without checking. |
| 12 | The Docker time-drift figures (~2 ms / 3 s, ~666 ppm, SNTP resync every 30 s) | Verified as quoted from Docker's engineering blog, but that measurement is wall-clock drift on the older Intel/Hypervisor.framework stack. It is **not** a measurement of `CLOCK_MONOTONIC` jitter, of Apple Silicon, or of netem. Cited as evidence that the hazard is real, not as a figure for your machine. |
| 13 | Apple Silicon's 16 KB page size is irrelevant to `pqbench` | Reasoned (nothing in the code touches page size); not tested. |
| 14 | Which host paths Lima shares into the guest by default, whether the guest home is on the VM's own disk, and whether `sudo` is passwordless there | **Not verified.** Only the default mount *type* for the `vz` driver (virtiofs, Lima >= 0.17) is confirmed from Lima's docs. This is why §5(a) tells you to run `findmnt -no FSTYPE .` rather than trust a claim about paths. |
| 15 | The §5(e) / `MOVING-TO-MAC.md` §2 setup works end to end — Tailscale inside WSL2, inbound SSH through WSL2's NAT, no Windows port-proxy | The **preconditions are verified from inside WSL2** (`/dev/net/tun` present, `tun` module loaded, `CONFIG_TUN=m`, systemd PID 1 and `running`, nothing on port 22, `openssh-server` not installed, `100.90.4.96` reachable in 0.25 ms with tailnet suffix `tail1bc0d5.ts.net`). Tailscale is **not yet installed** in WSL2, so the end-to-end path is unexecuted. The Windows node's *name* comes from the project brief, not from `tailscale status` — the Windows filesystem was out of bounds for this pass. |
| 16 | The WSL distro's registered name (needed for the logon scheduled task) and the contents of `%UserProfile%\.wslconfig` | **Not read** — Windows filesystem. Run `wsl -l -v` on Windows. If WSL2 shuts down unexpectedly despite `systemd=true`, check `.wslconfig` for `vmIdleTimeout` first. |
| 17 | Tailscale SSH (`tailscale up --ssh`) supports `ssh -L` local port forwarding and `rsync` | **Not verified.** This is why §5(e) recommends a real `sshd` rather than relying on it. |

Sources for the external platform facts above: aws-lc-rs macOS/iOS build requirements and platform
support (`aws.github.io/aws-lc-rs`), Lima's `vmType` documentation (`lima-vm.io`), Ubuntu's package
contents index (`packages.ubuntu.com`), LinuxKit's kernel configs
(`github.com/linuxkit/linuxkit/kernel/6.12.x/config-aarch64`), and Docker's *Addressing Time Drift
in Docker Desktop for Mac* (`docker.com/blog`).
