# SETUP-MACOS.md — working on `pqbench` from a Mac

**What this is:** an honest account of what `pqbench` can and cannot do on macOS — including one
hard compile blocker in the Rust core — plus four concrete ways to get a real sweep run from a Mac
and a recommendation between them.
**Who it is for:** anyone whose main machine is a Mac, and anyone deciding where to run the
corrected post-fix sweep. (Reference environment: `docs/SETUP-WSL.md`. Project state:
`docs/HANDOFF.md`.)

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

This document says exactly what works natively, what does not, what would have to change to make
the native part build at all (one real blocker, in the Rust core), and four concrete ways to get
the real sweep run from a Mac — with the timing-fidelity consequences of each stated up front.

Companions: `docs/SETUP-WSL.md` (the reference environment, which is what run #1 was produced on),
`docs/HANDOFF.md`, `docs/SPEC.md` §1 (the environment mandate), `docs/DESIGN.md`,
`docs/IMPLEMENTATION-NOTES.md`.

---

## Table of contents

- [0. What works natively / what does not](#0-what-works-natively--what-does-not)
- [1. The one native blocker: the Rust core does not compile on macOS](#1-the-one-native-blocker-the-rust-core-does-not-compile-on-macos)
- [2. Native macOS setup (analysis, dashboard, tests)](#2-native-macos-setup-analysis-dashboard-tests)
- [3. Why the measurement path is Linux-only, line by line](#3-why-the-measurement-path-is-linux-only-line-by-line)
- [4. Timing fidelity under a hypervisor — read before choosing an option](#4-timing-fidelity-under-a-hypervisor--read-before-choosing-an-option)
- [5. Four ways to run the real sweep from a Mac](#5-four-ways-to-run-the-real-sweep-from-a-mac)
- [6. Recommendation](#6-recommendation)
- [7. Apple Silicon specifics](#7-apple-silicon-specifics)
- [8. Comparability with run #1](#8-comparability-with-run-1)
- [9. Register of unverified claims](#9-register-of-unverified-claims)

---

## 0. What works natively / what does not

"Natively" means: on macOS, no VM, no container. The middle column assumes the one-file patch of
§1 has been applied — **without it nothing that needs the Rust binary works at all, because the
binary does not compile.**

| Capability | Natively on macOS | Notes |
|---|---|---|
| `git clone`, editing, reading the docs | **Yes** | Nothing in the repo is path-sensitive to Linux. |
| `cargo build --release` of `pqbench-core` | **No, as shipped** — yes after the §1 patch (untested) | `src/tcpinfo.rs` uses `libc::SOL_TCP`, `libc::TCP_INFO` and `libc::tcp_info`, none of which exist on Apple targets. Hard compile error, not a runtime one. See §1. |
| `pqbench-core list-groups` | Yes, after §1 | Pure crypto-provider introspection; no sockets, no kernel features. |
| `pqbench-core gen-certs` / `pqbench generate-certs` | Yes, after §1 | `rcgen` + `aws-lc-rs`; ECDSA P-256 and ML-DSA-44 are provider features, not OS features. |
| `pqbench-core server` / `client` over `127.0.0.1` | Yes, after §1 | With `read_tcp_info` stubbed out, `TrialResult.tcp_info` is `null`. Two Rust tests assert it is an object — see §1.3. |
| `cargo test --release` (35 unit + 10 loopback) | Partly, after §1 | `src/tcpinfo.rs`'s own tests and `tests/loopback.rs:172` assert real `TCP_INFO`. Must be `cfg`-gated. |
| `cargo clippy`, `cargo fmt --check` | Yes, after §1 | `clippy` needs the crate to type-check, so it is blocked by the same issue. |
| Python venv + `pip install -e '.[test]'` | **Yes** | Easier than on Ubuntu 26.04: Homebrew/python.org Pythons have a working `ensurepip`, so the `get-pip.py` bootstrap of `SETUP-WSL.md` §5 is not needed. |
| Python test suite (825 tests) | **Yes — 820 run, 5 skip** | Verified-by-reading, see §2.4. The 5 skips are the tests that need the built binary **and** generated certificates. |
| `pqbench check-env` | Runs, **exits 1** | Useful report, three expected failures: `tools` (no `ip`/`tc`/`ethtool`), `netem module`, and `kernel config` SKIPs (`/proc/config.gz` does not exist). |
| `pqbench check-env --full` | **No** | Its whole purpose is the root-only `tc … netem` gate and a namespace self-test. |
| `pqbench sweep --dry-run` | **Yes** | Plans the grid, prints the estimate. Needs neither root, nor `ip`, nor a built core. |
| `pqbench sweep` / `pqbench smoke` | **No** | `ip netns`, `veth`, `tc netem`, `ethtool -K`, `sysctl net.ipv4.*`, namespaced `tcpdump`. §3. |
| `pqbench init-db`, `list-runs` | **Yes** | Stdlib `sqlite3` only. |
| `pqbench analyse` (five figures, PNG + SVG + CSV) | **Yes** | `pqbench/analysis/` is pure Python (`matplotlib` Agg + `numpy`); it contains no `subprocess` import and no tool lookups. |
| `pqbench watch` (live dashboard) | **Yes** | Stdlib `http.server` + read-only `sqlite3`. `--open` works better than on WSL2 (macOS has a real browser handler). |
| `pqbench watch --demo` | **Yes** | `pqbench/dashboard/demo.py` is pure Python; no core binary, no sweep, no root. |
| Reading run #1's dataset | **Yes** | `data/run1-results.db.gz` (4.8 MB gzipped) is in the repo. §2.5. |
| `scripts/wsl-expose.ps1` | N/A | Windows-only, and unnecessary: macOS reaches a local bind directly. |

**Summary.** A Mac is a first-class *analysis and development* box and a zero-class *measurement*
box. Everything downstream of the SQLite database works natively. Everything upstream of it needs
a Linux kernel you control.

---

## 1. The one native blocker: the Rust core does not compile on macOS

This is the finding that matters most for anyone expecting the "native" column above to just work.
It is not a warning about degraded behaviour; it is a compile error.

### 1.1 The evidence

`pqbench-core/src/tcpinfo.rs` is headed *"Linux-only socket introspection"* and has **no
`#[cfg(target_os = …)]` guard anywhere**. Its body references four Linux-only names:

```rust
let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
let rc = unsafe { libc::getsockopt(fd, libc::SOL_TCP, libc::TCP_INFO, …) };
let needed = std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + 4;
```

Checked directly against the pinned dependency (`libc 0.2.189`, the version in
`pqbench-core/Cargo.lock`, as vendored in the local cargo registry):

| Name | Linux | Apple targets |
|---|---|---|
| `libc::SOL_TCP` | `src/unix/linux_like/mod.rs:639` | **absent** |
| `libc::TCP_INFO` | present | **absent** (Darwin has `TCP_CONNECTION_INFO = 0x106`, `apple/mod.rs:2933`) |
| `libc::tcp_info` | present | **absent** (Darwin has `struct tcp_connection_info`, `apple/mod.rs:1143`) |

So `cargo build --release` on either `aarch64-apple-darwin` or `x86_64-apple-darwin` fails with
unresolved-name errors in `src/tcpinfo.rs`. Nothing else in the crate is Linux-specific: the
`poll()`-based `wait_readable` in the same file is plain POSIX, `SO_RCVTIMEO`/`SO_SNDTIMEO` in
`src/counting.rs` are POSIX, and `build.rs` only parses `Cargo.lock`.

### 1.2 There is no faithful Darwin equivalent

Darwin's `tcp_connection_info` is not a renamed `tcp_info`. The fields the harness actually reads
map badly or not at all:

| `TcpInfoSummary` field | Linux `tcp_info` | Darwin `tcp_connection_info` |
|---|---|---|
| `total_retrans` | `tcpi_total_retrans` (segments) | **no equivalent** — only `tcpi_txretransmitbytes` (bytes) |
| `lost`, `retrans` | `tcpi_lost`, `tcpi_retrans` | **no equivalent** |
| `snd_mss` | `tcpi_snd_mss` | `tcpi_maxseg` |
| `snd_cwnd` | `tcpi_snd_cwnd` | `tcpi_snd_cwnd` |
| `rtt_us`, `rttvar_us`, `rto_us` | µs | `tcpi_srtt`, `tcpi_rttvar`, `tcpi_rto` — **different units**, must be checked against xnu before any mapping |

This matters beyond portability pedantry. `client_tcpi_total_retrans` is **the authoritative
retransmission counter for the whole project** — it is the number behind both headline results of
run #1 (key exchange: Sparrow 9.08 % vs Osprey 9.64 % vs Falcon 9.75 %; certificate: ecdsa_p256
7.87 % vs mldsa44 11.11 %, z = 5.75). The pcap retransmission count is explicitly a lower bound,
because the tap sits after the client egress qdisc. Darwin cannot supply the authoritative number
at all. **Another reason a macOS-native measurement is not merely unsupported but meaningless.**

### 1.3 The minimal patch — shape only, NOT APPLIED AND NOT TESTED

If you want `list-groups`, `gen-certs` and the loopback functional tests on a Mac, the smallest
honest change is to make `read_tcp_info` explicitly Linux-only and return `None` elsewhere:

```rust
// pqbench-core/src/tcpinfo.rs
#[cfg(target_os = "linux")]
pub fn read_tcp_info(fd: RawFd) -> Option<TcpInfoSummary> { /* unchanged body */ }

/// Not available off Linux. Darwin's `TCP_CONNECTION_INFO` has no `tcpi_total_retrans`
/// (only retransmitted *bytes*), so there is no faithful mapping; a non-Linux build is
/// for functional testing only and records `tcp_info: null`.
#[cfg(not(target_os = "linux"))]
pub fn read_tcp_info(_fd: RawFd) -> Option<TcpInfoSummary> { None }
```

Two test sites then also need gating, or they fail on macOS:

* `src/tcpinfo.rs`, `mod tests`: `tcp_info_on_connected_socket` does
  `read_tcp_info(client.as_raw_fd()).expect("tcp_info")` and asserts `snd_mss > 0` — gate it
  `#[cfg(target_os = "linux")]`. (`tcp_info_bad_fd_is_none` and `wait_readable_times_out_and_wakes`
  are fine.)
* `pqbench-core/tests/loopback.rs:172`, inside `assert_success_pair`:
  `assert!(v["tcp_info"].is_object(), "{role}")`. `assert_success_pair` is called from
  `full_matrix_over_loopback` (line 335), so that test fails on a stubbed build. Gate the
  assertion, not the test.

Nothing on the Python side needs changing: `trials.client_tcpi_*` are nullable columns and the
runner already tolerates a missing `tcp_info` object.

**Status: this patch has not been written, compiled or tested — there was no Mac in the build
environment.** If it is adopted it is a contract change and belongs in `docs/DESIGN.md` §13 as a
new decision entry, with the explicit statement that non-Linux builds are functional-test-only
and must never produce a row in a results database.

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

### 2.4 The test suite: 820 pass, 5 skip

Baseline on the reference Linux machine, re-verified while writing this document:
**825 passed, 0 skipped, 52 s** (`.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/`).

The suite is designed around an injectable `CommandRunner`, so almost nothing touches the real
system. Everything Linux-shaped is either faked or tolerant:

* `tests/test_netns.py` (the largest module, 2 000+ lines of `ip`/`tc`/`ethtool`/`sysctl`
  behaviour) drives `FakeRunner` with recorded argv and canned output. **No real `ip` or `tc` is
  ever executed.**
* `tests/test_capture.py`'s three "real process" tests put a **fake `tcpdump`** Python script on
  `PATH` and pass `"lo"` as a plain argv string; the interface is never opened. Portable.
* `tests/test_cli.py` builds a fake `/proc/config.gz` under `tmp_path` and injects it via
  `proc_root=`.
* `tests/test_commands.py` runs real subprocesses, but only `sys.executable`.
* `pqbench/analysis/`, `pqbench/dashboard/` and `pqbench/storage/` contain no `subprocess` import
  and no `shutil.which` call at all, so every test over them is OS-agnostic.

Exactly **five** tests need the real binary plus generated certificates, via the
`core_binary_or_skip` / `certs_or_skip` fixtures:

| Test | File |
|---|---|
| `full_matrix_over_loopback` equivalent (4 tests) | `tests/test_integration_loopback.py` |
| `test_real_binary_loopback_trial` | `tests/test_runner.py:644` |

On a fresh Mac clone both fixtures skip, because `fixtures/certs/` is gitignored (it is generated
by `pqbench generate-certs`, which needs the core binary). So: **820 run, 5 skip** until §1 is
resolved; after §1, all 825 should run — see §9 for what is unverified there.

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

### 2.5 Working with run #1's dataset, natively

This is the main reason to have the repo on a Mac at all. Nothing here needs Linux.

```bash
cd ~/pqbench
gunzip -k data/run1-results.db.gz && mv data/run1-results.db results.db

.venv/bin/python -m pqbench list-runs --db results.db
.venv/bin/python -m pqbench analyse --run-id 1 --db results.db --out figures/run1
.venv/bin/python -m pqbench watch --db results.db --port 8787      # http://127.0.0.1:8787
.venv/bin/python -m pqbench watch --demo                           # synthetic run, no data needed
```

`make analyse RUN_ID=1 DB=results.db OUT=figures/run1` and `make watch` do the same. Notes:

* Packet captures are **not** in the repo (~138 MB for run #1); every packet-derived number is
  already a column in `trials`, so figures and the dashboard are complete without them.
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
| pqbench-core / certificates / loopback handshake | SKIP until §1 | binary not built |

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

## 5. Four ways to run the real sweep from a Mac

All four give you a Linux kernel. They differ in how much you trust its timers, and how much
ceremony there is.

In all four: **keep the repository on the Linux side's own filesystem.** `docs/SPEC.md` §1 forbids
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

---

## 6. Recommendation

**Run the real sweep on (d), a remote Linux box — ideally bare metal. Use (a) Lima for local
development, and (b) a full VM if you want one machine that does both. Do not produce a dataset
from (c).**

The reasoning is entirely about the one number this project turns on. The certificate result
(z = 5.75, +3.24 pp ± 1.10) survives almost any added noise. The key-exchange result does not:
+0.56 pp and +0.67 pp against a ±1.35 pp resolution, and the whole reason a corrected re-run is the
obvious next step is that the segmentation artefact already halved the harness's sensitivity in
exactly that range. Spending three hours to add unquantified hypervisor jitter on top of a
sensitivity problem you are trying to *fix* is the wrong trade. Bare metal removes a variable; a
laptop hypervisor adds one.

Second: **the corrected re-run of run #1 should happen on the reference WSL2 machine, not on a
Mac**, for the comparability reasons in §8. A Mac-hosted Linux VM is the right place for a *new,
self-contained* study; it is the wrong place for the pre-fix/post-fix comparison, because that
comparison is only clean if the only thing that changed is the segmentation guard.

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
*repository* is verified by reading the code, the pinned `libc 0.2.189` source, and by running the
Python suite on Linux (825 passed). Everything below is reasoned, not observed, and is flagged in
place above.

| # | Claim | Status |
|---|---|---|
| 1 | The §1.3 patch makes `pqbench-core` compile, and `cargo test`/`clippy`/`fmt` pass on macOS | **Not written, not compiled, not tested.** Only the compile *failure* without it is verified (from libc's own source). |
| 2 | The Python suite is 820 pass / 5 skip on macOS | Reasoned from reading every real-system test path; not executed on macOS. |
| 3 | `test_capture_on_this_machine` passes: `platform.processor()` is non-empty on macOS, and `tcpdump --version`'s first line starts with `"tcpdump version"` | Expected (macOS ships tcpdump 4.99.1, whose banner begins `tcpdump version 4.99.1 -- Apple version …`), but `--version` vs `-h` output and `platform.processor()` were not checked on a Mac. Two assertions, both in one test. |
| 4 | `check-env` exits 1 with the three failures of §2.6 | Reasoned from `EnvChecker`'s code paths; not executed on macOS. |
| 5 | Docker Desktop's shipped VM kernel has `sch_netem` | **Only upstream LinuxKit 6.12.x `config-aarch64` was verified.** Docker Desktop's actual kernel version and config were not. Run the gate. |
| 6 | Lima's / Colima's / Podman's default guest images have `sch_netem` | Verified that Ubuntu ships it in the base `linux-modules-<ver>-<flavour>` package (noble contents index, several flavours). The specific kernel flavour in each tool's current default image was not checked. Run the gate. |
| 7 | netem's delay accuracy under Virtualization.framework passes the harness's `max(2 ms, 10 %)` ping gate | **Never tested on macOS, under any option.** `check-env --full` has been run once on the reference WSL2 machine and passed, but it left no log, and nothing has been run under Virtualization.framework. |
| 8 | Parallels Desktop / VMware Fusion behaviour | Not investigated beyond "a full Ubuntu VM is a normal Ubuntu". |
| 9 | Darwin `tcpi_srtt` / `tcpi_rttvar` / `tcpi_rto` units | Believed to be milliseconds; **not checked against xnu**. Must be verified before anyone maps them. |
| 10 | The Docker time-drift figures (~2 ms / 3 s, ~666 ppm, SNTP resync every 30 s) | Verified as quoted from Docker's engineering blog, but that measurement is wall-clock drift on the older Intel/Hypervisor.framework stack. It is **not** a measurement of `CLOCK_MONOTONIC` jitter, of Apple Silicon, or of netem. Cited as evidence that the hazard is real, not as a figure for your machine. |
| 11 | Apple Silicon's 16 KB page size is irrelevant to `pqbench` | Reasoned (nothing in the code touches page size); not tested. |
| 12 | Which host paths Lima shares into the guest by default, whether the guest home is on the VM's own disk, and whether `sudo` is passwordless there | **Not verified.** Only the default mount *type* for the `vz` driver (virtiofs, Lima >= 0.17) is confirmed from Lima's docs. This is why §5(a) tells you to run `findmnt -no FSTYPE .` rather than trust a claim about paths. |

Sources for the external platform facts above: aws-lc-rs macOS/iOS build requirements and platform
support (`aws.github.io/aws-lc-rs`), Lima's `vmType` documentation (`lima-vm.io`), Ubuntu's package
contents index (`packages.ubuntu.com`), LinuxKit's kernel configs
(`github.com/linuxkit/linuxkit/kernel/6.12.x/config-aarch64`), and Docker's *Addressing Time Drift
in Docker Desktop for Mac* (`docker.com/blog`).
