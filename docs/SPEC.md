

<pasted_content id="8cb6">
# Build Spec: `pqbench` — Post-Quantum TLS Handshake Benchmark Harness

> **ENVIRONMENT — READ THIS BEFORE ANY OTHER LINE.**
>
> This project runs on **Windows 11 inside WSL2 (Ubuntu)**. The user is
> already working in a WSL2 shell.
>
> Every command you write, every path you reference, and every dependency you
> install is **inside WSL2**. Nothing runs on Windows natively. Do not suggest
> PowerShell, `winget`, Windows paths (`C:\...`), Windows Python, Windows
> Rust toolchains, Docker Desktop, or any Windows-side tooling.
>
> Consequences you must account for throughout:
>
> - `tc`, `netem`, `ip netns`, veth pairs and `tcpdump` are Linux-only. They
>   work in WSL2 **only if the kernel has the right modules** — see §1.1,
>   which is the first thing you do.
> - WSL2 runs a Microsoft-supplied kernel that is **not** the stock Ubuntu
>   kernel. Do not assume a module is present because it would be on a normal
>   Ubuntu box. Check, don't assume.
> - Install the Rust toolchain via `rustup` **inside WSL2**. A Windows-side
>   Rust install will produce `.exe` binaries the Linux orchestrator cannot
>   run.
> - Keep the entire repository on the WSL2 filesystem (e.g. `~/pqbench`), not
>   under `/mnt/c/`. Files on `/mnt/c/` go through a translation layer that is
>   dramatically slower and has inconsistent permissions, which will corrupt
>   your timing measurements.
> - `sudo` inside WSL2 works normally and is required for namespace and `tc`
>   operations.
> - WSL2 may not preserve network namespaces across a `wsl --shutdown`. Make
>   all namespace setup idempotent and re-creatable from scratch.

## 0. Context for the implementing agent

This is the measurement harness for a research project investigating the
network delivery cost of post-quantum key exchange in TLS 1.3.

The scientific question: **post-quantum handshakes no longer fit in a single
network packet, and we want to measure exactly what that costs across a grid
of network conditions.**

Because of that, **packet boundaries are the single most important thing this
harness measures.** Any design decision that obscures real packet sizes,
fragmentation, or round-trip counts defeats the purpose of the tool. If you
have to choose between simplicity and preserving realistic packet behaviour,
preserve packet behaviour.

This build is **baseline only**. A forward-error-correction optimisation will
be added later. Design the transport layer so that can slot in without a
rewrite, but do not implement it now.

---

## 1. Target environment

- **Host:** Windows 11
- **Runtime:** WSL2 (Ubuntu 22.04 or 24.04). Everything runs inside WSL2.
  Nothing runs on Windows directly.
- **Languages:** Rust for the handshake core, Python 3.11+ for orchestration,
  storage and plotting.
- **Privileges:** the orchestrator needs `sudo` for network namespace and
  `tc` operations.

### 1.1 CRITICAL first check before writing any other code

The stock WSL2 kernel may not ship `sch_netem`. Verify immediately:

```bash
sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root
```

If that fails with `Error: Specified qdisc not found` or similar, the kernel
lacks netem support and the user must build a custom WSL2 kernel with
`CONFIG_NET_SCH_NETEM=y` (and `CONFIG_NET_SCH_TBF`, `CONFIG_NET_SCH_PRIO`).

**Do not proceed with the rest of the build until this check passes.** Report
the result to the user before continuing. This is the most common way this
project dies on Windows.

Also required: `iproute2`, `tcpdump`, `build-essential`, `pkg-config`.

---

## 2. Network topology

Do **not** benchmark over loopback. Loopback has an unrealistic MTU and does
not exercise packet fragmentation, which is the exact phenomenon under study.

Instead, create two Linux network namespaces joined by a veth pair:

```
  ns_client                          ns_server
 ┌──────────┐    veth pair          ┌──────────┐
 │ veth-c   │◄──────────────────────►│ veth-s   │
 │10.0.0.1  │                        │10.0.0.2  │
 └──────────┘                        └──────────┘
      ▲                                    ▲
   netem applied here            netem applied here
   (egress shaping)              (egress shaping)
```

Requirements:

- **MTU must be explicitly set to 1500 on both veth ends.** This is
  non-negotiable and is the single most important line in the network setup.
- Apply `netem` to the egress qdisc of **both** interfaces, with **half** the
  target one-way delay on each, so the configured round-trip time is correct.
  Document this clearly in code comments — it is easy to get wrong and
  silently double your latency numbers.
- Packet loss should be applied on both directions too. Record in the schema
  whether loss is configured per-direction or end-to-end so the analysis is
  unambiguous.
- Teardown must be guaranteed. Use a context manager with `try/finally` and
  also delete any stale namespaces by name at startup. Leaked netem settings
  contaminating a later run is the worst failure mode here because it produces
  plausible-looking wrong data.

---

## 3. Rust core: `pqbench-core`

A single binary with two subcommands, `server` and `client`. One invocation
performs **one** TLS handshake and exits, emitting a JSON `TrialResult` on
stdout.

### 3.1 TLS stack

Use `rustls` with the `aws-lc-rs` crypto provider, which supports post-quantum
named groups.

**Verify available named groups at build time and fail loudly if the required
ones are missing.** Do not assume a group name is present — the crate's
supported set changes between versions. Add a `pqbench-core list-groups`
subcommand that enumerates every named group the linked provider actually
offers, and run it before anything else. Report the output to the user.

Target three key-exchange configurations:

| Config name  | Named group        | Role                          |
|--------------|--------------------|-------------------------------|
| `classical`  | X25519             | baseline                      |
| `hybrid`     | X25519MLKEM768     | what browsers ship today      |
| `pq_only`    | MLKEM768           | pure PQ, if provider offers it |

If `pq_only` is unavailable in the installed provider, record that fact and
proceed with the other two rather than failing the whole build.

### 3.2 Certificates

Certificate chain size is a **second independent variable**, not a constant.
Post-quantum signatures are larger than the key exchange itself, so this
materially affects results.

Generate test certificates once, into a fixture directory:

- `ecdsa_p256` — classical baseline
- `mldsa44` — post-quantum, if the provider supports ML-DSA certificates

Also make **chain depth** configurable (leaf only, leaf + 1 intermediate,
leaf + 2 intermediates), since chain depth multiplies signature cost.

If ML-DSA certificate support is not available, build with ECDSA only, record
that limitation explicitly in the results metadata, and report it to the user.
Do not silently substitute.

### 3.3 Instrumentation

This is the core value of the tool. Measure, per trial:

- `tcp_connect_ns` — TCP connect duration, measured separately
- `handshake_ns` — from first TLS byte sent to handshake complete
- `total_ns` — connect + handshake
- `bytes_client_to_server` — application-level bytes written
- `bytes_server_to_client` — application-level bytes read
- `client_hello_bytes` — size of the ClientHello specifically
- `server_flight_bytes` — size of the server's first flight

Byte counting is done by a `CountingStream` wrapper around `TcpStream` that
implements `Read`/`Write` and increments atomic counters. This gives
stream-level bytes. Packet-level detail comes from pcap (section 4.3).

Use `std::time::Instant` for all timing. Record timestamps as nanoseconds.

### 3.4 Rust structure

Keep it small and trait-oriented so the FEC layer can be added later.

```
pqbench-core/
  src/
    main.rs            # CLI dispatch: server | client | list-groups
    config.rs          # HandshakeConfig, KeyExchangeGroup, CertProfile enums
    transport.rs       # trait Transport; TcpTransport impl.
                       #   FEC layer will be a second impl of this trait.
    counting.rs        # CountingStream<S: Read + Write>
    handshake/
      mod.rs           # trait Handshaker { fn run(&self) -> Result<TrialResult> }
      server.rs        # ServerHandshaker
      client.rs        # ClientHandshaker
    result.rs          # TrialResult, serde Serialize
    error.rs           # thiserror enum, no unwrap() in library code
```

`trait Transport` is the extension point. Define it now as something like
`fn wrap(&self, stream: TcpStream) -> Box<dyn ReadWrite>`, even though
`TcpTransport` is a passthrough. The FEC work later becomes a new impl rather
than a refactor.

Dependencies: `rustls`, `aws-lc-rs`, `rcgen` (certificate generation), `serde`,
`serde_json`, `clap`, `thiserror`.

---

## 4. Python orchestration: `pqbench`

### 4.1 Structure

```
pqbench/
  __init__.py
  profiles.py        # NetworkProfile, TrialConfig  (frozen dataclasses)
  netns.py           # NamespaceManager, NetemController
  capture.py         # PacketCapture
  runner.py          # TrialRunner
  sweep.py           # SweepPlanner, SweepExecutor
  storage/
    __init__.py
    schema.sql
    repository.py    # ResultRepository
    models.py        # Run, Trial, PacketRecord
  analysis/
    __init__.py
    queries.py       # aggregation over the DB
    plots.py         # Plotter
  cli.py             # entry point
```

Use OOP throughout as requested: classes with clear single responsibilities,
context managers for anything that touches system state, dataclasses for value
objects. No module-level mutable state. Type-annotate everything.

### 4.2 Key classes

**`NetworkProfile`** — frozen dataclass: `latency_ms`, `jitter_ms`,
`loss_pct`, `mtu`, optional `bandwidth_mbit`. Has a stable `profile_id`
property derived from its fields, used as the DB key.

**`NamespaceManager`** — context manager. Creates both namespaces and the veth
pair on enter, destroys on exit. Idempotent cleanup of stale state on enter.

**`NetemController`** — context manager, nested inside `NamespaceManager`.
Applies a `NetworkProfile` to both veth ends, removes on exit. Must handle the
half-delay-per-direction arithmetic internally and expose the resulting
configured RTT as a property so it can be asserted against measurements.

**`PacketCapture`** — context manager wrapping `tcpdump` on the veth
interface, writing a pcap per trial. Parse afterwards with `dpkt` or `scapy`
to extract per-packet sizes, packet counts, retransmission counts, and
direction changes.

**`TrialRunner`** — runs a single trial: starts the server process in the
server namespace, waits for readiness (server prints a ready line to stderr;
poll for it, do not sleep a fixed duration), starts capture, runs the client in
the client namespace, collects JSON from stdout, stops capture, parses pcap,
returns a combined record. Must handle timeouts and non-zero exits without
hanging the sweep.

**`SweepPlanner`** — builds the full trial list as the cross product of
network profiles, key exchange configs, and certificate profiles, times N
repetitions. **Shuffle the resulting list before execution.** Running all
trials for one condition consecutively makes results vulnerable to thermal or
background-load drift; randomised order distributes that noise evenly. This
matters for defensibility.

**`SweepExecutor`** — iterates the plan, groups by profile to avoid needless
netem reconfiguration, writes each result to the DB as it completes (not
batched at the end — a crash three hours in should not lose everything),
supports resume by skipping trials already present.

### 4.3 Measurement discipline

Build these in from the start, they are hard to retrofit:

- **Warm-up:** discard the first 10 trials of each configuration. First-run
  effects (page cache, JIT, connection setup) are real and will skew medians.
- **Repetitions:** default 100 per cell, configurable.
- **Verify the emulation:** before each profile's trials, run an ICMP ping
  sweep and assert measured RTT is within tolerance of configured RTT. Store
  the measured value. If netem silently failed, this catches it. Without this
  check you can produce an entire dataset of wrong numbers that looks fine.
- **Environment capture:** record for every run — git commit hash of the
  harness, rustls version, aws-lc-rs version, kernel version (`uname -r`),
  WSL2 version, CPU model, and whether the machine was on AC power.

### 4.4 SQLite schema

Three tables.

`runs` — one row per sweep invocation:
`run_id` (PK), `started_at`, `finished_at`, `git_commit`, `rustls_version`,
`provider_version`, `kernel_version`, `cpu_model`, `notes`.

`trials` — one row per handshake:
`trial_id` (PK), `run_id` (FK), `profile_id`, `latency_ms`, `jitter_ms`,
`loss_pct`, `mtu`, `measured_rtt_ms`, `kex_group`, `cert_profile`,
`chain_depth`, `repetition_index`, `is_warmup` (bool), `tcp_connect_ns`,
`handshake_ns`, `total_ns`, `bytes_c2s`, `bytes_s2c`, `client_hello_bytes`,
`server_flight_bytes`, `packet_count_c2s`, `packet_count_s2c`,
`max_packet_size`, `retransmit_count`, `success` (bool), `error_message`.

`packets` — one row per captured packet, for the trials where you want full
detail (make this opt-in per sweep, it gets large fast):
`packet_id` (PK), `trial_id` (FK), `sequence`, `direction`, `size_bytes`,
`timestamp_ns`, `is_retransmit`.

Index `trials` on `(run_id, profile_id, kex_group, cert_profile)`.

`ResultRepository` wraps all DB access. No raw SQL anywhere else in the
codebase.

### 4.5 Plotting

`Plotter` class, matplotlib, one method per figure. Minimum set:

1. **Handshake time vs latency**, one line per kex group, error bars showing
   p25–p75. The core comparison figure.
2. **Handshake time vs packet loss**, one line per kex group. This is where
   the interesting divergence should appear.
3. **Bytes on the wire by kex group and certificate profile**, grouped bar
   chart. Shows the size story plainly.
4. **Packet count distribution** per kex group, histogram. This is the figure
   that demonstrates the packet-boundary thesis directly.
5. **Tail latency**: p50 / p95 / p99 handshake time by condition.

Report **median and percentiles, never bare means.** Network latency
distributions are heavily right-skewed and a mean is actively misleading here.

Export every figure as both PNG (300dpi) and SVG. Also emit a tidy CSV
alongside each figure containing exactly the data plotted, so the numbers are
auditable.

---

## 5. CLI

```
pqbench check-env                 # section 1.1 + list-groups, run this first
pqbench init-db  [--path]
pqbench generate-certs
pqbench sweep    --config sweep.yaml [--resume]
pqbench analyse  --run-id N --out figures/
```

Sweep configuration in YAML: grid of latency values, loss values, kex groups,
cert profiles, repetitions, capture-packets flag.

Suggested default grid: latency `[0, 20, 50, 100, 200]` ms, loss
`[0, 0.5, 1, 2, 5]` %, all available kex groups, both cert profiles,
100 repetitions. That is 5 × 5 × 3 × 2 × 100 = 15,000 trials. Estimate and
print the expected wall-clock duration before starting.

---

## 6. Explicit non-goals for this build

- No forward error correction. Later phase.
- No key-material caching or session resumption. Later phase.
- No real-network testing. Emulated conditions only, deliberately, because
  reproducibility is worth more than realism here.
- No web UI.

---

## 7. Deliverables

1. Working `pqbench-core` Rust binary.
2. Working `pqbench` Python package.
3. `README.md` with WSL2 setup steps, including the netem kernel check.
4. `sweep.yaml` with the default grid.
5. A smoke test: 3 profiles × 2 kex groups × 5 reps, completing end to end and
   producing a populated database plus one figure. This must pass before the
   full sweep is attempted.

---

## 8. Report back to the user

After the build, report explicitly:

- Result of the netem kernel check.
- Full output of `list-groups`, and which of the three target kex
  configurations are actually available.
- Whether ML-DSA certificates are supported, or whether the build fell back to
  ECDSA only.
- Smoke test results, with the measured-vs-configured RTT comparison.
- Estimated wall-clock time for the full default sweep.

Flag any point where you substituted an approach different from this spec, and
why.
</pasted_content id="8cb6">
