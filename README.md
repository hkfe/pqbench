# Preparing for a post-quantum reality: Optimising packet delivery of ML-KEM-768 for the internet

**pqbench** measures why a lost packet delays post-quantum TLS and tests a server-side fix that saves about 200 ms per tail-loss event.

![Rust](https://img.shields.io/badge/Rust-core-dea584)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)
![Linux](https://img.shields.io/badge/Linux-tc%2FeBPF-FCC624)

## The problem

An HTTPS connection begins with a TLS ClientHello carrying the client's key share.
With browser-style extensions, hybrid X25519MLKEM768 makes that message span two TCP
segments. The lab's browser-sized hello is 1,749 bytes; a standard Ethernet path with
TCP timestamps carries 1,448 bytes of payload per segment.

If segment 2 is lost, the server immediately acknowledges segment 1 with a
**quick-ACK**. That leaves the Linux client with one unacknowledged segment. Linux
re-arms its tail-loss probe at `2*SRTT + 200 ms`, subject to the retransmission-timeout
cap, where SRTT is the smoothed round-trip time. The server cannot finish reading the
hello until the client resends the missing tail.

This happens on real paths. In a survey of the top 1,000 websites, **668 of 690
analysable sites (96.8%)** imposed the penalty: a median **252 ms** for one deliberately
lost tail segment, at a median RTT of 23 ms. The survey used one stock Linux client
from Ireland. [Survey and limitations](docs/swarm/REALNET-MEASUREMENT.md).

```mermaid
sequenceDiagram
    participant C as Linux client
    participant S as Server
    C->>S: ClientHello segment 1
    C--xS: ClientHello segment 2 lost
    S->>C: Quick-ACK for segment 1
    Note over C: One segment outstanding<br/>Probe wait: 2*SRTT + 200 ms, capped by RTO
    C->>S: Tail-loss probe resends segment 2
    S->>C: ServerHello
```

## The fix: ack_hold2

`ack_hold2` is a server-side **tc/eBPF program** that discards at most one pure ACK
covering only part of the ClientHello. The client keeps two segments outstanding,
so its probe stays at approximately `2*SRTT + 2 ms`. A **fresh-head gate** permits
withholding only when the hello's first segment arrives less than 50 ms after the
ACK completing the TCP handshake. A missing handshake ACK or a late head makes the
program pass the partial ACK, preserving recovery when both hello segments were
lost. It needs no client or TLS-library change. [Implementation and gate](docs/DESIGN.md).

## Results

The confirmatory experiments used pre-registered analysis plans. Times below compare
the baseline with `ack_hold2`; the survey measures the baseline alone.

| Experiment | Scale and conditions | Result | Verdict |
|---|---|---|---|
| [Real Azure server replication](docs/swarm/RESULTS-DEVBOX-REALSERVER-REPLICATION.md) | 10,000 connections; direct Tailscale path, RTT 87.8 ms; forced tail loss and controls | Median time to ServerHello with loss: **478.9 → 276.7 ms**, reported shift **−202.1 ms** | Every pre-registered primary check passed; no failures or exclusions |
| [Lab population test: tail-only events](docs/swarm/RESULTS-DEVBOX-POPULATION.md) | 2,015,104 measured handshakes overall; netns/netem, 20 and 100 ms RTT | Median excess per event: **465 → 44 ms** at 20 ms RTT; **409 → 207 ms** at 100 ms RTT | Pooled secondary test passed; conditional comparison |
| [Lab population test: all connections](docs/swarm/RESULTS-DEVBOX-POPULATION.md) | Same population, 2% and 5% burst loss; failures counted at the 20 s timeout | Mean excess effectively unchanged: **+0.5 ms**, upper 95% bound +2.3 ms | **Failed prediction: no population benefit demonstrated** |
| [Real-internet survey](docs/swarm/REALNET-MEASUREMENT.md) | Top 1,000 sites; 690 analysable; two controls and two forced-drop attempts per site | **96.8%** imposed the penalty; median **252 ms** | Establishes the per-event cost, not the natural loss rate |

The large per-event saving did not translate into a detectable population-mean gain.
Tail-only loss affected about **1-2%** of lab connections; other loss patterns dominated
the overall delay. The lab's tail-only classification also changes with ACK behaviour,
so that subset is a conditional comparison. The unconditional population test is the
measure of overall benefit. The Azure result covers one tunneled path and deliberate
loss, rather than a production deployment.

## What else was found

* **Client sentinel, preliminary:** a separate 6-byte ChangeCipherSpec segment can
  trigger faster recovery without a server change. Testing also exposed TLS 1.2
  incompatibility and a path artifact that lost the hello head in 41% of sentinel
  connections. [Prototype report](docs/swarm/prelim/PRELIM-SENTINEL.md).
* **Server-flight trailer, preliminary:** a separate 23-byte TLS record after the
  server flight reduced forced tail-loss excess from 246 to 29 ms at 20 ms RTT,
  and from 406 to 129 ms at 100 ms RTT. This was a small lab test.
  [Prototype report](docs/swarm/prelim/PRELIM-SRV-TRAILER.md).
* **PQ-sized server initial window, preliminary:** an ML-DSA-44 chain whose server flight is one segment over
  IW10 costs every handshake one extra round trip; setting the server route's `initcwnd` to the flight size removes it
  (-19.9 ms at 20 ms RTT, -100 ms at 100 ms RTT, 0 on chains that fit) and looks additive with the existing fixes. Lab only, no
  bottleneck queue. [Prototype report](docs/swarm/prelim/PRELIM-IW-FIT.md).
* **ML-KEM variant sizes:** no studied 768-class variant fits a one-segment hybrid
  hello in the project's byte model. The smallest target is 1,461 bytes, still
  13 bytes over the limit. [Study](docs/swarm/MLKEM-INTERNAL-VARIANTS.md) and
  [preliminary size emulation](docs/swarm/prelim/PRELIM-VARIANT-SIZES.md); the latter
  tests padded messages, with no variant cryptography implemented.
* **Research waves:** [candidate review](docs/swarm/WAVE1-IDEATION.md),
  [mechanism pilots](docs/swarm/PILOT-WAVE2.md) and
  [follow-up research](docs/swarm/WAVE3-RESEARCH.md) record how the interventions
  were selected and tested. Proposals are kept distinct from measured findings.

## How it works

A Rust core performs one instrumented TLS handshake per process. Python runs it
between Linux network namespaces, uses `netem` to control delay and loss, captures
packets, and stores timings and TCP counters in SQLite. Arms share network blocks
so comparisons see the same conditions.

```text
pqbench/
├── pqbench-core/       Rust handshake core using rustls and aws-lc-rs
├── pqbench/            Python orchestration, capture, storage and dashboard
├── bpf/                tc/eBPF ACK withholding and controlled packet drops
├── configs/sweeps/     Experiment grids and pre-registration headers
├── scripts/            Analysis, real-server drivers and internet measurements
├── tests/              Harness tests
├── fixtures/           Generated test certificates
├── data/               Published datasets and supporting artifacts
├── demo/               Exhibition chat demo
└── docs/               Results, research, pre-registrations and setup guides
```

The default `sweep.yaml` remains at the root. `sweep-attribution-smoke.yaml` and
`sweep-devbox-population.yaml` also stay there because archived measurement records
contain their original paths; the other root sweep configs are in `configs/sweeps/`.

## Quick start

Sweeps require **Linux with network namespaces and netem**, Python 3.11+, Rust,
and the system tools in the [setup guide](docs/SETUP-WSL.md). Run these commands
from the repository root as your normal user; namespace checks and sweeps request
`sudo` when needed.

```bash
make venv
make build-core
make certs
make check-env
make check-env-full
.venv/bin/python -m pqbench sweep --config configs/sweeps/sweep-smoke.yaml --dry-run
make smoke
```

The smoke sweep runs 30 trials and writes `smoke.db`, figures under `figures/smoke/`
and duration calibration. `ack_hold2` experiments additionally need `make bpf`
(with `clang` and `libbpf-dev`). Keep builds and test suites out of measurement runs.

On macOS, run measurements inside a **Lima Linux VM**, with the checkout on the
VM's own disk. See [macOS setup](docs/SETUP-MACOS.md) and the
[Mac migration guide](docs/MOVING-TO-MAC.md).

## The demo

[The exhibition chat demo](demo/README.md) lets visitors compare connection types and deliberately lose a packet to see the delay and fix.

## Methodology

Confirmatory plans were pre-registered before collection, with analysis scripts
frozen before the runs. Lab arms were interleaved within network blocks; the
real-server replication alternated arms by block. The population study passed its
single-worker versus parallel calibration gate, and its failed primary prediction
is reported alongside the per-event result.

Browse the [documentation index](docs/README.md) for all reports and setup guides.

**Adam Bell, St Mary's CBS.** Stripe Young Scientist & Technology Exhibition,
January 2027. Thanks to the maintainers of rustls, aws-lc-rs and the Linux networking
and eBPF tools used in this project.
