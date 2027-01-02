# Adding an optimisation to pqbench — the recipe

**What this is:** the operational procedure for designing, building, running and defending **your
own** intervention on top of this harness. It is written to be followed with the repository open in
one window and a terminal in the other. Every rule in it is backed by something that actually
happened in this project — a bug that produced a wrong answer, a pre-registration that turned out to
contain two errors, a null result that was an implementation mistake rather than a finding.

**Who it is for:** the author of the next intervention. That is the person whose work is the
project's *contribution*.

---

## 0. The framing, because it decides how you write everything else

This repository is two things, and they are not the same thing:

| Half | What it is | Status |
|---|---|---|
| **The baseline** — `docs/RESULTS-RUN-1.md`, `docs/RESULTS-CLIFF.md` | A measurement rig and two datasets (run #1 and the cliff MTU sweep; the third database is the worked example below) that establish, on the wire, what post-quantum key exchange and post-quantum certificates cost a TLS 1.3 handshake under loss, and **why** (the ClientHello is the one flight that cannot fast-retransmit, so every loss on it falls back to a timer). | **The foundation. The headline.** |
| **The `rto_low` arm** — `pqbench-core/src/rto.rs`, `configs/sweeps/sweep-arms.yaml`, `docs/RESULTS-ARMS.md` | One intervention, built end-to-end with an interleaved control and a pre-registration, to demonstrate that the rig **can** evaluate an intervention and produce a defensible number. | **A worked example. Scaffolding. Not the contribution.** |
| **Your intervention** | Yours. | **The contribution.** |

Two consequences for how you work:

1. **The existing arm is a template, not a rival.** Read it as "this is what a finished intervention
   looks like in this codebase" — the plumbing, the audit trail, the pre-registration, the kill
   switch, the way the failures were reported. Copy the shape. Do not feel obliged to beat its
   number; it exists to prove the instrument works.
2. **Do not delete it.** It is the evidence that the harness measures an intervention against a
   control correctly, which is exactly the claim your own result depends on. Every time you add an
   arm you are also re-testing that machinery, and `rto_low` is the known-good reference it is
   checked against.

Throughout this document the `rto_low` arm is **the worked example**. It appears at every step,
marked like this:

> **Worked example.** What the retransmission-timeout arm did at this step, with file and function
> names.

Read `docs/RESULTS-ARMS.md` §1.4, §1.8, §2 and §3 before you start. They are the three sections that
show what a checkable intervention looks like from the outside.

---

## 1. The experimental design rules

These four rules are what make a result survive a sceptical reader. Fix all four **before you write
any code**, because three of them change what the code has to do.

### 1.1 An interleaved control arm inside every cell — never a separate run

An arm is an axis of the grid, exactly like latency or certificate profile. Both arms run inside the
same profile block, shuffled together, so a machine that gets slower over two hours slows both arms
equally.

**What is wrong with the obvious alternative** (run the baseline, then change the code, then run
again): every difference between the two runs is confounded with everything that changed between
them — CPU thermal state, other processes, a kernel update, a rebuilt binary, a different netem
setup. The one thing you are trying to measure — a few milliseconds of recovery time — is exactly
the size of that drift. A between-run comparison cannot be rescued by statistics afterwards.

The harness already implements interleaving; you get it for free by adding your arm to the cross
product (§3, step 10) rather than running two sweeps:

```python
# pqbench/sweep.py — SweepPlanner.plan(): the arms are inside the per-profile block,
# and the block is shuffled as a whole.
block = [
    (profile, kex, cert, depth, arm)
    for kex in self._kex
    for cert in self._certs
    for depth in cfg.chain_depths
    for arm in cfg.recovery_arms
    for _ in range(cfg.repetitions)
]
rng.shuffle(block)
```

Three properties this buys you, all of them checkable in the finished database:

- each arm gets its **own repetitions and its own warm-ups**, because the arm is part of
  `TrialConfig.cell_key` (`pqbench/profiles.py`);
- the arms alternate throughout each block, so drift is shared;
- the `trials` `UNIQUE` key contains the arm, so the two arms cannot collide or be mistaken for
  repetitions of one another.

> **Worked example.** In `results-arms.db` the 200 executions of each (profile × certificate) cell,
> ordered by `started_at`, alternate between arms **102.6 times on average, minimum 87 in any cell**.
> Perfect random interleaving of 100 and 100 gives ~100.5; two segregated halves would give 2. Median
> per-execution wall clock came out at 541.47 ms (`base`) against 539.63 ms (`rto_low`) — the two arms
> saw the same machine. `docs/RESULTS-ARMS.md` §1.5 has the query.

**The control arm must be the unmodified code path, byte for byte.** Not "the intervention with the
parameter set to a no-op value" — the actual old path. In `rto.rs` the control performs **no**
`setsockopt` at all; it issues one read-only `getsockopt` so the row can record the floor it ran
with, and nothing else. In `handshake/client.rs` the control still calls
`TcpStream::connect_timeout`, which is literally the code that ran before the arms existed:

```rust
let tcp = if self.config.recovery_arm == RecoveryArm::Base {
    match TcpStream::connect_timeout(&self.connect, remaining_budget(t0, timeout)) { … }
} else {
    match rto::connect_with_floor(&self.connect, remaining_budget(t0, timeout), self.config.rto_min_us) { … }
};
```

Write your intervention the same way: a branch on the arm, with the control side untouched. If your
change is structural enough that the control path has to be rewritten too, you have lost the ability
to say "the difference is the intervention", and you should restructure so that the control is the
old code.

### 1.2 Pre-register success and failure criteria before you run — and expect to be wrong

Write down, in a file, committed, before the sweep starts:

1. the **mechanism** — what you believe changes, at which layer, in which packet or timer;
2. the **success criteria** — the specific quantities, the direction, and roughly the size that would
   count as the intervention working;
3. the **failure criteria** — quantities that, if they move, mean you are measuring something other
   than what you think. These matter more than the success criteria.
4. the **kill switch** (§1.3);
5. what you will do **if it is a null**.

Put it in the header of your sweep YAML (that header is copied verbatim into
`runs.sweep_config_json`, so it lands inside the database with the data) and cross-reference it from
the writeup. `configs/sweeps/sweep-arms.yaml` is the model: every value in it is justified in a comment above it,
including the ones that were *cut* and why.

**The reason to write them down is not discipline, it is that you will get some of them wrong, and
you need to be able to notice.**

> **Worked example — the cautionary tale. The `rto_low` pre-registration contained two errors, and
> both were only findable because it had been written down.** (`docs/RESULTS-ARMS.md` §3.5, §3.6, §7.)
>
> **Error 1: where the floor binds.** The pre-registration modelled `rto_min` as competing with the
> round-trip term, so it predicted "no difference at 100/200 ms RTT" and asserted in
> `configs/sweeps/sweep-arms.yaml` that the floor "binds at EVERY RTT in the grid". Both cannot be true, and the
> data says the first is right about the retransmission timeout and the second is right about the
> outcome. Measured `tcpi_rto_us` at the end of the handshake, zero variance over 180 clean trials
> per cell:
>
> | Configured RTT | `base` | `rto_low` |
> |---|---|---|
> | 0 ms | 204,000 µs | 12,000 µs |
> | 20 ms | 224,000 µs | 64,000 µs |
> | 50 ms | 252,000 µs | 152,000 µs |
> | 100 ms | 304,000 µs | **304,000 µs** |
> | 200 ms | 604,000 µs | **604,000 µs** |
>
> The floor does **not** bind above 100 ms, and the crossover is *exactly* 100 ms, because Linux sets
> `rttvar = max(mdev, rto_min)` with `mdev = 2·RTT` on the first sample: `2 × 100 ms = 200 ms` is the
> kernel floor. Yet the 200 ms cell showed a −42.4 % improvement with a CI excluding zero — which
> **triggered the pre-registered failure criterion**. The explanation (the floor enters the tail-loss
> probe timeout *additively* rather than through a maximum, and its delta there is smallest at exactly
> 100 ms) is post-hoc, and `RESULTS-ARMS.md` says so in those words.
>
> **Error 2: an instrument that does not measure what its name suggests.** Success criterion 3 was
> written against `tcpi_total_rto`. On this kernel that counter is dominated by the SYN phase, so the
> criterion **fails as written** even though the mechanism passes on other instruments.
>
> Two of six criteria went against the pre-registration. Neither went in the direction of "it does not
> work". Both were errors in the *pre-registration*, not in the result — and the only reason they are
> known to be errors rather than quietly-adjusted expectations is that the original text existed to
> be scored against.

The practical rule: **a pre-registration you scored honestly and half-failed is stronger evidence
than a prediction that matched perfectly.** Write the criteria sharp enough that they can fail, then
publish the scorecard including the failures, with the post-hoc explanations clearly labelled
post-hoc.

### 1.3 A kill switch that can falsify the intervention

A kill switch is a cell where the intervention **must** do nothing, with a baseline of exactly zero,
so that any non-zero reading is harm and needs no statistics at all.

Design requirements:

- **The baseline must be a known zero, not a small number.** Run 1 measured zero retransmissions in
  2,160 trials at 0 % loss. That zero is what makes the 0 %-loss cells usable as a kill switch: one
  event is a signal, not noise.
- **Every arm keeps its own kill-switch cells**, at every level of the axis the mechanism depends on.
- **Budget for it.** In `configs/sweeps/sweep-arms.yaml`, 5 of 25 network profiles are 0 % loss — one fifth of a
  10,000-trial grid spent on cells that can only ever falsify.
- **Read it first.** A failed kill switch invalidates everything else, so it is the first section of
  the results document, before any efficacy number.

> **Worked example.** The `rto_low` kill switch asked: does an 8 ms retransmission floor manufacture
> spurious retransmissions on a clean link? Over **900 measured trials per arm** across 20 zero-loss
> cells, both arms read zero on every one of `tcpi_dsack_dups`, `tcpi_total_rto`, `tcpi_total_retrans`,
> `tcpi_total_rto_time_ms`, pcap-derived `retransmit_count`, `netem_drops_*`, `dup_ack_count` and
> `out_of_order_count`. Verdict: passed. The honest extension is reported too — in the *lossy* cells,
> `tcpi_dsack_dups` fires 3 times in `base`'s 3,600 trials and 4 times in `rto_low`'s, which is one
> event, not a signal, and is printed rather than omitted (`docs/RESULTS-ARMS.md` §2).

If you cannot think of a cell where your intervention must do nothing, you do not yet understand its
mechanism well enough to measure it.

### 1.4 Hold constant everything you are not testing — and spend the freed budget on the arm

Every axis you keep costs you resolution on the axis you care about. Cut deliberately, and say why in
the config header.

> **Worked example.** `configs/sweeps/sweep-arms.yaml` fixed the key exchange to `hybrid` alone (what browsers ship),
> which freed two thirds of the trial budget and paid for the second arm — while keeping the full
> 5 × 5 RTT × loss grid, both certificate profiles and 100 repetitions per cell, so per-cell power is
> *identical* to run 1 and the two runs are directly comparable. `jitter_ms: [0]` because jitter
> inflates `rttvar`, which is the exact term the floor clamps — keeping jitter would have confounded
> the comparison with the mechanism. `bandwidth_mbit: null` because bandwidth is the alternative
> hypothesis being ruled out, so it must stay unconstrained.

The cliff experiment is the counter-example worth studying: it held the **certificate** constant so
that the key exchange was the only variable, which is the entire reason its result is attributable
(`docs/RESULTS-CLIFF.md`). One held-constant axis bought the headline.

### 1.5 The pre-registration block to copy

Put this at the top of your sweep YAML, filled in, before you run:

```yaml
# THE CLAIM UNDER TEST: <one sentence: what changes, where, and why that should matter>
# MECHANISM: <the specific timer / packet / flight / byte count you believe you are changing>
# ARMS: <control> (unchanged code path) and <treatment>; interleaved inside every profile block.
#
# SUCCESS (pre-registered, before any data):
#   S1 <metric, direction, rough size, in which cells>
#   S2 <...>
# FAILURE (pre-registered; these matter more):
#   F1 <a quantity that must NOT move, and what it would mean if it did>
#   F2 <a cell where the effect must be absent, and what a difference there would mean>
# KILL SWITCH:
#   <the cell with a known-zero baseline, the counters read there, and what non-zero means>
# IF NULL: <what a null would establish, and how it will be reported>
# WHAT IS CUT, AND WHY: <every axis fixed, with its justification>
```

---

## 2. Where an intervention can attach

Five attachment points exist today. For each: what it can change, what it cannot, and what it costs
you.

### 2.1 The `Transport` trait — `pqbench-core/src/transport.rs`

```rust
pub trait Transport: Send + Sync {
    fn name(&self) -> &'static str;                                    // → TrialResult.transport
    fn wrap(&self, stream: CountingStream<TcpStream>) -> Result<Box<dyn ReadWrite>, PqbenchError>;
}
```

The layering is fixed on both roles:

```
rustls Connection  <->  Box<dyn ReadWrite> returned by Transport::wrap
                   <->  CountingStream<TcpStream>   (wire-level byte counters)
                   <->  TcpStream
```

**Can change:** anything about the bytes between rustls and the wire — framing, forward error
correction, padding, coalescing, an application-level retransmission scheme, duplicating the first
flight. Because `CountingStream` sits *below* the transport, `bytes_*` always mean bytes on the TCP
stream, so the wire counters measure your overhead automatically and for free.

**Cannot change:** anything inside TLS (rustls sees an opaque `Read + Write`), anything about TCP
itself, and it must not perform network I/O in `wrap` — `wrap` is called on the already-connected
socket and is expected to be pure.

**Cost:** cheapest attach point in the codebase. `TcpTransport::wrap` is the identity, so a new
transport needs no changes to the handshakers, the CLI, or the JSON schema — only
`TrialResult.transport` changes value. This is the extension point the design document reserved for
the FEC layer (DESIGN §3.2), and it is where an intervention on the *bytes* belongs.

### 2.2 Socket options, before `connect` or before `accept` — and the trap

**Can change:** anything expressible as a socket option on either peer: timers, buffer sizes,
congestion-control choice via `TCP_CONGESTION`, `TCP_NODELAY`, `TCP_NOTSENT_LOWAT`, `TCP_QUICKACK`,
pacing. Per-socket, so it does not perturb the rest of the machine — unlike a sysctl.

**Cannot change:** anything the kernel refuses per-socket, anything about the peer's stack that is
not negotiated, and — critically — **anything whose state was already established before the option
was set**.

> **THE TRAP, and it is the single most likely way to silently produce a null result.**
>
> Linux does not floor the RTO. It floors the RTT **variance** term:
>
> ```
> first RTT sample m:   srtt   = m << 3          (so srtt/8 = m)
>                       mdev   = m << 1
>                       rttvar = max(mdev, tcp_rto_min_us(sk))
> later windows:        mdev_max resets to tcp_rto_min_us(sk) each window;
>                       rttvar decays toward it by a quarter per RTT window
> RTO                 = srtt/8 + rttvar          (rounded up to a jiffy; 4 ms at CONFIG_HZ=250)
> ```
>
> **A connection's first RTT sample is the SYN/SYN-ACK exchange** — which has already happened by the
> time `connect()` returns or `accept()` hands you a socket. Set the floor there and `rttvar` stays
> pinned at the *old* floor; a handshake is far too short for the quarter-per-window decay to work it
> down. Measured on this machine over loopback, floor moved 200,000 → 8,000 µs **after** `accept`:
>
> | Round trip | 1 | 2 | 3 | 4 | 5 | 6 |
> |---|---|---|---|---|---|---|
> | `tcpi_rto` (µs) | 204,000 | 156,000 | 120,000 | 92,000 | 72,000 | 56,000 |
>
> It never reaches 8,000. **A naive implementation would have measured "the intervention does nothing",
> and that null would have looked perfectly well supported.**
>
> **The working implementation** (`pqbench-core/src/rto.rs`, and this is the part of the worked example
> that is more than a settings change):
>
> - server: `rto::apply()` on the **listening** socket, *before* `accept` — accepted sockets inherit
>   the option (`handshake/server.rs`, immediately after `TcpListener::bind`);
> - client: `rto::connect_with_floor()` creates the socket with `libc::socket`, sets the option,
>   *then* connects (`handshake/client.rs`);
> - both: `rto::confirm()` on the accepted / connected socket reads the value back, and installs it as
>   a fallback if it is not there — setting `late_set = true` to record that this trial's SYN sample
>   ran under the old value;
> - `rto::restore()` puts the kernel default back before close, after `tcp_info` is read.
>
> Verified: 204 ms → 12 ms effective RTO on both peers, `late_set = 0` on all 5,000 `rto_low`
> executions.

Generalise the trap: **ask which of the state your option influences was established before the
option was set.** Congestion control chosen after the connection is up does not rewrite the initial
window. A buffer size set after the SYN does not change the advertised window in it. Whenever the
answer is "some of it", your attach point is too late, and the fix is to create the socket yourself
(client) or set it on the listener (server).

Range-check the value at config load, not three hours into a sweep: `TCP_RTO_MIN_US` is refused below
two jiffies (≤ 4,000 µs is `EINVAL` at `CONFIG_HZ=250`; 4,001..8,000 all read back as 8,000) and above
`net.ipv4.tcp_rto_min_us` = 200,000 µs — the option can only ever *lower* the floor. That range lives
in `RTO_MIN_US_RANGE` (`pqbench/profiles.py`) and in the clap `value_parser` range in `main.rs`, and
is checked a third time in `SweepConfig.__post_init__`.

### 2.3 The TLS configuration — `pqbench-core/src/config.rs`

`build_client_config()` and `build_server_config()` are where the two rustls configs are built. Today
they pin TLS 1.3 only, exactly one key share, resumption disabled, early data disabled,
`send_tls13_tickets = 0`, `send_half_rtt_data = false`, SNI enabled.

**Can change:** the key-exchange groups offered and their order, record-size and fragmentation
behaviour, certificate compression, resumption / PSK / 0-RTT (each of which would be a substantial
intervention in its own right), client authentication, ALPN, a custom certificate verifier, and
anything that changes the size or the number of the handshake flights.

**Cannot change:** anything below TLS (that is §2.2 and §2.5), and nothing here can make the
ClientHello fast-retransmittable — that is a property of TCP, not of TLS, and it is the mechanism the
baseline identified.

**Cost:** moderate. Changing flight sizes changes the segment counts that half the analysis pools on,
so you must re-check the `client_hello_bytes` / `server_flight_bytes` / `data_packet_count_c2s`
columns and, if your change moves a flight across an MSS boundary, expect the cliff result to
interact with your arm. Say so in the pre-registration.

### 2.4 The certificate chain — `pqbench-core/src/certs.rs`, `fixtures/certs/`

Profiles are `ecdsa_p256` and `mldsa44`; depths 1–3 are generated (`DEFAULT_DEPTHS`, `MAX_DEPTH`),
and only depth 1 has ever been swept.

**Can change:** signature algorithm, chain depth, and therefore the size and packet count of the
server flight — which is the axis with the largest measured effect in the whole project (ECDSA 7.87 %
vs ML-DSA-44 11.11 % retransmitting, +3.24 pp, z = 5.75, in run 1). Adding a profile means adding a
`CertProfile` variant plus its `rcgen` algorithm and an availability probe, and regenerating the
fixtures (`make certs`).

**Cannot change:** anything about recovery. A bigger or smaller chain changes *how often* a loss
happens, never what a loss costs. The arms result makes this explicit: the certificate incidence gap
is present at full strength in **both** arms, because no timer can change how many packets a link
drops.

**Cost:** cheap to add a profile, expensive to sweep — depth multiplies the grid, and depths 2 and 3
have never been run, so there is no baseline to compare against.

### 2.5 The network profile — `pqbench/profiles.py`, `pqbench/netns.py`

The emulated path: `latencies_ms`, `jitter_ms`, `losses_pct` (per direction, independent),
`mtu`/`mtus`, `bandwidth_mbit`.

**Can change:** the conditions the handshake is measured under, and therefore which mechanism is
exposed. The cliff experiment is a pure network-profile intervention: sweep the MTU and the
post-quantum ClientHello crosses an MSS boundary, with nothing in the TLS or TCP code changed at all.

**Cannot change:** anything about either peer's behaviour. And note what is *load-bearing* in the
netem setup and must not be disturbed: the segmentation guard (`one_segment_per_skb/v1`) pins
`net.ipv4.tcp_min_tso_segs = 1` in both namespaces and `gso_max_segs = 1` on both veth ends so that
netem drops exactly one segment per drop. Without it netem drops ~1.625 segments per drop and every
loss-related number is wrong (§7).

**Cost:** each new profile is its own block, with its own netem setup, its own pre-block RTT
verification and its own loss probe — roughly a fixed overhead per block plus the trials. A new
`mtus` value multiplies the block count.

### 2.6 Summary table

| Attach point | File | Changes | Cannot change | Instrumentation you get free |
|---|---|---|---|---|
| `Transport` | `pqbench-core/src/transport.rs` | bytes between rustls and TCP | TLS internals, TCP behaviour | wire byte counters below the transport, `TrialResult.transport` |
| Socket options | `rto.rs` pattern; `handshake/{client,server}.rs` | per-socket TCP behaviour | state fixed before the option was set | `tcp_info` counters at end of handshake |
| TLS config | `pqbench-core/src/config.rs` | flights, sizes, groups, resumption | anything below TLS | `client_hello_bytes`, `server_flight_bytes`, negotiated group |
| Certificate chain | `pqbench-core/src/certs.rs` | server flight size / packet count | loss *cost* (only incidence) | `peer_cert_chain_bytes`, `cert_chain_len` |
| Network profile | `pqbench/profiles.py`, `netns.py` | the path under test | peer behaviour | `profile_verifications`, netem drop counters per trial |

---

## 3. The plumbing, step by step

Fifteen steps. Each is marked **[M]** mandatory or **[O]** optional. Files and functions are named;
the `rto_low` arm is the reference implementation for all of them.

### Rust core

**Step 1 [M] — a module for the intervention.** New file `pqbench-core/src/<name>.rs`, declared with
`mod <name>;` in `main.rs`. It holds:

- the arm enum, deriving `clap::ValueEnum`, `serde::Serialize/Deserialize` with
  `#[serde(rename_all = "snake_case")]`, `Default` with the **control** variant marked `#[default]`,
  plus `Copy`, `Eq`, `Hash` and an `as_str()` that returns the canonical name used in JSON, the CLI
  and the database. Spell multi-word variants with an underscore (`rto_low`, matching the `pq_only`
  precedent);
- an `…Info` struct recording **what actually happened** (§4), with a `failed()` predicate;
- the apply / confirm / restore functions, each of which must be infallible in the "cannot read"
  direction (return `None`, never panic a trial).

> **Worked example.** `rto.rs`: `RecoveryArm {Base, RtoLow}`, `RecoveryInfo {arm, requested_us,
> default_us, applied_us, restored_us, late_set, error}`, `read_rto_min_us`, `set_rto_min_us`,
> `apply`, `confirm`, `restore`, `connect_with_floor`, and `DEFAULT_RTO_MIN_US = 8_000` with the
> four-bullet justification of that number in its doc comment.

**Step 2 [M] — CLI flags on both subcommands.** In `pqbench-core/src/main.rs`, add the flag to
**both** `ServerArgs` and `ClientArgs` — the two peers must always run the same arm, because one side
alone measures neither arm — and wire them into `HandshakeConfig` at both construction sites
(`Cmd::Client` and `Cmd::Server`, around lines 188 and 208).

```rust
#[arg(long, value_enum, default_value_t = RecoveryArm::Base)]
recovery_arm: RecoveryArm,
#[arg(long, default_value_t = DEFAULT_RTO_MIN_US, value_parser = clap::value_parser!(u32).range(1..=200_000))]
rto_min_us: u32,
```

The default **must** be the control, so every existing invocation keeps its exact meaning. Use a
`value_parser` range for any numeric parameter the kernel or TLS could refuse. Update the CLI test
`cli_recovery_arm_plumbing` in `main.rs` — it asserts the flag parses, rejects bad spellings
(`rto-low`, `low`, `""`) and out-of-range values, and lands on `HandshakeConfig`.

**Step 3 [M] — `HandshakeConfig`.** Add the fields in `pqbench-core/src/config.rs`. Both handshakers
read the arm from here, never from the CLI structs.

**Step 4 [M] — apply it at the right moment, with the control path untouched.** In
`handshake/client.rs` and `handshake/server.rs`, branch on the arm. The control branch must be the
pre-existing code, unmodified (§1.1). Get the attach point right per §2.2 — before `connect` on the
client, before `accept` on the server, if any state you influence is established by the SYN exchange.

**Step 5 [M] — fail the trial if the intervention did not take effect.** A treatment row that
silently ran as the control poisons the comparison far worse than a missing row does. Both
handshakers have an `arm_failure()` that turns a refused option into `PqbenchError::Config` — exit 2,
`error_kind = 'config'` — and the sweep aborts with
`SweepAborted("CONFIG_FAILURES: …")` once `max_consecutive_config_failures` of them arrive in a row
(`SweepExecutor`, `pqbench/sweep.py`).

```rust
fn arm_failure(&self, result: &TrialResult) -> Option<PqbenchError> {
    if !result.recovery.failed() { return None; }
    …
    Some(PqbenchError::Config(format!("recovery arm {}: {message}", self.config.recovery_arm.as_str())))
}
```

**Step 6 [M] — record it in the JSON result.** In `pqbench-core/src/result.rs`: add the field to
`TrialResult`, fill a control-arm default in `TrialResult::empty()` (a trial that never reached a
socket is still a control trial, and the dataset must say so rather than leave the arm unknown), bump
`SCHEMA_VERSION` (currently **3**; the history is documented in its doc comment — keep that habit),
and extend `EXPECTED_KEYS` in the module test, which asserts the exact key *count* as well as the
presence of every key.

**Step 7 [O] — restore before close.** Only if your change could leak into something measured after
the handshake. `rto::restore()` runs after `tcp_info` is read, so `tcpi_rto_us` is the value the
handshake actually ran with, and the restored value is recorded too.

### Python layer

**Step 8 [M] — mirror the enum.** `pqbench/profiles.py`: a `StrEnum` with **the same spellings** as
the Rust `ValueEnum`, a `…_DESCRIPTIONS` map (used in sweep output and figure legends), and any range
or default constant mirrored from Rust with a comment saying which Rust constant it mirrors. Then add
the field to `TrialConfig` with the control as default, coerce it in `__post_init__`, and **add it to
`cell_key`** — that is what gives each arm its own repetition indices and warm-ups, and what keeps
the `trials` `UNIQUE` constraint from colliding between arms.

**Step 9 [M] — hand the flag to both processes.** `pqbench/runner.py`: `server_argv()` and
`client_argv()`. Both, always, with the same value. Then extend the `TrialResult` parse with
properties that expose the **read-back** values (`recovery_arm`, `rto_min_us`, `recovery_error`) —
note that `rto_min_us` deliberately returns `applied_us`, not `requested_us`, because the kernel
rounds. Test: `tests/test_runner.py::test_argv_builders_pass_the_recovery_arm_to_both_processes`.

**Step 10 [M] — the sweep config and the planner.** In `pqbench/sweep.py`:

1. add the YAML key to `_YAML_KEYS` (unknown keys are a hard error, so this is required);
2. add the field to `SweepConfig` with a **control-only default**, so every existing config keeps its
   meaning;
3. validate in `__post_init__` — reject duplicates, and range-check any parameter the kernel would
   refuse, with an error message that says *why*: "catch it at config load, not three hours into the
   sweep";
4. include it in `to_json()`, which lands in `runs.sweep_config_json` — that is how the finished
   database proves what was configured;
5. add the axis to `SweepPlanner.cells()` **and** to the per-profile block in `plan()`, inside the
   block, before the shuffle (§1.1);
6. `estimate_duration()` is arm-agnostic: it assumes control-arm timings for every arm. If your
   treatment is faster, the dry-run estimate is an **upper** bound; if it is slower, the estimate is
   optimistic and you should say so in the config header.

**Step 11 [M] — storage, and a schema version bump.** Three files must agree, and `check_schema()`
compares them to `PRAGMA table_info` on open:

- `pqbench/storage/schema.sql`: the new columns, with a comment saying what each one *proves*; add
  the arm column to the `trials` `UNIQUE (…)` key and to `idx_trials_condition`;
- `pqbench/storage/models.py`: the same fields on the `Trial` dataclass, same names;
- `pqbench/storage/repository.py`: bump `SCHEMA_VERSION` (currently **7**), and add every new
  *numeric* column to `METRIC_COLUMNS` — that frozenset is the whitelist `fetch_metric_rows()` may
  select from, and `tests/test_storage.py` checks it against `PRAGMA table_info(trials)`.

**A migration exists only for additive bumps (plus a widened CHECK).** If your bump changes a key
(as v3 did), it means a **new database file**: `check_schema()` refuses a file whose `PRAGMA
user_version` is neither 0 nor the current version, naming both. If it only *appends* nullable
`trials` columns (as v4 did, DESIGN §13.38), register a `Migration` in `repository.MIGRATIONS` (one
`ALTER TABLE … ADD COLUMN` per column, declarations identical to `schema.sql`, columns appended at
the end of the table): the old file then stays readable with the new columns as NULL, refuses
writes, and is upgraded only by an explicit `pqbench migrate-db --db PATH`. A new arm widens the
`recovery_arm` CHECK, which SQLite cannot alter: give the step a `check_rewrite=(old, new)` (as v5
did for the `tlp_floor_*` arms, DESIGN §13.39, v6 for `ack_hold`/`delack_srv`, §13.40, and v7 for the
`tail_guard*` arms, §13.42) and `migrate()` rebuilds `trials` from its live
definition with that text substituted, ids and packets preserved, in the same transaction. If your
intervention should compose with an existing one, add a combined arm the way §13.42 did
(`tail_guard_<arm>`: one enum value, decomposed by predicates such as `without_tail_guard`) rather
than a second arm column. Write
this in your config header the way `configs/sweeps/sweep-arms.yaml` does ("A NEW DATABASE IS REQUIRED… Use
`--db results-arms.db`"), and leave the old databases frozen as baselines.

**Step 12 [M] — map the JSON to the row.** `build_trial()` in `pqbench/sweep.py` is a pure
`TrialOutcome → Trial` mapping with one entry per column. Record **both peers separately**
(`client_*`, `server_*`) wherever both have a value; use a fold only where a single answer is what
you want, and make the fold's semantics explicit in a helper with a docstring — `_first_recovery_error()`
(first error, tagged with the role) and `_recovery_late_set()` (`any`, `None` when neither peer ran)
are the two patterns.

**Step 13 [O] — analysis.** Only needed if you want figures and CLI support rather than SQL:

- `pqbench/storage/repository.py`: a `fetch_*_rows()` method that splits by your axis (see
  `fetch_arm_rows`, which returns `(recovery_arm, latency_ms, loss_pct, cert_profile, {metric: value})`);
- `pqbench/analysis/queries.py`: a metrics tuple (`ARM_METRICS`), an incidence map
  (`ARM_INCIDENCE_COLUMNS`), a key dataclass (`ArmKey`, with the control sorting first and a
  `paired_with()` for the matched cell), and a query class (`ArmQueries.{rows,arms,samples,table,
  incidence,applied_floors_us}`). `ArmQueries.available` degrades to empty results on an old database
  instead of raising;
- `pqbench/analysis/plots.py`: a figure method (`recovery_arm_comparison`), deliberately **not** part
  of `render_all()`, exposed as `pqbench analyse --arms`.

**Step 14 [O] — a sweep YAML.** Copy `configs/sweeps/sweep-arms.yaml`, including its habit of justifying every value
in a comment above it, and put the §1.5 pre-registration block at the top.

**Step 15 [M] — tests and gates.** Nothing lands until:

```bash
cd /home/heliosfr/pqbench && .venv/bin/pytest
export PATH="$HOME/.cargo/bin:$PATH"
cd /home/heliosfr/pqbench/pqbench-core && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```

The baseline to preserve is **878 Python tests and 58 Rust tests passing, clippy and fmt clean**. The
existing arm tests are the templates to copy: `tests/test_sweep.py:1460–1600`
(config default is control-only, duplicate arms rejected, unsettable floor rejected, YAML accepted,
planner cross product includes and interleaves the arms, `build_trial` records the read-back value,
columns are NULL when no process reported), `tests/test_runner.py:181`, and
`tests/test_analysis.py:1263–1367`.

---

## 4. Instrument the mechanism, not just the outcome

An outcome number tells you *that* something changed. A mechanism instrument tells you *why*, and it
is what separates a measurement from a coincidence. The rule:

> **For every trial, store enough to answer "did the intervention actually do the thing?" without
> reference to the outcome.**

Four kinds of per-trial evidence, all of them present in the worked example:

**1. The value read back off the object you changed — not the value you asked for.**
`client_rto_min_us` / `server_rto_min_us` are `getsockopt(TCP_RTO_MIN_US)` on the socket the handshake
actually ran on. The kernel rounds to jiffies, so requested and applied genuinely differ. This turns
"the treatment arm had an 8 ms floor" from an assertion into a query:

```sql
-- must be exactly one value per arm; more than one means the run is not what its config claims
SELECT recovery_arm, client_rto_min_us, server_rto_min_us, COUNT(*)
FROM trials WHERE run_id = 1 GROUP BY 1,2,3;
```

> Result in `results-arms.db`: 200,000 µs on all 5,000 `base` executions, 8,000 µs on all 5,000
> `rto_low`, both peers, warm-ups included. `ArmQueries.applied_floors_us()` is the same check in
> Python.

**2. A flag for every fallback path that could silently degrade the treatment into the control.**
`recovery_late_set` is 1 if either peer had to install the floor *after* the SYN exchange — i.e. the
trial is a partial treatment. It must be 0 on every treatment trial of a clean run, and it was.
Without that flag, the trap in §2.2 is invisible in the data.

**3. An error column that should always be NULL, so that its NULL-ness is evidence.**
`recovery_error` carries the first `setsockopt`/`getsockopt` failure, role-tagged. Since a failed
option fails the whole trial (step 5), a stored non-NULL would be a contradiction — and that is the
point: one query proves no trial ran degraded.

**4. The *effective* quantity your mechanism is supposed to move, measured at the end of the
handshake.** `client_tcpi_rto_us` / `server_tcpi_rto_us` are the retransmission timeout each socket
actually carried. This is the column that distinguishes "I set a socket option" from "TCP behaved
differently": it reads 204,000 µs on `base` and 12,000 µs on `rto_low` at 0 ms RTT with **zero
variance** over 180 clean trials per cell — and, decisively, **identical values in both arms at 100
and 200 ms**, which is how the pre-registration's error in §1.2 was found. An outcome-only experiment
would have reported the 200 ms improvement without ever discovering that the timeout it was
attributed to had not changed.

Alongside those, separate **mechanism counters** from **outcome counters** and store both:

| Kind | Columns | What it answers |
|---|---|---|
| mechanism | `client_/server_tcpi_total_rto`, `…_total_rto_time_ms` | did timeouts fire, and how long was spent in them |
| outcome | `client_/server_tcpi_total_retrans`, pcap `retransmit_count` | did anything retransmit, by any means |
| safety | `client_/server_tcpi_dsack_dups` | were retransmissions **spurious** (peer D-SACKed them) |
| wire cross-check | `retransmit_count`, `dup_ack_count`, `data_packet_count_c2s`, `syn_mss` | does the packet capture agree with the kernel |

Keep `pcap: true` while you are establishing an arm even if your analysis reads only kernel counters:
it keeps the emulation guards armed (`MTU_OVERSIZE`, `MSS_MISMATCH`, `IP_FRAGMENTS`, `HRR`,
`KEX_MISMATCH`) and keeps a wire-derived retransmission count next to the kernel's, which is what lets
a writeup cross-check the two. Cost is ~30 KB/trial.

A warning from the worked example: **a counter's name is not its semantics.** `tcpi_total_rto` sounds
like "retransmission timeouts during the handshake"; on this kernel it is dominated by the SYN phase,
which is why pre-registered success criterion 3 fails as written. Before you build a criterion on a
counter, verify on a handful of trials that it moves when you expect it to and stays put when you
expect it to.

---

## 5. Sizing a sweep

### Measured throughput on this machine

| Run | Trials | Wall clock | Per trial |
|---|---|---|---|
| run 1 (full grid, pcap on) | 15,000 | 3 h 02 m 35 s (10,955 s) | 0.730 s |
| cliff (MTU sweep) | 4,500 | ~57 min | ~0.76 s |
| arms (two arms, pcap on) | 10,000 | ~2 h 01 m | ~0.73 s |

**Rule of thumb: ~82 trials per minute, ~0.73 s per trial, with pcap enabled.** Per-profile overheads
sit on top: netem setup, a pre-block ping verification, and a 1,000-ping loss probe (~5 s + RTT) on
every profile with loss > 0. Grid size is

```
profiles(latency × jitter × loss × mtu) × kex × certs × depths × ARMS × repetitions
```

and the measured count per cell is `repetitions − warmup`.

### What sample size resolves what effect

**For a rate** (a binomial proportion such as "did anything retransmit"), the 95 % half-width on the
*difference* between two arms is

```
half-width ≈ 1.96 · sqrt(2 · p(1−p) / n)
```

At the harness's typical `p ≈ 9 %` base rate and `n = 3,600` measured lossy trials per arm this is
**±1.35 pp** — the number quoted throughout the results documents as "the resolution of the harness".
Consequences to plan around:

- an effect of **+0.5 to +1.0 pp is not resolvable** at 15,000 trials. Run 1's key-exchange contrast
  (+0.56 pp and +0.67 pp) sits below the resolution, which is exactly why it is written up as **NOT
  RESOLVED, not "no effect"**;
- detecting **+1.0 pp at 80 % power** near a 9 % baseline needs roughly **13,000 trials per arm** —
  a grid ~3.6× run 1, about **11 hours** on this machine;
- so if your predicted effect is ~1 pp, do not buy it with trials. Buy it with **design**: raise the
  event rate (more loss), raise the exposure (deeper chains, larger flights), or pick a metric with
  more events per trial than "did anything retransmit".

**For a latency effect**, the arms run resolved a **10.60 ms difference in mean excess with a
bootstrap 95 % CI of [5.20, 16.00] ms** on 3,600 measured lossy trials per arm — a half-width about
half the effect. Treat "≈3,600 lossy trials per arm resolves ≈10 ms of mean excess, marginally" as
the anchor, and note that two of its five per-latency cells still had intervals spanning zero. If
your effect is smaller than ~10 ms in the mean, size up or change the metric.

**Per-cell percentiles at n = 90 are not evidence. Pool.** A p95 of 90 samples is determined by the
largest ~4.5 observations; at a ~9 % retransmission rate a cell holds roughly 9 retransmitting trials
(about 2 at the 0.5 % loss rung), so the p95 is set by about four order statistics, one or two of
which are the only retransmissions in the cell. `docs/RESULTS-RUN-1.md` §4.1 states the consequence
as a policy: **no per-cell 95th percentile appears as evidence anywhere in these documents.** The
retransmission rate is the sound per-cell estimator — it is a binomial proportion, it pools cleanly
because the grid is exactly balanced, and its uncertainty is analytic.

**Budget a fifth of the grid to cells that can only falsify** (§1.3). In the arms grid, 5 of 25
profiles are 0 % loss: 900 measured trials per arm whose only job is to detect harm.

### The dry-run command — always, before every real sweep

No root needed; it prints the plan size, the first trials and the duration estimate:

```bash
cd /home/heliosfr/pqbench
.venv/bin/python -m pqbench sweep --config configs/sweeps/sweep-<yours>.yaml --db <new>.db --dry-run
# or:
make sweep-dry-run CONFIG=configs/sweeps/sweep-<yours>.yaml DB=<new>.db
```

It prints the cross product as `N profiles x K kex x C certs x D depths x A arms x R repetitions`,
the arm list and the parameter (`recovery arms: base, rto_low (rto_low floor: --rto-min-us 8000)`).
Check three things in its output before committing hours: the **cell count** is what you intended,
the **arm list** contains your control *and* your treatment, and the **estimate** fits the time you
have. Remember the estimate is arm-agnostic (step 10.6).

---

## 6. Analysis patterns that hold up

### 6.1 Pool on the mechanism's state, not on a proxy variable

This is the single most valuable analysis lesson in the project.

> **Worked example — the cliff run.** The grid was laid out on **MTU** (1500/1450/1400/1360/1280),
> because MTU is the knob. But the mechanism is not MTU: it is **whether the ClientHello splits into
> two segments**, and the crossing point differs per key exchange (hybrid below MTU 1456, pure ML-KEM
> below 1424, classical never). Pooling on MTU mixes split and unsplit cells inside every MTU bucket
> and dilutes the contrast toward nothing. Pooling on the **measured segment count** instead:
>
> | Stratum | Cells | n | Retransmitting | Rate |
> |---|---|---|---|---|
> | One segment | Osprey@1500, Falcon@1500, Falcon@1450 | 600 | 51 | **8.500 %** |
> | Two segments | Osprey@1450/1400/1360/1280, Falcon@1400/1360/1280 | 1,400 | 167 | **11.929 %** |
>
> Δ = **+3.43 pp**, 95 % CI **±2.80**, z = **2.40**. That regrouping is what made the result
> significant, and it is legitimate because the split state is **measured per trial on the wire**
> (`client_hello_bytes` against `client_tcpi_snd_mss` / `syn_mss`, confirmed by
> `data_packet_count_c2s`), not inferred from the configuration.

Two guard rails that make this honest rather than p-hacking:

- the strata are **defined by a measured mechanism state**, and the pooling rule is stated before the
  numbers;
- the resulting imbalance is audited: 600 vs 1,400 cells, but every cell inside each stratum has
  exactly 200 measured lossy trials, both latencies appear 50/50 in both strata, and all four lossy
  levels appear 25 % each in both — the imbalance is in cell *count*, not in the distribution of
  network conditions, so nothing needs reweighting. Do that audit and print it.

### 6.2 Difference-in-differences against a control that **cannot** exhibit the mechanism

The strongest control is not "the same thing with the feature off" — it is a condition where the
mechanism is *physically impossible*.

> **Worked example.** Classical X25519 never splits the ClientHello at any MTU in the grid. So the
> classical arm is a control for "everything about sweeping the MTU that is not the split": it comes
> out **flat, −0.75 pp, z = −0.34**, against the post-quantum **+3.43 pp**. Difference-in-differences:
> **+4.18 pp**. Any artefact of MTU changes — different segment sizes, different netem behaviour,
> different queueing — would have moved the classical arm too. It did not move.

Find the equivalent for your intervention: a cell, a key exchange, a certificate, or an RTT where
your mechanism *cannot* operate, and difference against it. If no such condition exists, say so
explicitly in the limitations.

### 6.3 Bootstrap intervals for anything that is not a proportion

Proportions get analytic Wald intervals. Everything else — means, differences of means, ratios,
anything over the bimodal handshake-time distribution — gets a **two-sample percentile bootstrap of
the statistic itself**, reported as an interval, and the number of resamples and the seed stated.
`docs/RESULTS-ARMS.md` Appendix A gives the exact recipe used for the headline
(`diff in means → [5.20, 16.00] ms`), and it is reproducible from the database.

### 6.4 Never report a bare mean of a latency distribution

Handshake time under loss is strongly bimodal: a clean mode, plus modes at integer multiples of a
timer. A mean over that mixture is neither a typical handshake nor a worst case, and it moves when
the mixture weights move for reasons unrelated to your intervention.

The conventions these documents follow, and which you should keep:

- **latency is reported as percentiles** (p50/p90/p95/p99) unless the same sentence says it is a
  **mean excess**, in which case it is flagged **every single time** as an expected-cost estimator
  over a bimodal distribution;
- the one mean that is used is defined once, explicitly, and used identically everywhere:

  ```
  excess = max(0, handshake_ms − clean_p50[latency])
  ```

  where `clean_p50[latency]` is the median handshake time of the **0 %-loss cells at that latency,
  pooled over arms and certificates**. Sensitivity to the `max(0, ·)` clip is reported (it moves the
  arm means by 0.02 ms and the headline by nothing);
- **loss is always a rate** (events / trials) with a Wald 95 % interval;
- **arm differences always carry a bootstrap CI**, and cells whose interval spans zero are named as
  such rather than folded into a pooled claim.

Adopt the same provenance discipline for your own writeup: `docs/RESULTS-ARMS.md` tags every number
`[DB]`, `[BRIEF]` or `[BRIEF≠DB]`, publishes the queries in an appendix, and collects the nine places
its own brief disagrees with the database in one section. That is why its numbers are checkable.

---

## 7. The checklist to run before you believe any result

Every item is here because this project got it wrong at least once.

**Before the sweep**

- [ ] **Run the validity gate.** `sudo env PYTHONUNBUFFERED=1 /home/heliosfr/pqbench/.venv/bin/python -m pqbench check-env --full`
      (`make check-env-full`) — namespaces, veth, netem, ping, tcpdump **and drop granularity**
      (`_selftest_drop_granularity` in `pqbench/cli.py`). **This is the check that a whole dataset
      once needed and did not have:** `net.ipv4.tcp_min_tso_segs` defaults to 2, so TCP built
      two-segment skbs and **netem dropped two segments per drop** — measured at **1.625 segments per
      drop** over 1,004 trials (80 holes: 50 of two segments, 30 of one). Every loss-related number in
      run 1 is on that footing, which is why `docs/RESULTS-RUN-1.md`'s key-exchange result is "NOT
      RESOLVED" rather than a finding.
- [ ] **Confirm the guard is armed in the run you are about to do**, not just in principle: the sweep
      writes its own read-back into `profile_verifications.netem_json` per block. After the run, check
      it is identical in **every** block:
      `segmentation.guard = one_segment_per_skb/v1`, `applied`/`verified` both true,
      `net.ipv4.tcp_min_tso_segs = "1"` in both namespaces, `gso_max_segs = 1` on both veth ends.
- [ ] **Dry-run** (§5) and check cell count, arm list and estimate.
- [ ] **New database file** if you bumped the schema; old databases stay frozen as baselines.
- [ ] **Pre-registration committed** (§1.2), including the kill switch and the null plan.
- [ ] `pytest` + `cargo test` + `clippy -D warnings` + `cargo fmt --check` all clean.

**After the sweep, in this order**

- [ ] **1. Read the kill switch first.** If it failed, stop; nothing below it means anything.
- [ ] **2. Verify the emulation did what it claimed.** Every block passed its pre-block ping check
      (`profile_verifications.ok = 1`, `reason` NULL); measured RTT within tolerance; netem drop rates
      match the configured loss; the segmentation guard read-back is identical in every block; capture
      anomalies counted and reported.
- [ ] **3. Prove the intervention took effect, per trial, from the read-back columns** (§4): one value
      per arm, no trial carrying the other arm's value, the fallback flag 0 everywhere, the error
      column NULL everywhere, and the *effective* quantity different between arms where you predicted
      it would be — and **look at where it is identical**, because that is where a pre-registration
      error hides.
- [ ] **4. Check the control arm is byte-for-byte unchanged.** Confirm in the code that the control
      branch is the old path, and in the data that control-arm quantities match the earlier baseline
      run where the grids overlap.
- [ ] **5. Confirm the rates that should not move have not moved.** The intervention changes recovery
      *speed*, not loss *incidence*, so retransmission rates must be equal between arms. In the arms
      run: **13.47 % vs 13.50 %, z = +0.03, pooled — a difference of one trial in 3,600**, plus two
      independent cross-checks (695 vs 701 retransmission events; netem drop rates matching the
      configured loss at every rung). Had they diverged, "the treatment recovered faster" could not
      have been distinguished from "the treatment got an easier link", and no confidence interval
      would have saved it. Check also that effects you are *not* intervening on survive in both arms:
      the ML-DSA certificate incidence gap is present at full strength in both (+6.61 pp and
      +4.56 pp), as it must be, since no timer changes how many packets a link drops.
- [ ] **6. Filter by `run_id`, every time.** `results.db` holds **two** runs — `run_id 1` (pre-fix,
      complete, 15,000 trials) and `run_id 2` (post-fix, **aborted** at 4,033 trials). An unfiltered
      aggregate silently mixes two measurement regimes. Open every database read-only:
      `sqlite3 'file:/home/heliosfr/pqbench/results-arms.db?mode=ro' "…"`.
- [ ] **7. Exclude warm-ups and failures** (`is_warmup = 0`, and check `success`) — `fetch_metric_rows`
      does this for you; hand-written SQL does not.
- [ ] **8. Score the pre-registration criterion by criterion, and publish the failures** with
      post-hoc explanations labelled post-hoc (§1.2).
- [ ] **9. Write the limitations section as specifics, not hedges.** One machine, one kernel, one
      emulated network; which axes were fixed; which intervals span zero; which counters mean
      something other than their name; and an explicit list of claims the dataset **cannot** support.
- [ ] **10. If the intervention changes what goes on the wire, check it against other TLS stacks.**
      The sweep only pairs pqbench-core with itself. Extra records, moved records or a new
      segmentation need the interop matrix (`scripts/interop/`, `docs/INTEROP.md`, DESIGN §13.43):
      add a probe case (or a `--plan`), add your arm's client flags to `E2E_ARMS` in
      `scripts/interop/matrix.py` (e2e only runs the arms listed there), and run
      `matrix.py e2e --client <your build>` for complete handshakes per arm (1-RTT only:
      pqbench-core aborts on a HelloRetryRequest, so an HRR path must be argued from the probe
      rows and the server's CCS limits). The matrix found that a third CCS is fatal to rustls and that an early CCS
      is fatal to all three TLS 1.2 servers tested. The sweep could not have shown either.

---

## 8. Appendix — the file map and the fast loop

### Files an intervention touches, in the order you will touch them

```
pqbench-core/src/<name>.rs             the intervention + its Info struct        [new]
pqbench-core/src/main.rs               mod, CLI flags on BOTH subcommands, tests
pqbench-core/src/config.rs             HandshakeConfig fields; TLS config builders
pqbench-core/src/handshake/client.rs   apply before connect; confirm; restore; arm_failure
pqbench-core/src/handshake/server.rs   apply on the LISTENER before accept; confirm; restore
pqbench-core/src/result.rs             TrialResult field, SCHEMA_VERSION, EXPECTED_KEYS
pqbench-core/src/tcpinfo.rs            per-trial kernel counters (add one if you need it)
pqbench-core/src/transport.rs          the byte-level attach point (Transport trait)

pqbench/profiles.py                    the mirrored enum, constants, TrialConfig, cell_key
pqbench/runner.py                      server_argv / client_argv; read-back properties
pqbench/sweep.py                       _YAML_KEYS, SweepConfig, cells(), plan(), build_trial()
pqbench/storage/schema.sql             columns + UNIQUE key + index
pqbench/storage/models.py              Trial dataclass fields
pqbench/storage/repository.py          SCHEMA_VERSION, METRIC_COLUMNS, fetch_*_rows
pqbench/analysis/queries.py            metrics tuple, key dataclass, query class        [optional]
pqbench/analysis/plots.py              the figure                                        [optional]
pqbench/cli.py                         the --<figure> flag                              [optional]
configs/sweeps/sweep-<yours>.yaml                     the grid + the pre-registration in its header
tests/test_sweep.py, test_runner.py, test_analysis.py, test_storage.py
```

### The fast loop while building

```bash
cd /home/heliosfr/pqbench
export PATH="$HOME/.cargo/bin:$PATH"

# 1. build + unit-test the core
cd pqbench-core && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check
cd .. && make build-core

# 2. Python side
.venv/bin/pytest tests/test_sweep.py tests/test_runner.py -q

# 3. plan only, no root, seconds
.venv/bin/python -m pqbench sweep --config configs/sweeps/sweep-<yours>.yaml --db /tmp/plan.db --dry-run

# 4. 30-trial end-to-end smoke through the real namespaces (needs sudo/TTY)
make smoke

# 5. the real thing (hours; needs sudo/TTY)
.venv/bin/python -m pqbench sweep --config configs/sweeps/sweep-<yours>.yaml --db results-<yours>.db

# 6. figures, read-only
.venv/bin/python -m pqbench analyse --run-id 1 --db results-<yours>.db --out figures --arms
.venv/bin/python -m pqbench watch --db results-<yours>.db --port 8787   # live dashboard
```

### Naming

Canonical names go in the config, the CLI and the database: `classical` / `hybrid` / `pq_only` for key
exchange, `base` / `rto_low` for arms. The codenames — **Sparrow** = classical X25519 (0x001d),
**Osprey** = hybrid X25519MLKEM768 (0x11ec), **Falcon** = pure MLKEM768 (0x0201), **Condor** =
MLKEM1024 (0x0202, excluded from experiments so size is not confounded with algorithm) — are **display
only** (`pqbench/codenames.py`). Do not let a codename into a column value, a CLI flag or a YAML key.

### Further reading, in order

1. `docs/HANDOFF.md` — the state of the project, the known defects, the open actions.
2. `docs/RESULTS-CLIFF.md` — the baseline's strongest result, and the model for a pooled analysis.
3. `docs/RESULTS-ARMS.md` §1.4, §1.8, §2, §3 — the worked example's audit trail, the implementation
   trap, the kill switch, the scored pre-registration.
4. `docs/RESEARCH-DIRECTION.md` — where the remaining headroom is, and what the static-floor baseline
   already takes off the table.
5. `docs/MLKEM768-BOTTLENECKS.md` — the mechanism inventory, i.e. the menu of things an intervention
   could attack.
6. `docs/DESIGN.md` §13 — the decision log; check it before changing a design choice, because the
   reason is probably recorded there.
7. `docs/SETUP-WSL.md` / `docs/SETUP-MACOS.md` — getting a machine to the point where it can run any
   of this.
