# Network-emulation layer design: namespaces, veth, netem, RTT check, capture

Status: design research for `pqbench/netns.py`, `pqbench/capture.py`, parts of
`pqbench/runner.py` and `check-env`. Nothing here was executed as root (no sudo
available in the research session). Every command was checked against, in order
of preference: (a) running the tool's own help/JSON output without root on this
machine, (b) the exact upstream source of the installed versions (iproute2
6.19.0, iputils 20250605, tcpdump 4.99.6 candidate, Linux 6.18), (c) memory.
Markers:

- **VERIFIED** — confirmed from source or by running the (non-root) command here.
- **UNVERIFIED** — reasoned but not confirmed; a runtime self-check is proposed.

## 0. Environment facts confirmed in this session (2026-09-19)

| Item | Value | How verified |
|---|---|---|
| Kernel | 6.18.33.2-microsoft-standard-WSL2, `CONFIG_HZ=250`, `HIGH_RES_TIMERS=y`, `NET_NS=y`, `VETH=y`, `NET_SCH_NETEM=m`, `NET_SCH_TBF=m`, `NET_SCH_PRIO=m`, `NET_SCH_FQ=m`, `NET_CLS_ACT=y`, `NET_ACT_MIRRED=m`, `IFB=m`, `PACKET=y`, `SECURITY_APPARMOR=y` | `/proc/config.gz` |
| Modules on disk | `/lib/modules/6.18.33.2-microsoft-standard-WSL2/kernel/net/sched/{sch_netem,sch_tbf,sch_prio,sch_fq,sch_ingress,act_mirred,...}.ko` | `ls` |
| Module autoload | `tc qdisc add ... netem` makes the kernel call `request_module("sch_netem")` itself (`net/sched/sch_api.c`), `/sbin/modprobe` present | source + `which` |
| AppArmor | **disabled at boot** (`/sys/module/apparmor/parameters/enabled = N`) — Ubuntu's tcpdump AppArmor profile is inert here | `cat` |
| init | systemd, `is-system-running = running`; `/run` is tmpfs; `/run/netns` does **not** exist yet (created by first `ip netns add`) | `ps`, `mount`, `ls` |
| iproute2 | 6.19.0 (`ip`, `tc`; both accept `-n NAME` / `-netns NAME`, `-j` JSON, `-s` stats) | `ip -V`, `tc -help` |
| ethtool | **present**, version 6.19 at `/usr/sbin/ethtool` (the shared context said it was missing — it is not) | `which`, `ethtool --version` |
| tcpdump | not installed; apt candidate **4.99.6-1**; Debian builds with `--with-user=tcpdump` (drops root before opening the savefile) | `apt-cache policy`, salsa `debian/rules` |
| ping | iputils 20250605, `/usr/bin/ping` has `cap_net_raw=ep`; root-ns `ping_group_range = 0 2147483647` | `ping -V`, `getcap` |
| sudo | **sudo-rs 0.2.13** (Ubuntu 26.04 default), not C sudo | `sudo -V` |
| Root-ns TCP sysctls | cubic, `tcp_slow_start_after_idle=1`, `tcp_fastopen=1`, `tcp_timestamps=1`, `tcp_sack=1`, `tcp_no_metrics_save=0`, `tcp_no_ssthresh_metrics_save=1`, `tcp_autocorking=1`, `tcp_min_tso_segs=2` (**overridden to 1 inside both namespaces by the harness — see §2.3**), `tcp_ecn=2`, `tcp_rto_min_us=200000`, `tcp_rmem=4096 131072 33554432`, `tcp_wmem=4096 16384 4194304`, `net.core.default_qdisc=fq_codel` | `/proc/sys` |
| Clocksource | `tsc` | `/sys/devices/system/clocksource` |
| Root-ns eth0 MTU | **1280** (WSL2 NAT quirk). Irrelevant for veths (default 1500) but a reason to set MTU explicitly and never inherit from eth0. | `ip -j link show eth0` |
| Python | dpkt 1.9.8 and scapy 2.7.0 both read nanosecond-magic pcaps (`0xa1b23c4d`) | `inspect.getsource` |

## 1. Namespaces + veth pair

### 1.1 Creation (idempotent; run as root)

Design decisions:

- Create both veth ends **directly inside their namespaces** with the
  `netns` option on both the primary and the `peer` options. This avoids any
  window where `veth-c`/`veth-s` exist in the root namespace (no name clashes
  with stale devices, nothing to clean up in the root ns on a crash).
  `ip link help veth` says `peer <options>` takes the same options as
  `ip link add`, and `ip/link_veth.c` calls the same `iplink_parse()` for the
  peer, which handles `netns`, `address`, `mtu` (**VERIFIED** from source).
- Assign **deterministic, locally-administered MACs** (`02:50:51:00:00:01/02`)
  so the static neighbour entries (§5) need no JSON parsing, while still
  reading the MAC back for verification.
- Set MTU 1500 at creation *and* again with an explicit `link set ... mtu 1500`,
  then read it back. Belt and braces: the spec calls this the single most
  important line.
- Disable IPv6 inside both namespaces before bringing links up, so no
  DAD/MLD/Router-Solicitation frames pollute captures or netem counters.

```bash
# --- startup cleanup of stale state by name (safe to run on a clean system) ---
ip netns del ns_client 2>/dev/null || true     # destroys veth-c AND its peer
ip netns del ns_server 2>/dev/null || true
ip link del veth-c 2>/dev/null || true         # only if a stale end leaked into the root ns
ip link del veth-s 2>/dev/null || true

# --- create ---
ip netns add ns_client
ip netns add ns_server

ip link add veth-c address 02:50:51:00:00:01 mtu 1500 netns ns_client \
    type veth peer name veth-s address 02:50:51:00:00:02 mtu 1500 netns ns_server

# explicit MTU (the non-negotiable line), even though it was passed above
ip -n ns_client link set dev veth-c mtu 1500
ip -n ns_server link set dev veth-s mtu 1500

# no IPv6 noise in captures / qdisc counters
ip netns exec ns_client sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
ip netns exec ns_server sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1

# lo is DOWN in a fresh namespace; bring it up
ip -n ns_client link set dev lo up
ip -n ns_server link set dev lo up

ip -n ns_client addr add 10.0.0.1/24 dev veth-c
ip -n ns_server addr add 10.0.0.2/24 dev veth-s

ip -n ns_client link set dev veth-c up
ip -n ns_server link set dev veth-s up
```

`ip -n NAME ...` is `ip -netns NAME`: the `ip` process does `setns()` into the
namespace before running the subcommand (**VERIFIED**: `ip help` lists
`-n[etns] name`). It is equivalent to `ip netns exec NAME ip ...` but cheaper
(no mount-namespace setup).

**UNVERIFIED (runtime)**: that `netns` inside `peer` options is accepted by
*this* kernel/iproute2 combination for veth creation. Fallback that is
certainly valid if it is not:

```bash
ip link add veth-c address 02:50:51:00:00:01 type veth peer name veth-s address 02:50:51:00:00:02
ip link set dev veth-c netns ns_client
ip link set dev veth-s netns ns_server
```

The self-test (§11) exercises the primary form; `NamespaceManager` should try
the primary form and fall back to the 3-command form if `ip link add` exits
non-zero with the peer-`netns` syntax.

### 1.2 Verification commands (also what the unit tests fake)

```bash
ip -n ns_client -j link show dev veth-c
ip -n ns_server -j link show dev veth-s
ip -n ns_client -j addr show dev veth-c
ip -n ns_client route show
ip -n ns_server route show
ip -n ns_client -j link show dev lo
```

JSON shape of `ip -j link show` (**VERIFIED** on `lo`/`eth0` here; one object
per device in a top-level array):

```json
[{"ifindex":2,"ifname":"veth-c","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],
  "mtu":1500,"qdisc":"noqueue","operstate":"UP","linkmode":"DEFAULT","group":"default",
  "txqlen":1000,"link_type":"ether","address":"02:50:51:00:00:01",
  "broadcast":"ff:ff:ff:ff:ff:ff","link_netnsid":0}]
```

Assertions after setup: `mtu == 1500`, `"UP" in flags`, `operstate in {"UP","UNKNOWN"}`,
`address` equals the MAC we assigned, `qdisc == "noqueue"` (veth sets
`IFF_NO_QUEUE`, **VERIFIED** in `drivers/net/veth.c`; this is what we will see
whenever netem is *not* installed — a cheap "no leaked netem" check).
`ip -j addr show` adds `"addr_info":[{"family":"inet","local":"10.0.0.1","prefixlen":24,...}]`.
`ip -n ns_client route show` must contain exactly `10.0.0.0/24 dev veth-c proto kernel scope link src 10.0.0.1`.

### 1.3 Teardown (idempotent, used both in `__exit__` and at startup)

`ip netns del NAME` does `umount2(path, MNT_DETACH)` then `unlink(path)`
(**VERIFIED**, `ip/ipnetns.c on_netns_del`). When the last reference to the
netns goes away the kernel destroys every device in it; a veth end is destroyed
together with its peer, so deleting *either* namespace kills the pair, and the
netem qdiscs die with the devices. That is the strongest possible guarantee
against leaked netem state — prefer namespace deletion over `tc qdisc del` for
end-of-run cleanup.

Error strings to treat as "already clean" (exact text from iproute2 source,
**VERIFIED**):

| Command | stderr | Meaning / action |
|---|---|---|
| `ip netns del X` | `Cannot remove namespace file "/run/netns/X": No such file or directory` | nothing to do |
| `ip netns add X` | `Cannot create namespace file "/run/netns/X": File exists` | stale ns: run `ip netns del X`, then retry `add` once |
| `ip link del veth-c` | `Cannot find device "veth-c"` | nothing to do |
| `ip -n X ...` / `ip netns exec X ...` | `Cannot open network namespace "X": No such file or directory` | ns gone |
| `ip link add ...` | `RTNETLINK answers: File exists` | name clash — run the root-ns `ip link del` cleanup and retry once |
| any | `RTNETLINK answers: Operation not permitted` | not root: abort with a clear message |

If `ip netns del` fails for a reason other than "No such file", fall back to
`umount /run/netns/X; rm -f /run/netns/X` (that is literally what ip does). A
namespace can survive `unlink` only while a process still holds it (e.g. a
leaked `tcpdump`); therefore teardown order is: kill child processes (§6, §7)
→ `ip netns del` both → verify `ip netns list` no longer lists them.

`ip netns list` is readable without root (**VERIFIED**; it just lists
`/run/netns`). `NamespaceManager.__enter__` runs the cleanup block first, then
creates; `__exit__` (in `finally`) runs the same cleanup block.

## 2. Offloads (TSO/GSO/GRO) — mandatory for packet-boundary fidelity

Why it matters (**VERIFIED** from `drivers/net/veth.c` v6.18):
`VETH_FEATURES` includes `NETIF_F_SG | NETIF_F_HW_CSUM | NETIF_F_GSO_SOFTWARE`
(all TSO variants). The TCP stack therefore builds GSO "super-segments" up to
`gso_max_size` (65536, seen in `ip -d -j link show`) and `veth_xmit` hands the
unsegmented skb straight to the peer. Consequences without mitigation:

1. `tcpdump` on either end shows single "packets" of up to ~64 KB — the
   server's whole PQ flight could appear as **one** frame, destroying the
   measurement.
2. netem applies **loss per skb**, so one loss event would drop the whole
   flight (up to 44 MSS) instead of one segment (**VERIFIED**:
   `netem_enqueue` only segments GSO skbs in the `corrupt` path).
3. netem `rate` computes serialization time on the super-packet.

### 2.1 Commands

```bash
ip netns exec ns_client ethtool -K veth-c tso off gso off gro off tx off
ip netns exec ns_server ethtool -K veth-s tso off gso off gro off tx off
```

- `tso off gso off` on the **sender** side of each direction was believed to
  make the TCP stack emit MSS-sized skbs (`sk->sk_route_caps = dev->features`,
  so with TSO cleared `sk_can_gso()` is false; source-read of
  `net/core/sock.c sk_setup_caps`). **This is NOT sufficient in practice** —
  see §2.3: with the features verified off, `tcp_min_tso_segs=2` still produced
  two-segment skbs and netem dropped both segments as one packet. The ethtool
  lines are kept (they are what keeps the *wire frames* ≤ MTU), but the
  load-bearing knobs for drop granularity are `tcp_min_tso_segs=1` and
  `gso_max_segs 1`.
- `gro off` on the **receiver** side prevents re-coalescing on ingress. veth
  has GRO off by default (`veth_disable_gro` in setup; **VERIFIED**) but set
  it explicitly.
- `tx off` (tx-checksumming) forces software checksums before transmit, so
  pcaps carry correct TCP checksums (otherwise tcpdump/Wireshark report
  "incorrect checksum" on every locally generated frame). Side effect: the
  kernel also drops TSO when no checksum offload is available
  (`netdev_fix_features`: "Dropping TSO features since no CSUM feature";
  **VERIFIED** `net/core/dev.c`) — harmless redundancy.
- Do **both** ends, because each end is the sender for one direction.
- `ethtool -K` prints `Actual changes:` lines on stdout for features that
  changed as a side effect; exit code 0. Ignore stdout, check exit code.

### 2.2 Verification (parse `ethtool -k`)

```bash
ip netns exec ns_client ethtool -k veth-c
```

Output format (**VERIFIED** on `eth0`/`lo` here): `Features for veth-c:` then one
`name: on|off[ [fixed]][ [requested on]]` per line; sub-features are indented
with a tab, top-level ones start at column 0. Assert these four top-level
lines are `off`:

```
tcp-segmentation-offload: off
generic-segmentation-offload: off
generic-receive-offload: off
tx-checksumming: off
```

Regex: `^(?P<name>[a-z0-9-]+): (?P<state>on|off)`. A line with `[requested off]`
still showing `on` means the kernel refused — fail loudly.

### 2.3 If ethtool is missing

It is not missing here, but `check-env` must still fail loudly if `ethtool`
cannot be found in `PATH` (`/usr/sbin` is on sudo's `secure_path`).

`ip link set dev veth-c gso_max_segs 1` — **NO LONGER A FALLBACK: it is
applied unconditionally on both ends, together with
`sysctl -w net.ipv4.tcp_min_tso_segs=1` in both namespaces.**
`sk_setup_caps` sets `sk->sk_gso_max_segs = max(dev->gso_max_segs, 1)`;
`tcp_xmit_size_goal` then sets `tp->gso_segs = min(new_size_goal/mss, sk_gso_max_segs) = 1`
so `size_goal = mss_now`, and `tcp_tso_segs()` returns `min(autosize, 1) = 1`.
Every skb the sender builds is one MSS → one wire packet ≤ MTU. Limitations:
it only affects sockets whose route is established *after* the change (it is
set at namespace setup, before any process runs), it does not fix checksums,
and it does not touch GRO (already off on veth).

**Correction (was "source-verified reasoning, UNVERIFIED at runtime"; the
UNVERIFIED part was the wrong thing to worry about).** §2.1's claim that
`tso off gso off` alone "makes the TCP stack emit MSS-sized skbs" is
**FALSIFIED at runtime on this kernel** (6.18.33.2-microsoft-standard-WSL2).
With the ethtool features verified off, `net.ipv4.tcp_min_tso_segs` = 2 (the
kernel default, see the table in §0) still made TCP build **two-segment** skbs,
and because netem enqueues before `validate_xmit_skb()` segments a GSO skb, one
netem drop removed 2 MSS. Measured on 400 trials with exactly one
`netem_drops_s2c`: of the 39 with a measurable first-pass hole, **19 were 1.0
MSS and 20 were 2.0 MSS** — at 1 % per-direction loss a 2-MSS hole should be
~p times *rarer*, not equally common. The pcap showed correct 1514-byte frames
throughout (segmentation happens after the qdisc), which is precisely why the
`ethtool -k` check in §2.2 never noticed. Both knobs are now applied and read
back at setup, and `check-env --full` has a runtime **drop-granularity gate**
(§11) that measures the hole sizes instead of trusting either derivation.

`gso_max_size` is deliberately **not** set. It is a byte cap, not a segment
cap: for IPv4 sockets the kernel reads `gso_ipv4_max_size` (kernel ≥ 6.3) and
subtracts `1 + MAX_TCP_HEADER`, so bounding it to the MTU puts
`sk_gso_max_size - 1 - MAX_TCP_HEADER` *below* one MSS — the regime where only
`max(size_goal, mss_now)` in `tcp_xmit_size_goal()` keeps the sender emitting
full segments at all, and a sub-MSS sender would corrupt the packet-count
measurement in a new way. `gso_max_segs 1` is the clean knob; `gso_max_size`
and `gso_ipv4_max_size` are recorded as read (**VERIFIED** field names, visible
only in `ip -d -j link show veth-c` — the plain `ip -j link show` does not print
them, checked on iproute2 6.19).

### 2.4 pcap-side sanity check (always on)

After each trial, iterate the pcap (dpkt: `for ts, buf in dpkt.pcap.Reader(f)`)
and compute `max(len(buf))`. With `-s 0` caplen == len. **Flag the trial**
(`success=0`, `error_message="oversized frame N > 1514"`) if any frame is
longer than `mtu + 14` (Ethernet header, no FCS in pcap, no VLAN tag on veth).
Also count frames > 1514 in the run summary; a non-zero count means offloads
were re-enabled somehow (e.g. a namespace was recreated without §2.1) and the
whole profile group should be re-run. Expected max under correct setup:
1514 (1448 B payload + 20 IP + 32 TCP w/ timestamps + 14 Eth) — or 1500+14 exactly.

## 3. netem

### 3.1 Where it is applied

On the **egress root qdisc of both veth ends, each inside its own namespace**.
veth-c's egress carries client→server traffic; veth-s's egress carries
server→client. Either form works; `tc -n` avoids the mount-namespace setup:

```bash
tc -n ns_client qdisc replace dev veth-c root netem limit 1000 delay 25000us
tc -n ns_server qdisc replace dev veth-s root netem limit 1000 delay 25000us
# equivalent:
ip netns exec ns_client tc qdisc replace dev veth-c root netem limit 1000 delay 25000us
```

Use `replace` (create-or-replace), never `add` (fails with
`Error: Exclusivity flag on, cannot modify.` if a qdisc already exists) and
never `change` (fails if none exists). `replace` on a device that only has the
implicit `noqueue` creates the qdisc. Always pass **explicit units** for times:
`tc`'s `get_time64()` treats a bare number as **nanoseconds** for netem delay
(**VERIFIED** `lib/utils.c`; the older `get_time()` treats bare numbers as µs —
easy to get wrong either way). Emit `<int>us` strings from Python
(`f"{round(ms*1000)}us"`) to avoid float formatting issues.

Always install netem, even for the all-zero profile
(`... root netem limit 1000` with no delay/loss). With `latency=jitter=rate=0`
netem is a synchronous pass-through (`time_to_send = now`, dequeued in the same
`qdisc_run`, no hrtimer, no `skb_orphan`; **VERIFIED** `netem_enqueue`), so the
baseline cell exercises the same qdisc code path as every other cell instead of
`noqueue`. Record `qdisc_kind='netem'` for all cells.

### 3.2 Delay arithmetic — recommended definition (code-comment ready)

The spec's phrase "half the target one-way delay on each so the configured
round-trip time is correct" is self-contradictory as written (halving a one-way
delay per direction yields RTT = one-way delay). The only reading that makes
the RTT "correct" and matches the grid values `[0,20,50,100,200]` (typical RTTs)
is:

> `NetworkProfile.latency_ms` is the **target round-trip time**. NetemController
> installs `delay = latency_ms / 2` on the egress of **each** veth end, so a
> packet pays `latency_ms/2` client→server and `latency_ms/2` server→client, and
> a request/response pair experiences exactly `latency_ms` of emulated RTT.
> `configured_rtt_ms == 2 * (latency_ms / 2) == latency_ms`. Do **not** put
> `latency_ms` on each side (that silently doubles RTT) and do **not** put it on
> only one side (that breaks the symmetry of the per-direction loss/jitter
> model). The ping check in §4 measures the full RTT and must agree with
> `configured_rtt_ms` within tolerance.

Store in every trial row: `latency_ms` (profile value = target RTT),
`per_direction_delay_ms = latency_ms/2`, `configured_rtt_ms = latency_ms`,
`delay_model = 'rtt_split_half_per_direction'`. Odd values are fine: 5 ms RTT →
`delay 2500us` each way (netem stores ns).

### 3.3 Jitter

`delay Dus Jus` gives each packet an independent delay drawn **uniformly** from
`[D-J, D+J)` (**VERIFIED** `tabledist()`: `dist == NULL` → `(rnd % 2σ) + μ - σ`).
`distribution normal|pareto|paretonormal` switches to a table where `J` is the
standard deviation (clipped at ~±4σ). Recommend the default uniform and record
`jitter_distribution='uniform'`.

Two pitfalls:

1. **Reordering.** Without `rate`, netem sorts the queue by `time_to_send`; a
   later packet with a smaller random delay leaves first. Jitter therefore
   reorders packets inside a multi-segment flight — exactly the PQ server
   flight under study — which is unrealistic for a single path and confounds
   the results (TCP treats reordering as loss until RACK/SACK sorts it out).
   With `rate` set, netem takes the last queued packet's departure as the
   reference and clamps `delay = max(0, delay - (last.tts - now))`, so
   departures are monotonic (**VERIFIED** in `netem_enqueue`). Therefore:
   **whenever jitter_ms > 0, also pass `rate`** — the profile's
   `bandwidth_mbit` if set, else a non-binding `rate 1gbit`
   (1514 B → 12 µs serialization). Record `reorder_guard='netem_rate:1gbit'`.
   Side effect worth documenting: with `rate`, the jitter of back-to-back
   packets becomes "non-negative extra gap" jitter rather than symmetric.
2. **Negative delays.** If `J > D`, `tabledist` returns negative values and
   `time_to_send` lands in the past — instant delivery plus reordering.
   Validate `jitter_ms <= latency_ms` in `NetworkProfile.__post_init__`.

Composition into RTT jitter (two independent uniforms): RTT jitter has a
**triangular** distribution on `[-2J, +2J]` with standard deviation
`sqrt(2)·J/sqrt(3) ≈ 0.816·J` (per direction: `J/sqrt(3) ≈ 0.577·J`). Recommend
defining `profile.jitter_ms` at the same level as `latency_ms` (RTT level):
per-direction `J = jitter_ms/2`, so the RTT jitter range is `±jitter_ms` and
`rtt_jitter_std_ms ≈ 0.408·jitter_ms`. Whatever is chosen, store
`jitter_model='rtt_split_half_per_direction'` plus the derived `rtt_jitter_std_ms`
so the analysis is unambiguous. The default grid has jitter 0.

### 3.4 Loss

```bash
tc -n ns_client qdisc replace dev veth-c root netem limit 1000 delay 25000us loss random 1%
tc -n ns_server qdisc replace dev veth-s root netem limit 1000 delay 25000us loss random 1%
```

`loss random P%` drops each packet independently with probability `p = P/100`
(Bernoulli, correlation 0). Applied on both egresses with the same `P`, a
request/response pair survives with probability `(1-p)^2`, so the end-to-end
round-trip loss is `1-(1-p)^2 ≈ 2p` (0.5% → 0.9975%, 1% → 1.99%, 2% → 3.96%,
5% → 9.75%). Store `loss_pct` (per-direction, as configured),
`loss_model='per_direction'`, and derived `loss_pct_e2e_roundtrip = 100*(1-(1-p)^2)`.
The alternative — splitting a target e2e loss so `1-(1-q)^2 = target` — is
possible (`q = 1-sqrt(1-target)`) but makes the grid values non-round; keep
per-direction and document.

Loss is decided **at enqueue**, the skb is freed and `drops` is incremented
(**VERIFIED**: `loss_event()` → `qdisc_qstats_drop(sch); __qdisc_drop(...)`).
Two consequences:

- A packet dropped by netem **never reaches the AF_PACKET tap** on that
  interface, so the client-side pcap will not contain netem-dropped originals
  in *either* direction (client→server drops happen in ns_client before the
  egress tap; server→client drops happen in ns_server). pcap-based
  "retransmission" detection sees only the retransmitted copy (no duplicate
  sequence number) → it undercounts. Use (a) per-trial deltas of the netem
  `drops` counters on both ends (exact per-direction drop counts; see §3.7) and
  (b) `TCP_INFO.tcpi_total_retrans` read by the Rust client/server at handshake
  end (recommend adding to `TrialResult`; flag as a spec addition). Keep the
  pcap heuristic (segment with `seq < highest seen`) as a third, weaker signal.
- Loss is per **skb**, which is per **wire packet only after §2** — another
  reason offload disabling is mandatory.

Reproducibility: iproute2 6.19 and kernel ≥ 6.7 support `seed N` on netem
(`tc qdisc ... netem ... seed 12345`; **VERIFIED** in `tc/q_netem.c` parse/print,
kernel side UNVERIFIED on this build). Recommend: leave unseeded by default,
but record the seed if one is used; `tc -s -j qdisc show` echoes `"seed":N`.

### 3.5 Bandwidth

Recommend `netem rate` over a child `tbf`:

```bash
tc -n ns_client qdisc replace dev veth-c root netem limit 1000 delay 25000us rate 10mbit
```

Reasons: a single qdisc to install/verify/remove; `rate` also gives the
reorder guard of §3.3; the delay/rate composition is well defined (rate
serialization is added after the propagation delay, per `netem_enqueue`).
`tbf` would need a second `tc qdisc add dev veth-c parent 1: handle 10: tbf rate
… burst … latency …` with its own burst/limit tuning and interacts with netem's
ordering. Units: `mbit` = 10^6 bit/s (`kbit`, `gbit`, `bps`=bytes/s also
accepted). JSON shows `"rate":<bytes per second>` (`tc_print_rate`, integer).
`limit 1000` (packets) is the default queue length; a TLS handshake is < 100
packets, so it never binds, but record `netem_limit=1000`.
Store `bandwidth_model='netem_rate'` or `None`.

### 3.6 Removal and "already clean" detection

```bash
tc -n ns_client qdisc del dev veth-c root
tc -n ns_server qdisc del dev veth-s root
```

When the device is back on the implicit `noqueue`, `qdisc del ... root` fails
with kernel extack `Cannot delete qdisc with handle of zero` (**VERIFIED**
`net/sched/sch_api.c`; tc prints it as `Error: Cannot delete qdisc with handle of zero.`,
prefix/suffix punctuation UNVERIFIED — match the substring). Treat that as
success. Then verify:

```bash
tc -n ns_client -j qdisc show dev veth-c   # expect [{"kind":"noqueue","handle":"0:","root":true,...}]
```

`NetemController.__exit__` deletes both qdiscs in a `finally` and asserts
`kind == "noqueue"` on both; `NamespaceManager.__exit__` then deletes the
namespaces, which destroys any qdisc that somehow survived.

### 3.7 Show / parse (`tc -s -j qdisc show`)

Use JSON, not the text form. Shape (**VERIFIED** from `tc/q_netem.c
netem_print_opt` + stats keys observed on this machine):

```json
[{"kind":"netem","handle":"8001:","root":true,"refcnt":2,
  "options":{"limit":1000,
             "delay":{"delay":0.025,"jitter":0.0025,"correlation":0},
             "loss-random":{"loss":0.01,"correlation":0},
             "rate":{"rate":1250000,"packetoverhead":0,"cellsize":0,"celloverhead":0},
             "seed":12345,"ecn":false,"gap":0},
  "bytes":123456,"packets":97,"drops":1,"overlimits":0,"requeues":0,"backlog":0,"qlen":0}]
```

Units in JSON: `delay`/`jitter` in **seconds** (float), `loss` as a **fraction**
(0.01 = 1%), `rate` in **bytes/s**. Only present keys appear (`delay` object
absent when latency is 0; `loss-random` absent when loss is 0; `seed` only
when set). Text form for humans: `qdisc netem 8001: root refcnt 2 limit 1000 delay 25ms  2.5ms loss 1% rate 10Mbit`
(note the **two spaces** between delay and jitter) followed by
` Sent 123456 bytes 97 pkt (dropped 1, overlimits 0 requeues 0)` and
` backlog 0b 0p requeues 0`.

`NetemController.verify()` after `replace`: parse JSON; assert `kind=="netem"`,
`root is True`, `abs(options.delay.delay*1000 - per_direction_delay_ms) < 0.001`,
`abs(options["loss-random"].loss*100 - loss_pct) < 1e-6` (or key absent when 0),
rate matches `bandwidth_mbit*125000` when set. Do this on **both** ends.

Per-trial counters: snapshot `packets` and `drops` on both ends before and
after each trial; store `netem_pkts_c2s`, `netem_drops_c2s`, `netem_pkts_s2c`,
`netem_drops_s2c`. With IPv6 disabled and static neighbours, deltas are
TCP-only (ping runs before the trial group, not during trials). These cross-check
the pcap packet counts (`packets` = frames that left netem; c2s should equal
the client→server frame count in the pcap exactly).

## 4. RTT verification (before each profile's trial group)

```bash
ip netns exec ns_client ping -n -q -c 20 -i 0.1 -W 2 10.0.0.2
```

- Run as root inside the namespace (`ping_group_range` defaults to `1 0` in a
  fresh netns, so a non-root ping would need the raw-socket capability; root is
  fine).
- Do **not** pass `-w` (deadline): with `-w`, `-c` changes meaning to "wait for
  count *replies*" and the exit status becomes 1 under any loss
  (**VERIFIED** `ping_common.c`: `return (!nreceived || (deadline && nreceived < npackets))`).
  Without `-w`, ping sends exactly N requests and lingers at most `-W` seconds
  for the last reply; exit status is 0 as long as ≥ 1 reply arrived, 1 for no
  replies, 2 for errors. Python `timeout = (N-1)*interval + 2*rtt_s + W + 3`.
- `ping -i` may be below 0.2 s for root; with `-i 0.1` and RTT ≥ 100 ms several
  requests are in flight — harmless, but the summary line then carries a
  trailing `, pipe N`.
- The ping RTT includes **both** egress netem delays (request via veth-c,
  reply via veth-s) = the full configured RTT, which is what we want.
- ICMP takes the identical qdisc path as TCP, so it is representative.

Output (**VERIFIED** `finish()` in iputils 20250605):

```
PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.

--- 10.0.0.2 ping statistics ---
20 packets transmitted, 20 received, 0% packet loss, time 1911ms
rtt min/avg/max/mdev = 50.081/50.142/50.301/0.061 ms
```

Optional fields: `, +N duplicates`, `, +N corrupted`, `, +N errors` between
"received" and "% packet loss"; loss printed with `%g` (`0%`, `10%`, `9.52381%`);
`, pipe N` appended to the rtt line when requests overlap; the rtt line is
**absent** when nothing was received. Regexes:

```python
STATS_RE = re.compile(
    r"^(?P<tx>\d+) packets transmitted, (?P<rx>\d+) received"
    r"(?:, \+(?P<dup>\d+) duplicates)?(?:, \+(?P<corrupt>\d+) corrupted)?(?:, \+(?P<err>\d+) errors)?"
    r", (?P<loss>[\d.]+(?:e[+-]?\d+)?)% packet loss, time (?P<time_ms>\d+)ms\s*$", re.M)
RTT_RE = re.compile(
    r"^rtt min/avg/max/mdev = (?P<min>[\d.]+)/(?P<avg>[\d.]+)/(?P<max>[\d.]+)/(?P<mdev>[\d.]+) ms"
    r"(?:, pipe \d+)?(?:, ipg/ewma [\d.]+/[\d.]+ ms)?\s*$", re.M)
```

Recommended N and tolerance:

- Baseline veth RTT in a netns pair on WSL2: expect ~0.03–0.3 ms; netem's
  hrtimer adds ~0.05–0.2 ms per hop (CONFIG_HZ=250 is irrelevant because
  `HIGH_RES_TIMERS=y`; **UNVERIFIED** magnitude on this VM — measure it in the
  all-zero profile and store `baseline_rtt_ms`).
- N = 20 for `loss_pct == 0`; N = `max(20, ceil(20 / (1-p)^2))` when loss > 0
  so that ≥ ~20 replies are expected; require `rx >= 10`, else re-run once with
  2N; if still < 10 → profile verification failed.
- Pass iff: `min >= configured - 2*J_dir - 0.5` (netem never delivers early
  beyond timer granularity) **and** `|avg - configured| <= max(2.0 ms, 0.10*configured) + 2*J_dir`
  where `J_dir` is the per-direction jitter in ms. For configured 0 this means
  `avg <= 2 ms`.
- Jitter soft check (warning only): expected RTT std ≈ 0.816·J_dir; warn if
  `mdev` outside `[0.4, 1.3]·J_dir`, and warn if `mdev > 1 ms` when jitter is 0.
- Loss check via ping is statistically weak at N=20 (5% per-direction gives
  P(no loss in 20 pings) ≈ 13%). For loss profiles add a **loss probe**:
  `ping -n -q -c 1000 -i 0.005 -W 2 10.0.0.2` (~5 s + RTT), then compare
  (a) observed `%loss` to `100*(1-(1-p)^2)` within `3*sqrt(q(1-q)/1000)+0.2` pp,
  and (b) the netem `drops` deltas on both ends (`drops/(packets+drops)` per
  direction ≈ p; P(zero drops | p=0.5%, ~2000 traversals) ≈ 4.5e-5). Store
  `measured_loss_pct_e2e` and the per-direction observed rates in the
  profile-verification record. Cost ≈ 100 s per full sweep — acceptable.
- Store `measured_rtt_ms = avg`, plus min/max/mdev and N in the trials rows for
  that profile group (spec: "Store the measured value").

## 5. ARP / neighbour pre-population

Without it, the first `connect()` to 10.0.0.2 triggers an ARP request/reply that
pays a full emulated RTT *before* the SYN, and any later cache expiry
(`gc_stale_time` 60 s) can add it again mid-sweep — corrupting `tcp_connect_ns`.
Both ends need entries (the server must know the client's MAC to send SYN-ACK):

```bash
ip -n ns_client neigh replace 10.0.0.2 lladdr 02:50:51:00:00:02 dev veth-c nud permanent
ip -n ns_server neigh replace 10.0.0.1 lladdr 02:50:51:00:00:01 dev veth-s nud permanent
ip -n ns_client -j neigh show dev veth-c    # verify: [{"dst":"10.0.0.2","lladdr":"02:50:51:00:00:02","state":["PERMANENT"]}]
```

`replace` is idempotent (`ip neigh help` **VERIFIED**: `{add|del|change|replace}`,
`nud permanent`). Because MACs are assigned deterministically at creation, no
parsing is required; still read them back and assert equality:

```bash
ip -n ns_server -j link show dev veth-s     # -> [0]["address"] == "02:50:51:00:00:02"
```

If MACs are ever left random, read `address` from that JSON and substitute.
Capture `arp` in the pcap filter (§6) so any ARP that still occurs flags the trial.

## 6. Packet capture with tcpdump in ns_client on veth-c

### 6.1 Command

```bash
ip netns exec ns_client tcpdump -i veth-c -s 0 -n -U --immediate-mode -B 4096 -Z root \
    -w /abs/root-writable/dir/trial-000123.pcap \
    'arp or icmp or (tcp and host 10.0.0.2 and port PORT)'
```

- `-s 0` = maximum snaplen (262144; default since 4.0, explicit anyway).
- `-U` (`--packet-buffered`): `pcap_dump_flush()` after every packet
  (**VERIFIED** `tcpdump.c`), so the file is complete even if we must SIGKILL.
- `--immediate-mode`: deliver packets to tcpdump without libpcap's buffer
  timeout; not a timestamp change (timestamps are taken by the kernel at tap
  time) but it makes the "received by filter" summary and file contents
  current at the moment of the stop signal.
- `-B 4096`: 4 MiB kernel ring (value is KiB, `Bflag = atoi*1024`; **VERIFIED**).
  Default is 2 MiB; a handshake is a few tens of KB, so this is purely
  defensive against `dropped by kernel`.
- `-Z root`: Debian/Ubuntu build tcpdump with `--with-user=tcpdump`
  (**VERIFIED** salsa `debian/rules`). When started as root, tcpdump calls
  `droproot()` **before** `pcap_dump_open()` (**VERIFIED** ordering in
  `tcpdump.c`: droproot at the privilege block, dump open later), so without
  `-Z root` the pcap is created as user `tcpdump` and fails with
  `tcpdump: /path/trial.pcap: Permission denied` in any directory that user
  cannot write (e.g. the repo under `/home/heliosfr`). `-Z root` keeps root;
  the file is root-owned → chown per §8. (libcap-ng builds keep
  `CAP_DAC_OVERRIDE` for the savefile, but do not rely on it.)
  AppArmor is disabled on this WSL2, so the Ubuntu tcpdump profile's path
  restrictions do not apply — still name files `*.pcap` to stay compatible
  with the profile on machines where it is active.
- `-n`: no DNS (there is none in the namespace anyway; avoids a resolver stall).
- Filter: `arp or icmp or (tcp and host 10.0.0.2 and port PORT)`. TCP-only
  metrics are computed on TCP frames; **any** ARP or ICMP frame in a trial pcap
  flags the trial (`hidden_arp=1` / `icmp_seen=1`) because it means an extra
  RTT or an error path occurred. Ephemeral client port is unknown in advance,
  so match on the server `PORT` (both directions match).
- Timestamps: default microsecond. `--time-stamp-precision=nano` is supported
  by both dpkt 1.9.8 and scapy 2.7.0 (**VERIFIED**); optional, not required for
  ms-scale analysis.

### 6.2 Readiness detection

tcpdump writes to **stderr** (flushed) after the capture is activated and the
filter installed (**VERIFIED**):

```
tcpdump: listening on veth-c, link-type EN10MB (Ethernet), snapshot length 262144 bytes
```

(With `-w` the "verbose output suppressed" line is not printed; older versions
say `capture size N bytes`.) Readiness regex: `listening on veth-c, link-type EN10MB`.
Read stderr in a background thread (never `communicate()` while the process
runs), with a 5 s readiness timeout → kill and fail the trial. The message is
printed after `pcap_activate`, so packets arriving right after it are captured.

### 6.3 Clean stop

1. After the client process exits, wait a **grace period** of
   `configured_rtt_ms/1000 + 0.2 s` so in-flight tail frames (server FIN/ACK
   delayed by netem) are captured.
2. `proc.send_signal(SIGINT)` (or SIGTERM — both call `cleanup()` →
   `pcap_breakloop()`; **VERIFIED**), then `proc.wait(timeout=5)`; on timeout
   SIGKILL (file is still consistent thanks to `-U`).
3. Parse the summary from stderr. **CORRECTED** (the earlier "VERIFIED one line
   in non-verbose mode" claim described the SIGUSR1/SIGINFO output, not the stop
   path; `info()`'s `verbose` argument is not the `-v` flag): on SIGINT / normal
   exit of a live capture tcpdump 4.99.6 calls `info(1)` (tcpdump.c), which prints
   **three separate lines without the `tcpdump: ` prefix**:
   ```
   23 packets captured
   23 packets received by filter
   0 packets dropped by kernel
   ```
   plus a fourth line `N packets dropped by interface` only if non-zero. The
   comma-joined one-liner `tcpdump: 23 packets captured, 23 packets received by
   filter, 0 packets dropped by kernel` is `info(0)`, printed only on
   SIGUSR1/SIGINFO. Search each counter independently
   (`(\d+) packets? captured`, `(\d+) packets? received by filter`,
   `(\d+) packets? dropped by kernel`) over the whole stderr text; a counter may be
   absent (`pcap_stats: <err>` only, or nothing at all after the SIGKILL fallback).
   `dropped by kernel > 0` → flag the trial; `captured == 0` → flag.

### 6.4 `ip netns exec` spawning semantics (important for signal delivery)

In normal (non-batch) mode `ip netns exec NAME CMD...` does **not** fork: it
`setns()`s into the network namespace, `unshare(CLONE_NEWNS)`, remounts `/sys`,
bind-mounts `/etc/netns/NAME/*` if present, and then `execvp(CMD)`
(**VERIFIED** `lib/exec.c cmd_exec(do_fork = !!batch_mode)` and
`lib/namespace.c netns_switch`). So `Popen([...,'ip','netns','exec','ns_client','tcpdump',...]).pid`
**is** tcpdump's PID after the exec, and `proc.send_signal()` reaches tcpdump
directly. The same holds for the Rust server/client. (If `ip` fails before the
exec — e.g. namespace missing — it exits 1 with `Cannot open network namespace`
on stderr; if the binary is missing: `exec of "tcpdump" failed: No such file or directory`.)

This is only true because the orchestrator itself runs as root (§8). If a
non-root process wraps the command in `sudo`, sudo forks and the PID is sudo's;
sudo/sudo-rs relay most signals to the child, but avoid this indirection
entirely by re-exec'ing the whole CLI under sudo.

Still use `start_new_session=True` on every child `Popen`: it detaches the child
from the terminal's foreground process group (so a Ctrl-C to the orchestrator
does not kill tcpdump *before* the `finally` block flushes and records the
trial), and makes `proc.pid` the process-group leader so `os.killpg(proc.pid, sig)`
also reaches any grandchildren (e.g. if the Rust server ever forks). Cleanup
order in `TrialRunner.finally`: client (if alive) → tcpdump (SIGINT, wait) →
server (SIGTERM, wait, SIGKILL).

## 7. Running the Rust processes inside namespaces

```bash
ip netns exec ns_server /abs/path/target/release/pqbench-core server --bind 10.0.0.2:PORT ...   # prints READY line to stderr, JSON to stdout, exits after one handshake
ip netns exec ns_client /abs/path/target/release/pqbench-core client --connect 10.0.0.2:PORT ... # prints JSON TrialResult to stdout
```

- stdio is inherited across `setns`/`execvp` unchanged, so `stdout=PIPE,
  stderr=PIPE` work normally. Read the server's stderr in a thread until the
  READY regex matches (poll, no fixed sleep); then start tcpdump; then run the
  client with `subprocess.run(..., capture_output=True, timeout=T)`;
  `T = max(15, 30*rtt_s + 5)` s (SYN retransmit under loss uses a 1 s initial
  RTO; data RTO floor is 200 ms; with 5% loss a handshake can need several
  RTOs). After the client returns, `server.communicate(timeout=5)` to collect
  its JSON; on timeout kill the process group and record `success=0`.
- Use **absolute** binary paths (sudo resets `PATH` to `secure_path`, and the
  Rust target dir is not on it). Build the binary **as the user before
  re-exec** so `target/` is not root-owned.
- Pick the server port per trial (e.g. `20000 + trial_index % 20000`) or let
  the server bind port 0 and report it in the READY line; either way the
  tcpdump filter uses the actual port. Rust's `TcpListener::bind` sets
  `SO_REUSEADDR` on Unix, so a fixed port also works despite TIME_WAIT.
- `ss -ltn` inside the namespace (`ip netns exec ns_server ss -ltn`) is a
  useful debug/verification command for "server is listening".
- Set `TCP_NODELAY` on both Rust sockets (affects packet boundaries; see §9).

## 8. sudo strategy for the orchestrator

Ubuntu 26.04 ships **sudo-rs** (0.2.13) as `sudo`. It honours `/etc/sudoers`
(`env_reset`, `secure_path`), sets `SUDO_USER`, `SUDO_UID`, `SUDO_GID`,
`SUDO_COMMAND`, supports `-E`, `-H`, `-n`, `-u`. Support for `--preserve-env=LIST`
is **UNVERIFIED** for this version — do not depend on it.

Recommended flow in `cli.py` for root-requiring subcommands (`check-env`,
`sweep`, anything touching netns/tc/tcpdump):

```python
ROOT_REQUIRED = {"check-env", "sweep"}
if subcommand in ROOT_REQUIRED and os.geteuid() != 0:
    # Resolve everything that depends on the invoking user *before* re-exec:
    # repo root, db path, pcap dir, figures dir, Rust binary path, git commit.
    argv = ["sudo", sys.executable, "-m", "pqbench", *sys.argv[1:],
            "--invoker-uid", str(os.getuid()), "--invoker-gid", str(os.getgid()),
            "--repo-root", str(REPO_ROOT)]
    os.execvp("sudo", argv)          # sudo prompts on the TTY once; never returns
```

- `sys.executable` inside the venv is `/home/heliosfr/pqbench/.venv/bin/python`
  (absolute); the venv works for root because `pyvenv.cfg` is resolved
  relative to the interpreter. The cwd is preserved by sudo.
- The **15-minute sudo timestamp is irrelevant**: one long-lived root process
  runs the entire sweep; nothing re-prompts.
- `HOME` is unreliable after re-exec (sudo-rs may set it to `/root`; classic
  sudo depends on `always_set_home`). Never use `~`/`Path.home()` after
  re-exec; pass explicit absolute paths (as above). `~/.cargo/bin` is not on
  `secure_path` → build Rust as the user beforehand, never from the root process.
- **git under root**: `git rev-parse HEAD` in a directory owned by uid 1000 fails
  with `detected dubious ownership`. Capture the commit hash before re-exec and
  pass it via argv, or run `git -c safe.directory=/home/heliosfr/pqbench rev-parse HEAD`.
- **File ownership**: everything created by the root process (SQLite db, its
  transient `-journal`, pcaps written by `tcpdump -Z root`, figures, CSVs) is
  root-owned. Implement an `OutputOwnership(uid, gid)` helper with
  `adopt(path)` → `os.chown(path, uid, gid)`; call it after creating each pcap,
  after opening/creating the DB (and on `-wal`/`-shm` if WAL mode is ever used
  — prefer the default `journal_mode=DELETE` to avoid lingering root-owned
  sidecars), after each figure/CSV, and on any directory the process creates.
  uid/gid come from `--invoker-uid/--invoker-gid` (fallback: `SUDO_UID/SUDO_GID`;
  last resort: `os.stat(repo_root).st_uid/.st_gid`). Output directories should
  be created by the user **before** re-exec so they are user-owned.
- Python stdout under sudo-rs may be a pty or a pipe; use `print(..., flush=True)`
  or set `PYTHONUNBUFFERED=1` in the re-exec environment (`sudo env PYTHONUNBUFFERED=1 ...`
  is the variant-independent way to pass one variable).
- No password prompt is possible without a TTY (`sudo -n` fails). `check-env`
  should say so explicitly when `os.isatty(0)` is false and euid != 0.

## 9. TCP notes that shape the PQ packet story (record, do not tune)

Record per run, read **inside each namespace** (these sysctls are per-netns;
**VERIFIED** they live in `ipv4_net_table`):

```bash
ip netns exec ns_client sysctl -n net.ipv4.tcp_congestion_control net.ipv4.tcp_slow_start_after_idle \
  net.ipv4.tcp_fastopen net.ipv4.tcp_timestamps net.ipv4.tcp_sack net.ipv4.tcp_window_scaling \
  net.ipv4.tcp_no_metrics_save net.ipv4.tcp_no_ssthresh_metrics_save net.ipv4.tcp_ecn \
  net.ipv4.tcp_early_retrans net.ipv4.tcp_recovery net.ipv4.tcp_autocorking net.ipv4.tcp_min_tso_segs \
  net.ipv4.tcp_rto_min_us net.ipv4.tcp_syn_retries net.ipv4.tcp_reordering net.ipv4.tcp_rmem net.ipv4.tcp_wmem \
  net.ipv4.tcp_pacing_ss_ratio net.ipv4.tcp_mtu_probing
ip -n ns_client route show          # initcwnd/initrwnd appear ONLY if set; absence = kernel default 10
ip -n ns_server route show
cat /proc/sys/net/core/default_qdisc  # global, not per-netns (fq_codel here; veth uses noqueue regardless)
```

What they mean for the measurements:

- **initcwnd = 10 segments** (`TCP_INIT_CWND`, RFC 6928) unless the route says
  otherwise. With MTU 1500 and timestamps on, MSS = 1448 B payload
  (1460 without timestamps), so the server's first flight can carry at most
  **10 × 1448 = 14,480 B** before waiting an RTT for ACKs. This threshold is the
  mechanism behind the PQ cost: X25519MLKEM768 + ECDSA chain fits (< 5 KB),
  ML-DSA-44 chains (~2.4 KB signature + ~1.3 KB key per cert) do not once the
  chain is 2–3 deep. Record `initcwnd_segments=10`, `mss_bytes` (from
  `TCP_INFO.tcpi_snd_mss` if the Rust side exposes it, else derived),
  `first_flight_capacity_bytes = initcwnd*mss`.
- **initrwnd**: Linux's initial advertised window (64240 with default
  `tcp_rmem[1]=131072`) exceeds `initcwnd*MSS`, so cwnd, not rwnd, binds.
- `tcp_slow_start_after_idle=1`: irrelevant for a single fresh handshake; record.
- `tcp_fastopen=1` = client-side TFO possible only if the application opts in;
  Rust `std::net::TcpStream` does not → **TFO is not in play**; record as
  `tfo_used=false`.
- `tcp_congestion_control=cubic`: keep. **Do not switch to BBR** — BBR enables
  internal TCP pacing, which spreads a 10-segment flight over ~half an RTT and
  would change handshake times. Cubic without an `fq` qdisc does not pace
  (`sk_pacing_status` stays NONE).
- `tcp_autocorking=1` + Nagle: set `TCP_NODELAY` in the Rust processes so the
  boundaries of rustls' `write_tls()` calls are not merged by Nagle. netem
  calls `skb_orphan_partial()` on delayed skbs (**VERIFIED**), so emulated
  delay does **not** trigger autocorking/TSQ back-pressure the way a real
  device queue would — realistic and worth one sentence in the metadata.
- **TCP metrics cache** (`tcp_no_metrics_save=0`): the kernel caches per-peer
  RTT (and reordering) across connections and seeds the **first data RTO** of
  a new connection from the cached RTT (**VERIFIED** `tcp_init_metrics`; ssthresh
  is *not* restored because `tcp_no_ssthresh_metrics_save=1` by default). This
  couples trials to their predecessors in the loss cells. Two clean options,
  both a *state reset* rather than a tuning change:
  `ip -n ns_client tcp_metrics flush && ip -n ns_server tcp_metrics flush`
  before each trial (`ip tcp_metrics {show|flush}` **VERIFIED** in `ip help`), or
  `sysctl -w net.ipv4.tcp_no_metrics_save=1` in both namespaces at setup.
  Recommend the per-trial flush (leaves sysctls untouched) and record
  `tcp_metrics_policy='flush_per_trial'`. Flag this to the user as the one
  deliberate deviation from "record only".
- `tcp_ecn=2` (accept, don't request) → no ECN negotiation; netem `ecn` not used.
- Recommend the Rust side also record `TCP_INFO` at handshake end on both
  sockets (`tcpi_total_retrans`, `tcpi_snd_mss`, `tcpi_snd_cwnd`, `tcpi_rtt`,
  `tcpi_rto`) — the only exact retransmission count given §3.4's tap limitation.

## 10. WSL2-specific caveats

- `/run` is tmpfs (**VERIFIED**); `/run/netns` is created and turned into a
  shared bind mount by the first `ip netns add` (**VERIFIED** `netns_add`).
  Works under WSL2 with systemd (systemd is PID 1 here). `wsl --shutdown`
  wipes `/run` → all namespaces vanish. That is fine: setup is idempotent and
  recreates from scratch; never assume they persist.
- Fresh namespaces have `lo` **DOWN**: `ip -n NS link set lo up` is required
  (standard kernel behaviour, not WSL-specific).
- The Microsoft kernel ships `sch_netem.ko` etc. as modules in
  `/lib/modules/$(uname -r)/kernel/net/sched/` (**VERIFIED** present) and the
  kernel autoloads them via `request_module` when `tc` asks for the qdisc kind
  (**VERIFIED** sch_api.c) — no manual `modprobe` needed, but `check-env`
  should treat `Error: Specified qdisc kind is unknown.` as "netem module
  missing" and stop.
- Timers: `HIGH_RES_TIMERS=y`, clocksource `tsc`; netem's watchdog is an
  hrtimer, so delay granularity is microseconds even though `HZ=250`.
  **UNVERIFIED**: Hyper-V timer latency on this host; the baseline RTT and the
  `mdev` of the 0-jitter cells quantify it — store them.
- AppArmor is compiled in but **disabled at boot** (`enabled=N`); Ubuntu's
  tcpdump profile does not apply. (`/sys/kernel/security` is not even mounted.)
- Root-ns `eth0` MTU is **1280** (WSL2 NAT mode). veth defaults to 1500
  independently, but this is why the harness sets and verifies 1500 explicitly
  and never copies MTU from an existing device.
- WSL2 "mirrored" networking mode (`.wslconfig networkingMode=mirrored`) is
  **not** in use here (eth0 has a 172.22.x NAT address). Namespaces are a pure
  kernel feature and should work in either mode (**UNVERIFIED** for mirrored).
- Docker is installed (`docker0` present, user in `docker` group). Its iptables
  rules live in the root namespace; new namespaces start with empty netfilter
  tables, so there is no interference with traffic inside the veth pair.
- `sudo` is sudo-rs (§8). No `requiretty`; password prompt needs a TTY.
- No `/etc/netns/` directory exists (**VERIFIED**), so `ip netns exec` performs
  no `/etc` bind mounts — resolv.conf etc. are inherited unchanged.

## 11. Minimal end-to-end self-test (the `check-env` implementation)

Run manually as `sudo bash pqbench-selftest.sh`, or drive the same sequence
from `check-env` through the command runner. Uses throwaway names so it never
collides with a running sweep. Expected results are given as comments.

```bash
#!/usr/bin/env bash
set -euo pipefail
NSC=pqb_st_c; NSS=pqb_st_s; DC=stc; DS=sts
MC=02:50:51:ee:00:01; MS=02:50:51:ee:00:02
cleanup() { ip netns del $NSC 2>/dev/null || true; ip netns del $NSS 2>/dev/null || true; }
trap cleanup EXIT
cleanup

# 0. tools present
for t in ip tc ethtool ping tcpdump; do command -v $t >/dev/null || { echo "MISSING: $t"; exit 2; }; done

# 1. namespaces + veth directly inside them, MTU 1500, fixed MACs
ip netns add $NSC; ip netns add $NSS
ip link add $DC address $MC mtu 1500 netns $NSC type veth peer name $DS address $MS mtu 1500 netns $NSS
ip -n $NSC link set dev $DC mtu 1500; ip -n $NSS link set dev $DS mtu 1500
ip netns exec $NSC sysctl -q -w net.ipv6.conf.all.disable_ipv6=1
ip netns exec $NSS sysctl -q -w net.ipv6.conf.all.disable_ipv6=1
ip -n $NSC link set lo up; ip -n $NSS link set lo up
ip -n $NSC addr add 10.99.0.1/24 dev $DC; ip -n $NSS addr add 10.99.0.2/24 dev $DS
ip -n $NSC link set $DC up; ip -n $NSS link set $DS up
ip -n $NSC -j link show dev $DC | grep -q '"mtu":1500' || { echo "MTU not 1500"; exit 1; }

# 2. offloads off + static neighbours
ip netns exec $NSC ethtool -K $DC tso off gso off gro off tx off
ip netns exec $NSS ethtool -K $DS tso off gso off gro off tx off
ip netns exec $NSC ethtool -k $DC | grep -E '^(tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|tx-checksumming): off' | wc -l | grep -qx 4 || { echo "offloads still on"; exit 1; }
ip -n $NSC neigh replace 10.99.0.2 lladdr $MS dev $DC nud permanent
ip -n $NSS neigh replace 10.99.0.1 lladdr $MC dev $DS nud permanent

# 2b. ONE SEGMENT PER SKB (mandatory; ethtool alone does NOT achieve this -- see 2.3).
#     netem drops whole skbs, so a two-segment skb makes every "per-packet" drop remove 2 MSS.
ip netns exec $NSC sysctl -q -w net.ipv4.tcp_min_tso_segs=1
ip netns exec $NSS sysctl -q -w net.ipv4.tcp_min_tso_segs=1
ip -n $NSC link set dev $DC gso_max_segs 1
ip -n $NSS link set dev $DS gso_max_segs 1
ip netns exec $NSC sysctl -n net.ipv4.tcp_min_tso_segs | grep -qx 1 || { echo "tcp_min_tso_segs did not take"; exit 1; }
ip -n $NSC -d -j link show dev $DC | grep -q '"gso_max_segs":1' || { echo "gso_max_segs did not take"; exit 1; }
# NOTE: only `ip -d -j` prints gso_max_segs; the plain `ip -j link show` does not.

# 3. baseline RTT (expect avg well under 1 ms)
ip netns exec $NSC ping -n -q -c 10 -i 0.1 -W 2 10.99.0.2

# 4. netem module + arithmetic: 25 ms each way -> expect rtt avg ~ 50.1 ms
tc -n $NSC qdisc replace dev $DC root netem limit 1000 delay 25000us
tc -n $NSS qdisc replace dev $DS root netem limit 1000 delay 25000us
tc -n $NSC -s -j qdisc show dev $DC | grep -q '"kind":"netem"' || { echo "netem not installed"; exit 1; }
ip netns exec $NSC ping -n -q -c 20 -i 0.1 -W 2 10.99.0.2

# 5. loss: 20% on the client->server direction only -> expect ~20% packet loss and drops>0
tc -n $NSC qdisc replace dev $DC root netem limit 1000 delay 25000us loss random 20%
ip netns exec $NSC ping -n -q -c 50 -i 0.02 -W 2 10.99.0.2 || true
tc -n $NSC -s -j qdisc show dev $DC      # "drops" should be ~10

# 6. removal returns to noqueue (the 'handle of zero' error on a second del is expected)
tc -n $NSC qdisc del dev $DC root; tc -n $NSS qdisc del dev $DS root
tc -n $NSC -j qdisc show dev $DC | grep -q '"kind":"noqueue"' || { echo "netem leaked"; exit 1; }
tc -n $NSC qdisc del dev $DC root 2>&1 | grep -q 'handle of zero' && echo "second del: already clean (expected)"

# 7. tcpdump readiness + frame-size check (>1514 means offloads are still on)
PCAP=/tmp/pqb_selftest.pcap; rm -f $PCAP
ip netns exec $NSC tcpdump -i $DC -s 0 -n -U --immediate-mode -Z root -w $PCAP 'tcp and port 9000' 2>/tmp/pqb_td.err &
TD=$!
for i in $(seq 1 50); do grep -q 'listening on' /tmp/pqb_td.err && break; sleep 0.1; done
grep -q 'listening on' /tmp/pqb_td.err || { echo "tcpdump not ready"; exit 1; }
ip netns exec $NSS python3 -c 'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("10.99.0.2",9000));s.listen(1);c,_=s.accept();c.sendall(b"x"*1048576);c.close()' &
sleep 0.3
ip netns exec $NSC python3 -c 'import socket;s=socket.create_connection(("10.99.0.2",9000));n=0
while True:
    b=s.recv(65536)
    if not b: break
    n+=len(b)
print("received",n)'
sleep 0.3; kill -INT $TD; wait $TD || true; cat /tmp/pqb_td.err
python3 - "$PCAP" <<'EOF'
import struct, sys
f = open(sys.argv[1], 'rb'); hdr = f.read(24); magic = struct.unpack('<I', hdr[:4])[0]
assert magic in (0xa1b2c3d4, 0xa1b23c4d), hex(magic)
mx = n = 0
while True:
    rh = f.read(16)
    if len(rh) < 16: break
    _, _, caplen, ln = struct.unpack('<IIII', rh); f.seek(caplen, 1); n += 1; mx = max(mx, ln)
print(f"frames={n} max_frame={mx} -> {'OK' if mx <= 1514 else 'FAIL: offloads active'}")
EOF
```

**Step 8 — drop granularity** (the check that would have caught the 2-MSS
super-packet bug). A frame-size check cannot see it: segmentation happens after
the qdisc, so the surviving frames are a legal 1514 B. Drive ~1 MiB **each way**
through a 5 %-loss link, capture on `$DC` (post-qdisc for client→server,
post-drop for server→client, so both directions' holes are in the one capture)
and classify the FIRST-PASS sequence holes: under honest per-packet loss almost
every hole is 1 MSS and multi-MSS holes are ~p times rarer; with super-packets
every hole is a multiple of the MSS. `pqbench check-env --full` implements this
(`EnvChecker._selftest_drop_granularity` + the pure `cli.first_pass_gaps`), so
run it as root after any kernel or WSL upgrade.

Negative control worth running once: repeat step 7 **without** step 2 — you
should see `max_frame` in the tens of kilobytes. That demonstrates the failure
mode `check-env` guards against. The equivalent negative control for step 8 is
`sysctl -w net.ipv4.tcp_min_tso_segs=2` (the kernel default) with
`gso_max_segs` left at 65535: the holes become 2 MSS while `max_frame` stays
1514 — which is exactly how the bug survived for a whole dataset.

## 12. Python design notes (netns.py / capture.py)

- **Injectable runner.** `class CommandRunner(Protocol)` with
  `run(argv, *, check=True, timeout=None) -> CompletedProcess[str]` and
  `popen(argv, *, stdout, stderr, start_new_session=True) -> Popen[str]`.
  `SubprocessRunner` is the real one; `FakeRunner` records argv and returns
  canned stdout/stderr/returncode keyed by argv prefix. Everything that
  *builds* commands is a pure function (`NetnsCommands.create_veth(...)`,
  `NetemCommands.replace(profile, dev)`, `PingCommand.build(...)`,
  `TcpdumpCommand.build(...)`) returning `list[str]`, so tests assert exact
  argv without root.
- **NetworkProfile**: frozen dataclass `latency_ms, jitter_ms, loss_pct, mtu,
  bandwidth_mbit=None`; `__post_init__` validates `jitter_ms <= latency_ms`,
  `0 <= loss_pct < 100`, `mtu == 1500` for this build; `profile_id` = short
  hash of the canonical field tuple.
- **NetemController**: computes `per_direction_delay_us = round(latency_ms*500)`,
  `per_direction_jitter_us = round(jitter_ms*500)`, `loss_pct` unchanged,
  `rate` = bandwidth or `1gbit` if jitter>0; exposes `configured_rtt_ms`
  (= `latency_ms`), `loss_model`, `loss_pct_e2e_roundtrip`, `jitter_model`,
  `rtt_jitter_std_ms`, and `read_counters(dev) -> (packets, drops)` from
  `tc -n NS -s -j qdisc show dev DEV`. `__enter__`: `replace` on both ends
  then `verify()`; `__exit__`: `del` both (tolerate "handle of zero") then
  assert `noqueue`.
- **NamespaceManager**: `__enter__`: cleanup → create → mtu → ipv6 off → lo up →
  addrs → up → offloads → neighbours → verify JSON (mtu/flags/address/qdisc);
  `__exit__`: kill registered children → cleanup. Exposes
  `client_exec_prefix = ["ip","netns","exec","ns_client"]`, likewise for server,
  and `snapshot_tcp_sysctls(ns) -> dict`.
- **PacketCapture**: `__enter__` starts tcpdump via the runner, waits for
  readiness; `stop()` implements §6.3 and returns `CaptureSummary(captured,
  received_by_filter, dropped_by_kernel, max_frame_len, arp_frames, icmp_frames)`.
- **RttVerifier**: builds the ping argv, parses with the regexes in §4, applies
  the tolerance rule, returns `RttMeasurement(min, avg, max, mdev, tx, rx,
  loss_pct, n)` plus `ok: bool` and `reason: str`.
- Canned outputs for `FakeRunner` should be copied verbatim from §1.2 (link
  JSON), §3.7 (qdisc JSON), §4 (ping text) and §6.2/6.3 (tcpdump stderr).

## 13. Open risks and UNVERIFIED items (in priority order)

1. **Nothing in this document has run as root.** The self-test in §11 is the
   gate; `check-env` must run it (namespaces, netem RTT ≈ 50 ms, loss drops,
   tcpdump readiness, max frame ≤ 1514, **and the drop-granularity check: ~1 MiB
   each way through a 5 %-loss link, first-pass sequence holes must be 1 MSS,
   not a multiple**) before any sweep.
2. `netns` inside veth `peer` options at creation — has a documented fallback (§1.1).
3. Hyper-V timer latency: baseline RTT and 0-jitter `mdev` are unknown; the
   tolerance `max(2 ms, 10%)` assumes sub-millisecond noise. Measure and widen
   with evidence, never silently.
4. netem `seed` support on this kernel build (only if reproducible loss is wanted).
5. ~~`gso_max_segs 1` fallback — source-verified reasoning, not exercised~~
   **RESOLVED (and the risk was the other way round).** `gso_max_segs 1` is now
   applied unconditionally on both ends alongside `tcp_min_tso_segs=1` in both
   namespaces, and both are read back at setup (`ip -d -j link show`,
   `sysctl -n`) — setup fails loudly if either did not take. What was actually
   unverified was §2.1's assumption that the ethtool features alone bound the
   skb to one segment; that assumption was false and cost a dataset (§2.3).
   ethtool stays mandatory and the pcap max-frame check stays on; neither can
   see the drop granularity, so `check-env --full` measures it directly.
6. sudo-rs behaviours (`--preserve-env=`, HOME handling): the design avoids
   depending on them by passing explicit paths/uids via argv.
7. Trial coupling through the TCP metrics cache unless the per-trial
   `tcp_metrics flush` (or `tcp_no_metrics_save=1`) is adopted — decide and record.
8. pcap timing semantics: the egress tap is **after** the qdisc (`xmit_one` →
   `dev_queue_xmit_nit`, **VERIFIED** `net/core/dev.c`), so outbound frames in the
   client pcap are stamped *after* the client-side netem delay; a
   request→response gap in the pcap is ~one-way delay + server time, **not**
   the RTT. Rust `Instant` timers are the timing authority; the pcap is for
   sizes, counts, order and retransmission hints. Document this in the
   analysis code so nobody "validates" the RTT from pcap gaps.
9. netem-dropped packets never appear in any pcap (§3.4); retransmission
   counts must come from netem `drops` deltas and `TCP_INFO`, not the pcap alone.
