# MOVING-TO-MAC.md — the final handoff: continuing `pqbench` from a Mac

**What this is:** the operational handoff for picking this project up on a Mac. It says what runs on
macOS, what cannot, exactly how to reach the existing Linux measurement box from the Mac over
Tailscale, what the alternatives cost you, and what to do first when you sit down.

**Who it is for:** you, on day one, on a machine that has never seen this repository.

**Companion documents.** `docs/SETUP-MACOS.md` is the *reference* for the macOS side — platform
detail, per-option trade-offs, the register of unverified claims. This document is the *route*: do
these things, in this order. `docs/SETUP-WSL.md` is the reference environment, and every dataset
that exists was produced on it. `docs/HANDOFF.md` is the engineering state of the project.

---

## Read this first: what the project is, and what is still yours to build

> **The baseline is the headline.** The contribution that exists today is a measurement rig and the
> baseline it produced: that a post-quantum ClientHello which crosses the MTU boundary and splits
> into two segments pays a retransmission penalty a classical one never pays (8.50 % → 11.93 %,
> +3.43 pp, `docs/RESULTS-CLIFF.md`), because the ClientHello is the one flight in a TLS 1.3
> handshake that cannot use fast retransmit and so falls back to a timer.
>
> **The retransmission-timeout arm in `results-arms.db` is a WORKED EXAMPLE, not the contribution.**
> It exists to prove that this harness can evaluate an intervention against an interleaved control,
> with a kill switch, and report an effect with a confidence interval. It is scaffolding and
> proof-of-capability. It must never be presented as the project's answer.
>
> **The optimisation is yours to design and build.** Everything here — the rig, the baseline, the
> worked example, `docs/ADDING-AN-OPTIMISATION.md` — exists so that when you have an idea you can
> measure it in an afternoon instead of a month. Keep the baseline and the optimisation separate in
> every document, every database and every claim.

---

## 0. The hard constraint, stated once, plainly

**The sweep cannot run on macOS. Not with a flag, not with a patch, not with Homebrew.**

`pqbench` measures packet-level TLS behaviour by putting two **Linux network namespaces** on either
end of a **`veth` pair**, shaping both egress paths with **`tc`'s `netem` qdisc**, and tapping the
wire with **`tcpdump` inside one of those namespaces**. It then sets **`net.ipv4.*` sysctls per
namespace** and pins **`gso_max_segs` per device** so that one netem drop removes exactly one TCP
segment — the guard without which the whole measurement is wrong by a factor of 1.6.

macOS has no namespaces, no `veth`, no `netem`, no `ethtool`, and no `net.ipv4.*`. Its shaper
(`pf`/`dummynet`) is a different mechanism in a different place in the stack with no per-qdisc drop
counters. There is no porting story here, and nobody should go looking for one.

**A Mac is a first-class development and analysis machine for this project and a zero-class
measurement machine.** Everything downstream of the SQLite database works natively. Everything
upstream of it needs a Linux kernel you control.

So the shape of the answer is: **edit, read, analyse and plot on the Mac; measure on Linux over the
network.** §2 is how.

---

## Table of contents

- [1. What works natively on macOS / what does not](#1-what-works-natively-on-macos--what-does-not)
- [2. The recommended setup: the Windows box as a remote measurement box over Tailscale](#2-the-recommended-setup-the-windows-box-as-a-remote-measurement-box-over-tailscale)
- [3. Alternatives, if that machine is unavailable](#3-alternatives-if-that-machine-is-unavailable)
- [4. The workflow: edit on the Mac, run on Linux](#4-the-workflow-edit-on-the-mac-run-on-linux)
- [5. First-day checklist on the Mac](#5-first-day-checklist-on-the-mac)
- [6. First thing on the measurement box, every time: the segmentation validity gate](#6-first-thing-on-the-measurement-box-every-time-the-segmentation-validity-gate)
- [7. Register of what this document could not verify](#7-register-of-what-this-document-could-not-verify)

---

## 1. What works natively on macOS / what does not

"Natively" = on macOS, no VM, no container. Every row was checked by reading the code in this
repository and, where the row is about Linux behaviour, by running it on the reference machine.
macOS *execution* was not available; §7 lists every row that is therefore reasoned rather than
observed.

| Capability | Natively on macOS | Evidence / notes |
|---|---|---|
| `git clone`, editing, reading the docs and the YAML grids | **Yes** | Nothing in the repo is path-sensitive to Linux. 128 tracked files, 16 MB — of which 9.3 MB is the three compressed datasets, so 6.6 MB of source, docs and fixtures. |
| `cargo build --release` of `pqbench-core` | **Yes** | `src/tcpinfo.rs` is split into `#[cfg(target_os = "linux")]` / `#[cfg(target_vendor = "apple")]` / fallback `platform` modules; `src/rto.rs` carries `RTO_MIN_US_SUPPORTED = cfg!(target_os = "linux")` and a `cfg`-gated `socket()` flags path. `docs/DESIGN.md` §13.32 is the decision entry. §1.1. |
| `pqbench-core list-groups` | **Yes** | Pure crypto-provider introspection: no sockets, no kernel features. Should report all four kex configs and both certificate profiles available, exactly as on Linux. |
| `pqbench-core gen-certs` / `pqbench generate-certs` | **Yes** | `rcgen` + `aws-lc-rs`. ECDSA-P256 and ML-DSA-44 are *provider* features, not OS features. |
| `pqbench-core server` / `client` over `127.0.0.1` | **Yes, functionally** | A real TLS 1.3 handshake, real byte counts, real `Instant` timings. **`tcp_info.total_retrans` is `null`** — see §1.1. Never a benchmark: SPEC §2 forbids benchmarking over loopback. |
| `cargo test --release` | **Yes — 52 of 59 tests run on macOS, and all should pass** | 59 `#[test]`s exist; **7** are `#[cfg(target_os = "linux")]` and **1** is `#[cfg(not(target_os = "linux"))]`, so **Linux runs 58 and macOS runs 52**. The Linux-only ones are *not run* rather than failing. §1.2. |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | **Yes** | Clippy needs the crate to type-check, so it depends on the same portability change. |
| Python venv + `pip install -e '.[test]'` | **Yes**, and easier than on Ubuntu 26.04 | Homebrew and python.org Pythons have a working `ensurepip`, so the `get-pip.py` bootstrap of `SETUP-WSL.md` §5 is unnecessary. |
| The full Python test suite | **Yes — 873 pass, 5 skip** on a fresh clone | 878 tests pass on Linux (verified: `878 passed in 61.41s`). Exactly 5 need the built binary **and** generated certificates. See §1.3. |
| `pqbench check-env` | **Runs, exits 1** | A useful inventory. Expect `tools` and `netem module` to FAIL and `kernel config` to SKIP. Detail in `SETUP-MACOS.md` §2.6. |
| `pqbench check-env --full` | **No** | Its entire purpose is the root-only `tc … netem` gate, the namespace self-test and the drop-granularity measurement. |
| `pqbench sweep --dry-run` | **Yes** | Plans the grid and prints the duration estimate. Needs no root, no `ip`, no built core. |
| `pqbench sweep`, `pqbench smoke` | **No** | `ip netns`, `veth`, `tc netem`, `ethtool -K`, `sysctl net.ipv4.*`, namespaced `tcpdump`. Six independently fatal dependencies; `SETUP-MACOS.md` §3 enumerates them. |
| `pqbench init-db`, `pqbench list-runs` | **Yes** | Stdlib `sqlite3` only. |
| `pqbench analyse` (five figures + `--arms` for the sixth; PNG + SVG + tidy CSV each) | **Yes** | `pqbench/analysis/` is pure Python — `matplotlib` Agg + `numpy`, **zero** `subprocess` imports and **zero** `shutil.which` calls (verified by grep over `analysis/`, `dashboard/`, `storage/`). |
| `pqbench watch` (live dashboard) | **Yes** | Stdlib `http.server` + read-only `sqlite3`. `--open` works better than on WSL2, which usually has no browser handler. |
| `pqbench watch --demo` | **Yes** | `pqbench/dashboard/demo.py` synthesises a run into a temporary database. No core binary, no sweep, no root, no dataset. |
| Reading and analysing all three datasets | **Yes** | `data/run1-results.db.gz`, `data/cliff-results.db.gz`, `data/arms-results.db.gz` are committed (4.8 / 1.5 / 2.9 MB gzipped). §4.3. |
| `sqlite3` CLI against a dataset | **Yes**, and better than on the reference box | macOS ships `sqlite3`; the WSL2 box currently does **not** have it installed (verified: `which sqlite3` fails there). On the box, use `.venv/bin/python -c "import sqlite3; …"`. |
| `scripts/wsl-expose.ps1` | N/A | Windows-only, and unnecessary from a Mac. |

### 1.1 The Rust core builds on macOS now — and what that costs you

A portability change to `pqbench-core` landed for exactly this handoff. What it does:

* **`src/tcpinfo.rs` is `cfg`-gated into three `platform` modules.** On Linux, `getsockopt(SOL_TCP,
  TCP_INFO)` as before. On Apple targets, `getsockopt(IPPROTO_TCP, TCP_CONNECTION_INFO)`. On
  anything else, nothing.
* **Every field of `TcpInfoSummary` became `Option<u32>`.** `None` means *this kernel did not report
  it* and is never a stand-in for zero. On Linux every field is populated, so the emitted JSON is
  unchanged and `SCHEMA_VERSION` stays 2.
* **On Apple, exactly one field is mapped: `snd_mss` ← `tcpi_maxseg`.** Everything else is refused on
  purpose, and the reasoning is in the module's own doc comment. The refusals that matter:

  | field | why it is `None` on macOS |
  |---|---|
  | `total_retrans`, `retrans`, `lost` | Darwin has **no retransmitted-segment counter at all**. The nearest field, `tcpi_txretransmitbytes`, counts BYTES. Dividing by an MSS would invent the number. |
  | `snd_cwnd` | Linux counts the congestion window in **segments**, Darwin in **bytes**. Same name, different quantity — a silent factor-of-MSS error. |
  | `rtt_us`, `rttvar_us`, `rto_us` | Apple documents `tcpi_srtt`/`tcpi_rttvar`/`tcpi_rto` in **milliseconds**, not the microseconds these fields are named for. A unit that is only probably right is a silent 1000× error. |
  | `dsack_dups`, `total_rto`, `total_rto_time_ms`, `total_rto_recoveries` | Linux `tcp_info` extensions (4.18 and 6.9). No Darwin counterpart exists. |

* **`src/rto.rs` gained `pub const RTO_MIN_US_SUPPORTED: bool = cfg!(target_os = "linux")`.** The
  option number `TCP_RTO_MIN_US = 45` is Linux's; on Darwin it is unassigned. Off Linux,
  `read_rto_min_us` returns `None` and `set_rto_min_us` fails loudly, so the `rto_low` arm refuses
  to run rather than silently running at the kernel default and poisoning the comparison. The
  `base` arm — the control, and the arm every published measurement uses — performs no `setsockopt`
  and is unaffected.
* **`connect_with_floor`'s `socket()` call is `cfg`-split too.** `SOCK_CLOEXEC` and `SOCK_NONBLOCK`
  are Linux/*BSD extensions to `socket(2)`'s type argument and **do not exist for Apple targets in
  `libc` 0.2.189** — verified by grepping the vendored crate: both appear under `linux_like`,
  `freebsdlike`, `openbsd`, `netbsd`, `hurd` and `cygwin`, and neither under `unix/bsd/apple/`.
  Linux keeps the atomic form; off Linux the same two properties are set with `fcntl` immediately
  after the socket exists.
* **It is recorded as a decision:** `docs/DESIGN.md` §13.32.

**What this means for you, and it is the important sentence in this document:**

> **The authoritative retransmission counter is unobtainable on macOS, in principle.**
> `client_tcpi_total_retrans` is the number behind every loss result this project has
> (`docs/DESIGN.md` §13.4 makes it the authoritative loss measurement, because the pcap tap sits
> *after* the client egress qdisc and so never sees a dropped frame). Darwin cannot supply it.
> **No row of any results database may ever come from a Mac.** A Mac build is for functional
> testing and development. A row from one is recognisable by `total_retrans: null`.

The Python side already tolerates this: `trials.client_tcpi_*` are all nullable `INTEGER` columns,
and `pqbench/runner.py` drops `None` entries out of the `tcp_info` dict rather than failing.

### 1.2 The Rust test suite: 58 on Linux, 52 on macOS, all passing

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

Two deliberate non-gates, both worth understanding:

* **`an_impossible_rto_floor_fails_the_trial` runs everywhere.** Off Linux *every* `rto_low` floor is
  impossible, so the trial must fail in exactly the same way — exit 2, `config` — rather than
  silently degrade to the kernel default. That is the same test asserting the same contract on both
  platforms.
* **`assert_success_pair` is `cfg`-split rather than skipped.** On Linux it asserts
  `tcp_info.snd_mss > 0`; off Linux it asserts that `tcp_info["total_retrans"]` is **null** — "a
  retransmission count off Linux must be absent, not derived". Likewise `recovery.applied_us`: the
  Linux default on Linux, `null` elsewhere.

**Verified on the reference Linux box after the change landed:** `46 passed` + `12 passed` = **58**,
`cargo clippy --all-targets -- -D warnings` clean, `cargo fmt --check` clean. **The macOS figure of
52 is counted from the source, not from an executed run** — §7 row 3.

### 1.3 The Python suite on macOS: 873 pass, 5 skip

Verified on the reference Linux box: **878 passed, 0 skipped, 61 s** (`.venv/bin/pytest`).

The suite is built around an injectable `CommandRunner`, so almost nothing touches the real system.
Searched `tests/` for platform dependence; what is there is either faked or tolerant:

* **`tests/test_netns.py` (149 tests, the largest module)** drives `FakeRunner` with recorded
  `ip`/`tc`/`ethtool`/`sysctl` argv and canned output. **No real `ip` or `tc` is ever executed.**
* **`tests/test_capture.py` (66 tests)** runs the pcap analyser over *synthetic* captures built by
  `tests/pcap_synth.py`, and its three "real process" cases put a **fake `tcpdump`** Python script on
  `PATH`; no interface is ever opened.
* **`tests/test_cli.py` (98 tests)** builds a fake `/proc/config.gz` under `tmp_path` and injects it
  through `proc_root=`.
* **`tests/test_commands.py` (37 tests)** does run real subprocesses — only `sys.executable`.
* **`pqbench/analysis/`, `pqbench/dashboard/`, `pqbench/storage/`** contain no `subprocess` import
  and no `shutil.which` call, so all 215 tests over them are OS-agnostic.

**The 5 that skip** are gated by the `core_binary_or_skip` / `certs_or_skip` fixtures in
`tests/conftest.py`, which skip when `pqbench-core/target/release/pqbench-core` or
`fixtures/certs/manifest.json` is absent — and `fixtures/certs/` is gitignored, so on a fresh clone
both are:

| Tests | File |
|---|---|
| 4 | `tests/test_integration_loopback.py` (the whole module) |
| 1 | `tests/test_runner.py::test_real_binary_loopback_trial` |

After `make build-core && make certs` on the Mac, all 878 should run — those five drive real
handshakes over `127.0.0.1` with namespaces disabled (`LoopbackEnvironment`) and capture off, so no
root and no Linux feature is needed, and none of them asserts on `tcp_info`.

**Two tests assert on the real machine rather than on fakes**, and are the ones to watch:

* `tests/test_cli.py::test_check_env_real_machine_report` — asserts `rc in (0, 1)` and that the two
  `sudo` hint lines are printed. On macOS `rc == 1`; the stricter branch is guarded by
  `all(shutil.which(t) for t in EnvChecker.REQUIRED_TOOLS)` and `ip`/`tc`/`ethtool` are absent, so it
  does not apply. **Expected to pass.**
* `tests/test_environment.py::test_capture_on_this_machine` — two assertions depend on macOS
  behaviour: `info.cpu_model not in ("", "unknown")` (there is no `/proc/cpuinfo`, so it falls back
  to `platform.processor()`) and, since macOS ships `tcpdump`,
  `info.tcpdump_version.startswith("tcpdump version")`. Both are *expected* to hold; both are in §7.
  The `/sys/class/power_supply` branch correctly yields `ac_power == "unknown"`, and `initcwnd`
  falls back to its default of 10 when `ip route show` cannot run — verified by reading
  `pqbench/environment.py`.

---

## 2. The recommended setup: the Windows box as a remote measurement box over Tailscale

**Do this one.** It is the only option that keeps producing datasets *comparable to the three you
already have*, because it is literally the machine that produced them — same CPU, same kernel, same
crypto assembly path, same hypervisor. Every alternative in §3 changes at least three of those at
once, and `--resume` will refuse to touch an existing run on any of them (`SETUP-MACOS.md` §8).

### 2.1 What is already true on that machine (verified from inside WSL2)

| Fact | Verified how |
|---|---|
| Ubuntu **26.04 LTS**, kernel `6.18.33.2-microsoft-standard-WSL2` | `/etc/os-release`, `uname -r` |
| **systemd is PID 1** and healthy | `/etc/wsl.conf` has `[boot] systemd=true`; `ps -p 1 -o comm=` → `systemd`; `systemctl is-system-running` → `running` |
| Default WSL user is `heliosfr`; hostname is `helios01k` | `/etc/wsl.conf` `[user] default=heliosfr`; `hostname` |
| WSL2 is in **NAT mode**: `eth0` `172.22.249.226/20`, gateway `172.22.240.1` | `hostname -I`, `ip route show` |
| **Tailscale runs on the Windows host and is reachable from inside WSL2** | `ping 100.90.4.96` from WSL2 answers in 0.25 ms, TTL 127; `/etc/resolv.conf` carries `search tail1bc0d5.ts.net`, the tailnet's MagicDNS suffix |
| **Tailscale is NOT installed inside WSL2** | `which tailscale tailscaled` → nothing |
| **`openssh-server` is NOT installed and nothing listens on port 22** | `dpkg -l openssh-server` → `un` (not installed); `ss -tlnp` shows only the WSL DNS stubs and one `127.0.0.1:8787` dashboard |
| `tailscaled` can use the **kernel** TUN device here (no userspace-networking fallback) | `/dev/net/tun` exists (`crw-rw-rw- 10, 200`), `tun` is `Live` in `/proc/modules`, `CONFIG_TUN=m` in `/proc/config.gz` |
| `tmux`, `screen`, `rsync`, `git`, `gunzip` are installed; **`sqlite3` CLI is not** | `which` |
| The harness itself is healthy: `check-env` → **9 passed, 0 warnings, 1 skipped, 0 failed**, exit 0 | `.venv/bin/python -m pqbench check-env` |
| 878 Python tests pass; 58 Rust tests pass at `HEAD` | `.venv/bin/pytest`; `cargo test --release` |
| Rust 1.98.1, Python 3.14.4 in `.venv`; repo 2.1 GB, of which `pqbench-core/target/` is 1.4 GB | `rustc --version`, `.venv/bin/python --version`, `du -sh` |

So there are exactly two things missing: **an SSH server**, and **a Tailscale node inside WSL2**.

> **On the two identifiers in that table.** `100.90.4.96` and `tail1bc0d5.ts.net` are the Windows
> host's tailnet address and the tailnet's MagicDNS suffix. They are **not credentials** — nothing
> reaches them without a node key that is not in this repository, and the address is CGNAT space that
> does not route on the public internet — but they do identify a private network. This repository is
> private; **if it is ever published, replace both with placeholders**, along with the `heliosfr`
> username in the `ssh` examples. No auth key, token, private key or password appears anywhere in this
> document, and none should ever be added to it: `tailscale up` prints a login URL to authenticate
> interactively, and SSH here is public-key only.

### 2.2 Why Tailscale *inside* WSL2 rather than port-forwarding from Windows

WSL2 in NAT mode is behind the Windows host's NAT. Reaching a WSL2 port from outside normally means
`netsh interface portproxy` rules on Windows, which is what `scripts/wsl-expose.ps1` does — and those
rules break every time WSL2's `eth0` address changes, which is every boot.

Running `tailscaled` **inside** WSL2 sidesteps all of it. The WSL2 distro becomes its own tailnet
node with its own stable `100.x.y.z` address; `tailscaled` establishes the tunnel *outbound*, so NAT
is irrelevant and inbound SSH to that address just works. **No Windows-side configuration at all.**

### 2.3 On the WSL2 box: install and enable SSH

Run these inside a WSL2 shell as `heliosfr`. `sudo` needs a password on this machine (there is no
`NOPASSWD` rule — `SETUP-WSL.md` §9.3), so run them interactively, not from a script.

```bash
sudo apt update
sudo apt install -y openssh-server

# systemd is PID 1 here, so this is the normal systemd dance
sudo systemctl enable --now ssh
systemctl is-active ssh          # -> active
ss -tlnp | grep ':22'            # -> LISTEN on 0.0.0.0:22 and [::]:22
```

Harden it before it is reachable from anywhere. Keys only, no passwords:

```bash
sudo install -d -m 0755 /etc/ssh/sshd_config.d
sudo tee /etc/ssh/sshd_config.d/10-pqbench.conf >/dev/null <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
EOF
sudo systemctl restart ssh
```

> **Do not restart `ssh` from inside an SSH session you depend on** until you have confirmed key
> login works from a second terminal. Do this part from a local WSL shell.

### 2.4 On the WSL2 box: install Tailscale inside WSL2

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo systemctl enable --now tailscaled

# --hostname matters: the Windows host is already a tailnet node called helios01k, and without
# this the WSL2 node would be deduplicated to something like helios01k-1.
# --accept-dns=false matters: WSL2 regenerates /etc/resolv.conf on every boot, so letting
# Tailscale manage DNS here just fights WSL. You will reach the box by its 100.x address.
sudo tailscale up --hostname=pqbench-wsl --accept-dns=false

tailscale ip -4                  # note this address; it is stable across reboots
tailscale status
```

If you would rather have MagicDNS names work inside WSL2 too, the alternative is to add
`[network] generateResolvConf = false` to `/etc/wsl.conf`, `wsl --shutdown`, and then drop
`--accept-dns=false`. That gives Tailscale ownership of `/etc/resolv.conf`. It is more moving parts
for no benefit to this workflow, so the recommendation is the flag.

### 2.5 On the WSL2 box: authorise the Mac's key

Generate the key **on the Mac** first (§5 step 1), then:

```bash
# on the Mac
cat ~/.ssh/id_ed25519.pub        # copy this line

# on the WSL2 box
install -d -m 700 ~/.ssh
printf '%s\n' 'ssh-ed25519 AAAA…  you@your-mac' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

Or, once Tailscale is up on both ends and you still have a password path, `ssh-copy-id` from the Mac
does the same thing in one command.

### 2.6 Keeping WSL2 alive when you are not sitting at the Windows machine

**The problem.** The WSL2 VM is not running when Windows boots. It starts when something asks for
it, and — this is the part that surprises people — because `systemd=true` means `systemd` and its
services are always running, the distro does **not** then idle out. So the only gap is *starting* it
after a Windows logon or reboot.

**The fix: a Windows scheduled task at logon.** In an elevated PowerShell on the Windows host:

```powershell
# find the distro's registered name first
wsl -l -v

# then, substituting that name for <Distro>
$action  = New-ScheduledTaskAction -Execute 'C:\Windows\System32\wsl.exe' `
                                   -Argument '-d <Distro> -u root -e /bin/true'
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName 'Start WSL2 for pqbench' `
                       -Action $action -Trigger $trigger -RunLevel Highest
```

`wsl -e /bin/true` exits immediately but leaves the distro booted, `systemd` running, and therefore
`sshd` and `tailscaled` listening. Verify after a reboot by SSHing in from the Mac.

**The low-tech alternative:** leave one WSL2 terminal open on the Windows machine. Same effect, zero
configuration, and it does not survive a reboot.

**Three things that still kill the connection, and cannot be configured away:**

1. **`wsl --shutdown`.** Destroys the VM, and with it every network namespace — which matters
   mid-sweep, not just for SSH (`SETUP-WSL.md` §15.1).
2. **Windows sleep, hibernate, or a reboot** without the scheduled task above.
3. **The Windows host losing its network,** which takes the tailnet with it.

None of these are silent: the SSH session drops. Run every sweep inside `tmux` (§4.2) so a dropped
session is an inconvenience rather than three lost hours.

### 2.7 Verify from the Mac

This is the acceptance test for §2. Run it from the Mac, in order:

```bash
# 1. the tailnet can see the box
tailscale status | grep pqbench-wsl

# 2. it answers on the Tailscale address (substitute the 100.x from `tailscale ip -4`)
ping -c 3 100.x.y.z

# 3. key-only SSH works, non-interactively
ssh -o BatchMode=yes heliosfr@100.x.y.z 'hostname; uname -r'
# expect:  helios01k
#          6.18.33.2-microsoft-standard-WSL2

# 4. the harness is where you left it, and healthy
ssh heliosfr@100.x.y.z 'cd ~/pqbench && .venv/bin/python -m pqbench check-env'
# expect the last line:  check-env: OK (9 passed, 0 warnings, 1 skipped, 0 failed)
```

Give it a name in `~/.ssh/config` on the Mac so nothing else in this document needs an IP address:

```
Host pqbench
    HostName 100.x.y.z
    User heliosfr
    IdentityFile ~/.ssh/id_ed25519
    ServerAliveInterval 30
    ServerAliveCountMax 6
```

From here on, `pqbench` is the host name in every command below.

### 2.8 A lighter alternative: Tailscale SSH

`sudo tailscale up --ssh` makes `tailscaled` itself serve SSH, authenticated by tailnet identity, so
you never install `openssh-server` or manage `authorized_keys`. It needs an `ssh` rule in the
tailnet ACL. It is genuinely simpler for shells.

It is **not** the recommendation here, for one reason: this workflow leans on `rsync` and on
`ssh -L` port-forwarding for the dashboard, and **Tailscale SSH's support for local port forwarding
was not verified while writing this document** (§7). A real `sshd` is known to do both. If you go
the Tailscale SSH route anyway, reach the dashboard by binding it to the Tailscale address instead
(§4.4).

---

## 3. Alternatives, if that machine is unavailable

> **Read this before choosing any of them.** Every option below runs Linux in a virtual machine on
> macOS. That puts netem's high-resolution delay timers, TCP's retransmission timers, and the
> `CLOCK_MONOTONIC` the Rust core reads inside a guest whose vCPUs a hypervisor schedules.
>
> **Running a latency measurement inside nested virtualisation is a timing-fidelity risk.** netem's
> delay is a programmed delay *plus* whatever scheduling latency the guest suffers before the timer
> callback runs and the softirq drains the qdisc — a jittery, host-load-dependent quantity that
> inflates the tail (`fig5_tail_latency`) and widens `fig1`'s p25–p75 band. The baseline's headline
> effect is +3.43 pp against a 95 % CI of ±2.80 pp. Added variance in that range is not cosmetic: it
> is the difference between a result and a null.
>
> **Two mitigating facts, so this is not a panic.** Timings come from `std::time::Instant`
> (`CLOCK_MONOTONIC`), so wall-clock drift and the step corrections that fix it cannot corrupt a
> measurement. And run 1 was itself collected inside a VM — WSL2 is a Hyper-V guest. "It is a VM" is
> not disqualifying. What *is* disqualifying is a guest whose timer behaviour is materially worse
> than the baseline's, and mixing hosts inside one dataset.
>
> **So: if you produce any dataset this way, record it.** Pass
> `--notes "host=lima/vz on <Mac model>, nested virtualisation, timing fidelity unverified"` to
> `pqbench sweep`; it is stored verbatim in `runs.notes`. A dataset that does not say where it came
> from cannot be defended later, and `runs.environment_json` records the guest, not the host.

In **all** of these: keep the repository on the guest's **own** filesystem. `docs/SPEC.md` §1 forbids
the repo on a host-translated filesystem in as many words. A Lima `virtiofs` home mount, a UTM shared
folder and a Docker bind mount of your Mac's `~` are all that same trap in different packaging.
Check inside the guest:

```bash
findmnt -no FSTYPE .      # want ext4/xfs; virtiofs, 9p or fuse means move the repo
```

And in all of them, run the SPEC §1.1 gate **before building anything**:

```bash
sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root && echo NETEM_OK
```

No `NETEM_OK`, no measurement — and no container flag fixes a missing kernel module.

### (a) Lima (or Colima) — a native-arch Ubuntu VM, the lightest local option

```bash
brew install lima
limactl create --name=pqbench --vm-type=vz --cpus=8 --memory=12 --disk=60 template://ubuntu-lts
limactl start pqbench
limactl shell pqbench
```

Then inside the VM, `docs/SETUP-WSL.md` from §3 onward with the WSL-specific parts dropped (no
`wslinfo`, no `.wslconfig`, no `wsl --shutdown`):

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config git python3-venv \
                    iproute2 tcpdump ethtool iputils-ping
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root && echo NETEM_OK
cd ~ && git clone https://github.com/h1kv/pqbench.git && cd pqbench
findmnt -no FSTYPE .                      # must say ext4
make venv && make build-core && make certs
.venv/bin/python -m pqbench check-env
sudo env PYTHONUNBUFFERED=1 "$PWD/.venv/bin/python" -m pqbench check-env --full
.venv/bin/python -m pqbench smoke
```

**For.** Lightest local setup, native architecture, no licence, one-word entry, and Apple's
Virtualization.framework (`vz`) rather than QEMU emulation. Ubuntu ships `sch_netem.ko.zst` in the
base `linux-modules-<ver>-<flavour>` package, not in `-extra`, so netem is normally present.

**Against.** One hypervisor level of unquantified timer jitter. Lima's templates share host
directories over **virtiofs** by default under the `vz` driver, which is the trap above — trust
`findmnt`, not a claim about which paths are shared. Lima instances also tend to have passwordless
`sudo`, which diverges from the reference environment and leaves the `--invoker-uid` / `chown`-back
path less exercised than on the reference machine.

Colima is the same engine with a container-oriented front end. If you want a VM, use Lima directly.

### (b) UTM / Parallels / VMware Fusion — a full Ubuntu VM

Install Ubuntu Server ARM64 (Apple Silicon) or AMD64 (Intel) from an ISO into UTM's *Virtualize*
backend (Virtualization.framework, free), or into Parallels Desktop / VMware Fusion. The guest is
then an ordinary Ubuntu box: follow `SETUP-WSL.md` §3 onward exactly as in (a).

**For.** The most conventional and most predictable Linux — a stock distribution kernel with
`sch_netem` certainly present, real password `sudo` matching the reference environment, and a VM you
can pin CPUs and memory for and leave running for two hours.

**Against.** Heaviest to set up, GUI-driven, Parallels is paid, and the timer-jitter question is
identical to (a). You have not escaped the hypervisor, only changed its packaging.

### (c) Docker or Podman — convenient, and the weakest choice for a dataset

Understand the stack first: **Docker Desktop on macOS is itself a Linux VM.** Containers share that
VM's kernel. So the question is never "does the container support netem" but "does the VM's kernel
have `sch_netem`, and can a container ask for it".

* **Privileges.** Namespaces, `tc`, `ethtool -K` and `tcpdump` need `--privileged`, or at minimum
  `--cap-add=NET_ADMIN --cap-add=NET_RAW`. Autoloading `sch_netem` from inside a container is the
  part that typically needs full privilege, so `--privileged` is the pragmatic answer. Setting
  `net.ipv4.*` sysctls per namespace additionally requires the container to have its own network
  namespace, which `--privileged` gives you.
* **Two `pqbench`-specific gotchas.** You are UID 0 by default, and **`pqbench build-core` and
  `pqbench watch` both refuse to run as root** by design ("refusing to build Rust as root"; "run
  pqbench watch as your normal user; it only reads the database", verified in `pqbench/cli.py`).
  Create an unprivileged user in the image for those two, or run them outside the container.
  `sweep` and `smoke` are fine — they skip the `sudo` re-exec when already root.
* **Filesystem.** A bind mount of your Mac repo lands on virtiofs. Clone inside the container, or use
  a Docker volume.

```bash
docker run --rm -it --privileged ubuntu:24.04 bash
# inside:
apt update && apt install -y iproute2 tcpdump ethtool iputils-ping \
                             build-essential cmake pkg-config git python3-venv curl
tc qdisc add dev lo root netem delay 10ms && tc qdisc del dev lo root && echo NETEM_OK
```

Podman on macOS has the same shape (`podman machine` is a Linux VM) with a different default kernel.
The gate is the only way to know.

**For.** Fastest to try; fine for running the Python suite and for confirming that `sweep` gets off
the ground.

**Against.** A container inside a VM, on an engine tuned for throughput and file sharing rather than
timer fidelity, with a kernel you neither control nor can rebuild. **Not where a dataset you intend
to defend should come from.**

### (d) A cloud Linux box

A bare-metal instance (Hetzner, Equinix, OVH) removes the hypervisor question entirely and is the
only option here that can be *better* than the reference machine on timing grounds. An ordinary
cloud VM does not remove it, but at least it is a stable, idle-able machine you are not also using
as a desktop — no browser, no Spotlight, no laptop thermal throttling.

Set it up exactly as (a) from `SETUP-WSL.md` §3 onward, then use the §4 workflow against it instead
of against `pqbench`. Two practical notes: you need `sudo` with a TTY (so `ssh -t` plus `tmux`, §4.2),
and a two-hour sweep on a metered instance costs real money — `sweep --dry-run` prints the duration
estimate first, so use it.

**For.** The only path that can *eliminate* hypervisor timing risk. Dedicated, idle, and it can run
for hours without your laptop being open.

**Against.** Costs money, is another machine to maintain, and any dataset from it is a *replication*
on independent hardware rather than a continuation of the existing three (§4.5).

### The ranking, in one line

**(remote WSL2 box over Tailscale, §2) > (d) bare metal > (b) full VM ≈ (a) Lima > (c) containers.**
And produce nothing publishable from (c).

---

## 4. The workflow: edit on the Mac, run on Linux

### 4.1 Getting code to the box: git for real work, rsync for the loop

**Git is the default.** The repo is `https://github.com/h1kv/pqbench.git` (private), branch `main`,
and the box already has a clone with `origin` set. So:

```bash
# on the Mac
git add -A && git commit -m "…" && git push origin main

# on the box
ssh pqbench 'cd ~/pqbench && git pull --ff-only'
```

**`rsync` for the tight loop**, when you are iterating on a sweep config and do not want a commit per
attempt. Exclude everything generated — especially the 1.4 GB `target/` and the databases:

```bash
rsync -av --delete \
  --exclude '.venv/' --exclude 'target/' --exclude '__pycache__/' \
  --exclude 'runs/' --exclude '*.db' --exclude '*.db.bak' \
  --exclude 'figures/' --exclude 'fixtures/certs/' --exclude '.git/' \
  ~/pqbench/ pqbench:~/pqbench/
```

> **`--delete` plus a missing `--exclude` will delete the box's databases.** They are gitignored, so
> git will not bring them back. Keep the exclude list above intact, and prefer git when in doubt.

### 4.2 Running a sweep: always inside tmux, always with a TTY

```bash
ssh -t pqbench 'cd ~/pqbench && tmux new -As pqbench'
# then, inside tmux:
.venv/bin/python -m pqbench sweep --config sweep.yaml --db results.db --notes "…"
```

Two reasons this exact shape matters, both verified in the code:

1. **`sweep` re-execs itself under `sudo`, and `sudo` needs a password here.** With no TTY the CLI
   deliberately prints the command and **exits 3** rather than hanging (`SETUP-WSL.md` §9.4). Hence
   `ssh -t`, not `ssh pqbench 'pqbench sweep …'`.
2. **A dropped Wi-Fi connection must not kill a two-hour sweep.** `tmux new -As` attaches if the
   session exists and creates it if not, so reconnecting is the same command. `--resume` exists but
   costs you the interrupted profile block, and it refuses to run if the environment drifted.

Detach with `Ctrl-b d`; reattach with the same `ssh -t` line.

### 4.3 Where the databases live, and pulling results back

**On the box** (all gitignored; `du` figures from the reference machine):

| Path | What | Size |
|---|---|---|
| `~/pqbench/results.db` | run 1 (`run_id` **1**, 15,000 trials, pre-fix) **plus an aborted `run_id` 2 at 4,033 trials** | 80 MB |
| `~/pqbench/cliff.db` | the MTU cliff experiment — **the baseline's strongest result** | 19 MB |
| `~/pqbench/results-arms.db` | the worked example (`base` vs `rto_low`) | 42 MB |
| `~/pqbench/runs/<run_id>/pcaps/` | per-trial captures | ~138 MB for the default grid |
| `~/pqbench-archive/run-arms-pcaps.tar.gz` | the arms run's captures, moved out of the repo so the next sweep cannot overwrite them | 94 MB |

> **Always filter by `run_id`.** `results.db` holds two runs. A query without `WHERE run_id = 1`
> silently mixes 15,000 pre-fix trials with 4,033 from an aborted run.

**In the repo, committed and gzipped** — this is what a fresh Mac clone gets for free, and it is
enough for all analysis:

```bash
cd ~/pqbench
gunzip -k data/run1-results.db.gz  && mv data/run1-results.db  results.db
gunzip -k data/cliff-results.db.gz && mv data/cliff-results.db cliff.db
gunzip -k data/arms-results.db.gz  && mv data/arms-results.db  results-arms.db
```

Note the shipped `run1-results.db.gz` contains only `run_id` 1 — the aborted `run_id` 2 exists on the
box and not in the archive.

**Pulling a fresh dataset back after a sweep:**

```bash
rsync -avz --progress pqbench:~/pqbench/results.db ~/pqbench/results.db
```

Pull the **database**, not `runs/`. Every packet-derived quantity is already a column in `trials`
(the pcaps are needed only to answer a question the columns do not already cover, such as
`RESULTS-ARMS.md` §8.7's probe-versus-timeout question). And **`pcap_path` is derived from `run_id`,
which restarts at 1 in every database**, so a later sweep overwrites an earlier run's captures — the
provenance defect recorded in `docs/RESULTS-CLIFF.md` §5.1. Never re-read a capture through
`pcap_path` without checking its mtime first.

Then analyse natively on the Mac:

```bash
.venv/bin/python -m pqbench list-runs --db cliff.db
.venv/bin/python -m pqbench analyse --run-id 1 --db cliff.db        --out figures/cliff
.venv/bin/python -m pqbench analyse --run-id 1 --db results-arms.db --out figures/arms --arms
```

`--arms` adds `fig6_recovery_arms` and is only meaningful for a run with more than one
`recovery_arm`. Verified on the reference box: `cliff.db` renders five figures (fig2 and fig5 at 90
rows), `results-arms.db` renders six (fig6 at 600 rows), each as PNG + SVG + tidy CSV.

### 4.4 Reaching the dashboard from the Mac

**Two ways. Prefer the first.**

**(a) SSH port-forward — nothing is exposed.**

```bash
# terminal 1, on the Mac
ssh -N -L 8787:127.0.0.1:8787 pqbench

# terminal 2: start it on the box, as your normal user
ssh pqbench 'cd ~/pqbench && .venv/bin/python -m pqbench watch --db results.db --port 8787'
```

Then open `http://127.0.0.1:8787` on the Mac.

**(b) Bind to the Tailscale address — reachable from any device on the tailnet.**

```bash
ssh pqbench 'cd ~/pqbench && .venv/bin/python -m pqbench watch --db results.db --host 100.x.y.z --port 8787'
```

`pqbench watch --help` warns about this in as many words: *"any other address exposes an
unauthenticated API"*. Only do it on a tailnet you trust, and never `--host 0.0.0.0`.

Either way, `pqbench watch` **refuses to run as root** and only ever reads the database. To see the
dashboard with no data at all, `--demo` synthesises a run: `pqbench watch --demo`.

### 4.5 One rule about comparability

**A sweep from a new host is a new dataset, not a continuation.** `--resume` re-captures the
environment and refuses with exit 2 if the kernel, WSL build, CPU model, `initcwnd`, the
rustls / aws-lc-rs / `pqbench-core` versions, the available kex configs or the git commit differ.
`--allow-env-drift` exists, and using it to splice another machine's trials into an existing run
produces a dataset inhomogeneous in exactly the dimension SPEC §4.3 records per run so that it stays
homogeneous. **Don't.** A post-fix run on independent hardware is a genuine and useful replication —
label it as one.

This is the concrete reason §2 beats §3: the box in §2 *is* the reference machine, so a new sweep
there is comparable to everything you already have.

---

## 5. First-day checklist on the Mac

Each step with its command and what success looks like. Steps 1–7 need no Linux at all.

### 1. SSH key and clone

```bash
ssh-keygen -t ed25519 -C "$(whoami)@$(scutil --get LocalHostName)"   # if you do not have one
git clone https://github.com/h1kv/pqbench.git ~/pqbench && cd ~/pqbench
```

**Success:** `git log --oneline -1` prints a commit, and `git ls-files | wc -l` prints 128 or more.
The repo is **private**, so the clone needs `gh auth login` or your key on the GitHub account.

### 2. Toolchains

```bash
xcode-select --install                      # C/C++ compiler; Rust needs it
brew install python@3.13                    # any >= 3.11; pyproject.toml requires >= 3.11
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup component add rustfmt clippy
```

**Success:** `cc --version`, `python3.13 --version`, `cargo --version` all answer. **`cmake` is not
needed on macOS** — `aws-lc-sys` is pinned at 0.45.0 and built non-FIPS, which upstream documents as
needing only a C/C++ compiler, with pre-generated bindings for both Apple targets. The reference box
runs Rust **1.98.1**; match it or go newer (the crate is `edition = "2024"`).

### 3. Build the Rust core

```bash
cd ~/pqbench/pqbench-core && cargo build --release
ls -l target/release/pqbench-core
./target/release/pqbench-core list-groups | python3 -m json.tool | head -30
```

**Success:** a binary, and JSON listing `X25519MLKEM768 0x11ec`, `X25519 0x001d`, `MLKEM768 0x0201`
and `MLKEM1024 0x0202` with `available: true`, plus both certificate profiles available — the same
output as the reference box. First build takes several minutes (`aws-lc-sys`).

`src/tcpinfo.rs` and `src/rto.rs` are `cfg`-split for exactly this build (§1.1, `docs/DESIGN.md`
§13.32), so there should be no platform errors. If one appears, it will be a `libc` name that exists
on Linux and not on Apple targets — the pattern `§1.1` describes — and the fix is another
`#[cfg(target_os = "linux")]` branch beside the ones already there, never a value invented for
Darwin.

### 4. Python environment

```bash
cd ~/pqbench
make venv SYS_PYTHON=/opt/homebrew/bin/python3.13     # /usr/local/... on an Intel Mac
```

**Success:** `.venv/bin/python -c "import scapy, dpkt, matplotlib, numpy, yaml; print('ok')"`.
Unlike Ubuntu 26.04, macOS Pythons have a working `ensurepip`, so none of `SETUP-WSL.md` §5's
`get-pip.py` bootstrap applies.

### 5. Certificates, then the test suite

```bash
.venv/bin/python -m pqbench generate-certs
.venv/bin/pytest
```

**Success:** `878 passed`. On a clone where step 3 or step 5 has not run, expect **`873 passed, 5
skipped`** — the five are `tests/test_integration_loopback.py` (4) and
`tests/test_runner.py::test_real_binary_loopback_trial` (1), and their skip reason names the missing
binary or manifest. Any other failure is a real finding; `tests/test_environment.py::test_capture_on_this_machine`
is the most likely place for a macOS surprise (§1.3).

Rust tests too:

```bash
cd pqbench-core && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```

**Success on Linux:** 46 + 12 = **58 passed**, clippy and fmt clean — verified on the reference box.
**On macOS:** **52 run and all should pass**; the 7 Linux-only tests are `cfg`-gated out rather than
failing, and one macOS-only test appears in their place. §1.2 names every one of them. A *failure*
here is a real finding; a lower *count* is expected.

### 6. Open an existing dataset

```bash
cd ~/pqbench
gunzip -k data/cliff-results.db.gz && mv data/cliff-results.db cliff.db
.venv/bin/python -m pqbench list-runs --db cliff.db
```

**Success:** one row — `run 1  finished  4500 trials  reps 30  warm 5`, notes beginning
`cliff: MTU sweep 1500-1280 with fixed ecdsa_p256/depth1`. Verified verbatim on the reference box.

Poking at it by hand, always read-only:

```bash
sqlite3 "file:cliff.db?mode=ro" "SELECT run_id, notes FROM runs;"
```

### 7. Render the figures, then the dashboard

```bash
.venv/bin/python -m pqbench analyse --run-id 1 --db cliff.db --out figures/cliff
open figures/cliff/fig2_handshake_vs_loss.png

.venv/bin/python -m pqbench watch --demo --open
```

**Success:** five figures, each as `.png`, `.svg` and `.csv`, with the console echoing row counts
(`fig1` 18, `fig2` 90, `fig3` 9, `fig4` 6, `fig5` 90 for `cliff.db` — verified). Then a live
dashboard at `http://127.0.0.1:8787` filling with a synthetic run at 4 trials/second, needing no
database, no core binary and no root.

### 8. Connect to the measurement box

Do §2 in full, then §2.7's four verification commands. **Success:** `check-env: OK (9 passed, 0
warnings, 1 skipped, 0 failed)` over SSH.

### 9. Then, and only then, the validity gate

§6. Do not run a sweep before it.

---

## 6. First thing on the measurement box, every time: the segmentation validity gate

**Every result this project has depends on this gate, and it is the check that a whole bug slipped
past once already.**

### Why

`net.ipv4.tcp_min_tso_segs` defaults to **2**, so `tcp_tso_autosize()` hands the network stack
two-segment GSO units. The netem qdisc sits **before** those units are segmented into wire frames,
so **one netem drop removes two consecutive TCP segments**. A frame-size check cannot see this and
never could — every surviving frame is a perfectly legal 1514 bytes, because segmentation happens
*after* the qdisc.

The only witness is the size of the holes the first pass leaves in the sequence space: under honest
per-packet loss almost every hole is one MSS; with super-packets the holes are multiples of two.
Measured over run 1: **1,004 trials examined, 80 holes, 50 of two segments, 30 of one — 1.625
segments per drop.** That is why run 1's byte-level loss ran at ≈1.63× the configured rate, why its
**certificate** result survives (+3.24 pp, z = 5.75, a ~4-segment difference) and why its **key
exchange** result must be reported as **NOT RESOLVED** rather than as a null (+0.56/+0.67 pp, a
~1-segment difference, against a ±1.35 pp resolution).

The fix is in `pqbench/netns.py`: `net.ipv4.tcp_min_tso_segs=1` in **both** namespaces (removes the
*floor* in `tcp_tso_autosize`) and `gso_max_segs 1` on **both** veth ends (removes the *ceiling* —
the `min_t(u32, segs, sk->sk_gso_max_segs)` clamp in `tcp_tso_segs()`), each read back, with setup
failing loudly if either did not take.

### Do this

```bash
ssh -t pqbench
cd ~/pqbench
mkdir -p docs/qa
sudo env PYTHONUNBUFFERED=1 "$PWD/.venv/bin/python" -m pqbench check-env --full 2>&1 \
  | tee docs/qa/check-env-full.log
```

`ssh -t` is required: `sudo` needs a password on this machine and there is no `NOPASSWD` rule.

### What success looks like

Three specific lines must say `ok`:

```
ok   segmentation guard: one_segment_per_skb/v1: net.ipv4.tcp_min_tso_segs=1, gso_max_segs=1 …
ok   drop granularity server->client …
ok   drop granularity client->server …
```

When it last ran under root it passed with **1 MSS in both directions** — server→client 20 of 21
measurable gaps single-segment, client→server 27 of 27. **But it wrote no log and the captures it
measured have since been overwritten**, so that pass is *recorded* rather than re-derivable. Hence
the `tee`: produce the artefact this time.

If the guard or either granularity step FAILs, **stop**. `SETUP-WSL.md` §16.11 is the triage. Do not
run a sweep, and do not believe one that ran before you looked.

### The machine-checkable half, which you can do from the Mac

A post-fix dataset says so itself. `runs.notes` carries
`segmentation_guard=one_segment_per_skb/v1`, and the guard's read-back is stored per profile block:

```bash
sqlite3 "file:cliff.db?mode=ro" \
  "SELECT run_id, notes FROM runs WHERE notes LIKE '%segmentation_guard=%';"
```

`cliff.db` and `results-arms.db` carry that token (identical in all 50 of `cliff.db`'s blocks, with
zero oversized frames at every MTU). `run1-results.db` does **not**. That token is the
machine-checkable generation marker, so:

> **Never pool a pre-fix and a post-fix dataset.** Check `runs.notes` before combining anything.

### The rest of the pre-sweep ritual, in order

1. `check-env` (non-root) — expect `9 passed, 0 warnings, 1 skipped, 0 failed`.
2. `check-env --full` (root) — the gate above, output captured.
3. `pqbench smoke` — 30 trials end to end plus figures, and it exercises the real netem path.
   Compare the p25–p75 spread against `data/smoke-figures/` before believing anything larger.
4. `pqbench sweep --dry-run` — plan size and duration estimate, no root.
5. Only then the sweep, inside `tmux`, with `--notes` describing the host and the intent.

---

## 7. Register of what this document could not verify

**No Mac was available while this was written.** Everything about the *repository* is verified by
reading the code, by grepping the vendored `libc` 0.2.189 source, and by running both suites on the
reference Linux box (**878 Python tests passed in 61.41 s; 58 Rust tests passed; clippy and fmt
clean**). Everything about the Windows/WSL2 box in §2.1 was verified from inside WSL2. The rows below
are reasoned or second-hand.

> **One process note worth knowing.** The `tcpinfo.rs` / `rto.rs` platform split was landing *while*
> this document was being written, and mid-edit the crate briefly did not compile even on Linux. It is
> green now, and §1 describes the finished shape. But re-run the three Rust commands of §5 step 5 before
> you trust any Rust claim here — this document was written against a moving target.

| # | Claim | Status |
|---|---|---|
| 1 | `cargo build --release` succeeds on `aarch64-apple-darwin` | **Not built — no Mac was available.** What *is* verified, on Linux, after the platform split landed: `cargo test --release` → 46 + 12 = **58 passed**, `cargo clippy --all-targets -- -D warnings` clean, `cargo fmt --check` clean. And the `cfg` structure that makes the macOS build possible was read directly from `src/tcpinfo.rs`, `src/rto.rs`, `src/result.rs` and `tests/loopback.rs`. **The Apple code path has never been compiled by anyone.** Expect to fix something small on the first build. |
| 2 | The `libc` names that forced the split are genuinely absent on Apple targets | **Verified** by grepping the vendored `libc` 0.2.189 source. Absent under `unix/bsd/apple/`: `SOL_TCP`, `TCP_INFO`, `struct tcp_info`, `SOCK_CLOEXEC`, `SOCK_NONBLOCK` (the last two present under `linux_like`, `freebsdlike`, `openbsd`, `netbsd`, `hurd`, `cygwin`). Present: `TCP_CONNECTION_INFO = 0x106` (`apple/mod.rs:2933`), `struct tcp_connection_info` (`apple/mod.rs:1143`). |
| 3 | 52 of 59 Rust tests run on macOS, and all pass | **The count is verified** by parsing every `#[test]` and its attributes: 7 `#[cfg(target_os = "linux")]`, 1 `#[cfg(not(target_os = "linux"))]`. That they *pass* is **not executed** — see row 1. |
| 4 | The Python suite is 873 pass / 5 skip on macOS | Reasoned from reading every real-system test path, against a verified 878-pass Linux baseline; **not executed on macOS.** |
| 5 | `test_capture_on_this_machine` passes on macOS | Two assertions depend on it: `platform.processor()` non-empty, and `tcpdump --version`'s first line starting `"tcpdump version"`. Expected (Apple's banner begins `tcpdump version 4.99.x -- Apple version …`), **not checked on a Mac.** |
| 6 | `check-env` exits 1 on macOS with `tools` and `netem module` failing | Reasoned from `EnvChecker`'s code paths; **not executed on macOS.** |
| 7 | The Windows Tailscale node is named `helios01k` | **The address is verified** (`100.90.4.96` answers from WSL2 in 0.25 ms, TTL 127) and the tailnet suffix is verified (`search tail1bc0d5.ts.net` in `/etc/resolv.conf`). The **node name** is taken from the project brief, not from Tailscale — the `tailscale` CLI lives on the Windows filesystem, which this pass was not permitted to touch. Confirm with `tailscale status` before relying on the `--hostname` collision advice in §2.4. |
| 8 | The WSL distro's registered name, for the §2.6 scheduled task | **Unknown.** `wsl -l -v` must be run on Windows. Likely `Ubuntu` or `Ubuntu-26.04`. |
| 9 | Whether `%UserProfile%\.wslconfig` sets `vmIdleTimeout` or anything else relevant | **Not read** (Windows filesystem). If WSL2 shuts down unexpectedly despite `systemd=true`, look there first. |
| 10 | `tailscaled` in WSL2 behaves as described (own stable `100.x` address, inbound SSH through NAT, no Windows port-proxy) | The **preconditions** are verified (`/dev/net/tun` present, `tun` module loaded, `CONFIG_TUN=m`, systemd PID 1 and healthy). Tailscale itself is **not installed there yet**, so the end-to-end path is unexecuted. |
| 11 | Tailscale SSH (§2.8) supports `-L` local port forwarding and `rsync` | **Not verified.** This is why §2 recommends a real `sshd`. |
| 12 | netem's delay accuracy under Apple's Virtualization.framework passes the harness's `max(2 ms, 10 %)` ping gate | **Never tested, under any macOS option.** The gate itself is real and aborts a sweep on failure, so the harness will tell you — run `check-env --full` then `smoke` before committing hours. |
| 13 | Lima's / Colima's / Docker Desktop's / Podman's default guest kernels have `sch_netem` | Ubuntu ships it in the base `linux-modules-<ver>-<flavour>` package, and upstream LinuxKit 6.12.x `config-aarch64` has `CONFIG_NET_SCH_NETEM=m`. **The kernel your tool actually ships was not checked.** Run the `tc` gate. |
| 14 | Which host paths Lima shares into the guest by default, and whether `sudo` is passwordless there | **Not verified.** Only the default mount *type* for the `vz` driver (virtiofs) is confirmed from Lima's docs — which is why §3 tells you to trust `findmnt`. |
| 15 | Darwin's `tcpi_srtt` / `tcpi_rttvar` / `tcpi_rto` units | Believed milliseconds; **not checked against xnu.** This is precisely why `tcpinfo.rs` leaves them `None` rather than guessing. |
| 16 | Apple Silicon's 16 KB page size is irrelevant to `pqbench` | Reasoned — nothing in the code touches page size, and TCP behaviour here is governed by MSS and the MTU-1500 veth. Not tested. |

### Related reading

| Document | What it is for |
|---|---|
| `docs/SETUP-MACOS.md` | The macOS *reference*: platform detail, why each measurement dependency is Linux-only line by line, the full timing-fidelity discussion, Apple Silicon specifics. |
| `docs/SETUP-WSL.md` | The reference environment, end to end. Every dataset came from it. §16 is the troubleshooting index. |
| `docs/HANDOFF.md` | Engineering state: what is built, what is verified, what is known-broken, what is next. |
| `docs/SPEC.md` §1 | The environment mandate, including why the repo must never live on a host-translated filesystem. |
| `docs/DESIGN.md` §13 | The decisions log — every ambiguity that was resolved and why, including the segmentation guard (§13.31) and the platform split (§13.32). |
| `docs/RESULTS-CLIFF.md` | **The baseline's strongest result.** Read this before anything else in the results set. |
| `docs/RESULTS-RUN-1.md` | Run 1, with its validity section — what pre-fix data can and cannot support. |
| `docs/RESULTS-ARMS.md` | The worked example, including the two errors it exposed in its own pre-registration. |
| `docs/ADDING-AN-OPTIMISATION.md` | How to wire *your* optimisation into the harness and measure it against a control. |
| `docs/STRIPE-YOUNG-SCIENTIST.md` | The competition-facing argument. The document a judge reads; `HANDOFF.md` is the one an engineer reads. |
| `docs/RESEARCH-DIRECTION.md`, `docs/MLKEM768-BOTTLENECKS.md` | Where to look for an optimisation worth building. |
| `data/README.md` | What each shipped dataset is, what it may be used for, and its caveats. |
