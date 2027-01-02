# SETUP-WSL.md — getting `pqbench` running from scratch on Windows + WSL2

**What this is:** the zero-to-sweep installation and verification guide for the reference
environment — Windows 11 + WSL2 + Ubuntu — including every failure actually hit while building it.
**Who it is for:** anyone standing up a machine that must produce trustworthy `pqbench` data.
(Already have a working machine? `README.md` is the short operator's guide. Picking the project up
cold? Read `docs/HANDOFF.md` first.)

This is the long form of README §1–§3. The README is the operator's guide for someone who
already has a working machine; **this document assumes you have nothing** — a Windows PC, no
WSL2, no Rust, no Python packages, no certificates, no database — and walks to a finished
15,000-trial sweep with figures.

Everything here was done, in this order, on the machine the project was built on
(2026-09-19/20). Where a step is reconstructed rather than observed, it says so explicitly in a
**Not verified** note. Do not silently trust an unmarked claim in any other document over a
**Not verified** note here.

**The one-sentence summary of the environment rule:** everything runs *inside* WSL2 on the WSL2
filesystem; the only Windows-side artefacts in the whole project are (a) installing WSL2 itself,
(b) `%USERPROFILE%\.wslconfig` if you need a custom kernel, (c) `scripts/wsl-expose.ps1` if you
want the dashboard on your phone, and (d) your browser.

---

## Table of contents

0. [At a glance](#0-at-a-glance)
1. [Windows prerequisites and WSL2](#1-windows-prerequisites-and-wsl2)
2. [Where the repository must live (and why never `/mnt/c`)](#2-where-the-repository-must-live-and-why-never-mntc)
3. [apt packages](#3-apt-packages)
4. [Rust, via rustup, inside WSL2](#4-rust-via-rustup-inside-wsl2)
5. [The Python virtualenv and the `ensurepip` gotcha](#5-the-python-virtualenv-and-the-ensurepip-gotcha)
6. [Installing the package (editable)](#6-installing-the-package-editable)
7. [The SPEC §1.1 netem kernel gate](#7-the-spec-11-netem-kernel-gate)
8. [`check-env`, twice](#8-check-env-twice)
9. [The sudo / root model](#9-the-sudo--root-model)
10. [Building the Rust core](#10-building-the-rust-core)
11. [Generating certificates](#11-generating-certificates)
12. [The smoke test](#12-the-smoke-test)
13. [The full sweep](#13-the-full-sweep)
14. [The live dashboard](#14-the-live-dashboard)
15. [WSL2-specific caveats](#15-wsl2-specific-caveats)
16. [Troubleshooting](#16-troubleshooting)
17. [Final acceptance checklist](#17-final-acceptance-checklist)

---

## 0. At a glance

The whole installation, assuming WSL2 already exists and the netem gate passes. Every line is
explained in its own section below; do not paste this block blind the first time.

```bash
# --- inside a WSL2 Ubuntu shell, as your normal user ---
sudo apt update
sudo apt install -y build-essential cmake pkg-config git \
                    iproute2 tcpdump ethtool iputils-ping

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup component add rustfmt clippy

cd ~ && git clone <your-remote> pqbench && cd ~/pqbench   # or copy the tree in

python3 -m venv --without-pip .venv                        # see §5: no ensurepip on this Ubuntu
curl -sSLo /tmp/get-pip.py https://bootstrap.pypa.io/get-pip.py
.venv/bin/python /tmp/get-pip.py
.venv/bin/python -m pip install -e '.[test]'

sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root && echo NETEM_OK
make build-core                                            # several minutes the first time
make certs
.venv/bin/python -m pqbench check-env
sudo /home/$USER/pqbench/.venv/bin/python -m pqbench check-env --full
.venv/bin/python -m pqbench smoke                          # ~25 s, asks for your password
.venv/bin/python -m pqbench sweep --config sweep.yaml --dry-run
.venv/bin/python -m pqbench sweep --config sweep.yaml      # ~3 h
.venv/bin/python -m pqbench analyse --run-id 1 --out figures/
```

Rough time budget on the reference machine (Intel i9-13900F, 32 logical CPUs, 31 GB RAM):

| step | wall clock |
|---|---|
| apt packages | 1–3 min |
| rustup | 1–2 min |
| venv + pip install | 1–2 min |
| `make build-core` (first time, compiles `aws-lc-sys`) | several minutes |
| `make certs` | seconds |
| `check-env` (non-root, includes 6 loopback handshakes) | ~10 s |
| `check-env --full` (root) | ~1 min — it drives ~1 MiB each way through a lossy link |
| `pqbench smoke` | ~25 s |
| `pqbench sweep` (default 15,000-trial grid) | **≈ 3 h** (run #1 took 3 h 02 m 35 s / 10,955 s) |

Disk: budget ~0.5 GB of pcaps under `runs/<run_id>/pcaps/` plus a results database (63 MB after
run #1). Run #1 actually wrote **138 MB** of pcaps for 15,000 trials (~9 KB each); 0.5 GB is the
planning upper bound, not the measured size. The reference machine had 949 GB free; budget 2 GB and
you are fine.

---

## 1. Windows prerequisites and WSL2

### 1.1 What the host needs

* **Windows 11.** Verified on build **22631**. (Windows 10 21H2+ also supports WSL2 with the
  store-distributed kernel, but **not verified** for this project — nothing in the harness is
  Windows-version-specific once WSL2 works, so the risk is only in the install steps of this
  section.)
* Virtualization enabled in firmware/BIOS (WSL2 is a lightweight Hyper-V VM). If `wsl --install`
  later complains about the hypervisor, this is the cause.
* ~5 GB of free space for the distro, plus the 2 GB above for the project's outputs.

You do **not** need: Docker Desktop, Windows Python, Windows Rust, Visual Studio, WSL1, or any
Windows package manager. The project uses none of them, and a Windows toolchain on `PATH` is an
active hazard (§4).

### 1.2 Install WSL2 and Ubuntu

Open **PowerShell as administrator** on Windows and run:

```powershell
wsl --install
wsl --install -d Ubuntu
```

Then, still in PowerShell, make sure the WSL kernel is current — the netem module availability in
§7 depends on which kernel you get:

```powershell
wsl --update
wsl --version
wsl --status
```

`wsl --version` prints the WSL app version, the kernel version, WSLg, MSRDC, Direct3D and the
Windows build. The important lines are the **Kernel version** (the reference machine ran
`6.18.33.2-microsoft-standard-WSL2`, reported from inside Linux by `uname -r`) and that the
Windows build matches what you expect.

> **Not verified:** the exact literal text `wsl --version` / `wsl --status` print on your build. I
> could not run Windows commands while writing this document. Treat the field names above as
> guidance and read whatever your output actually calls them.

### 1.3 Confirm the distro is on version 2, not 1

This matters: WSL**1** has no real Linux kernel, so `ip netns`, `tc`, `netem` and `veth` are
absent and nothing in this project can work.

```powershell
wsl --list --verbose
```

Expect something like:

```
  NAME      STATE           VERSION
* Ubuntu    Running         2
```

If `VERSION` is `1`:

```powershell
wsl --set-version Ubuntu 2
wsl --set-default-version 2
```

### 1.4 Ubuntu release

The reference machine ran **Ubuntu 26.04 LTS** with **Python 3.14.4**. Inside WSL:

```bash
lsb_release -a
uname -r
python3 --version
nproc
free -g
df -h ~
```

What the reference machine reported: Ubuntu 26.04 LTS, kernel
`6.18.33.2-microsoft-standard-WSL2`, Python 3.14.4, 32 CPUs, 31 GB RAM, 949 GB free on `~`.

Release notes:

* `pyproject.toml` requires **Python ≥ 3.11** (`enum.StrEnum`, `typing.Self`, `datetime.UTC`).
  `check-env` emits the Python version check *first* precisely so that an old interpreter is named
  as the cause instead of producing a cascade of "not importable" SKIPs.
* Ubuntu 24.04 ships 3.12 — fine. Ubuntu 22.04 ships 3.10 — **too old**; install
  `python3.11 python3.11-venv` from the deadsnakes PPA and pass `SYS_PYTHON=python3.11`, per
  README §1. **Not verified on this machine** (it never ran 22.04).
* Ubuntu 26.04 specifically has the `ensurepip`/pip problem described in §5, and its `sudo` is
  **sudo-rs** (0.2.13 was seen). sudo-rs behaved identically for everything this project does.

### 1.5 One WSL2 setting worth knowing about

The sweep is not memory-hungry, but it spawns 15,000 short-lived processes and a `tcpdump` per
trial. Nothing had to be tuned on the reference machine (default WSL2 memory allocation on a
31 GB host). If you are on a small machine and see OOM kills, `%USERPROFILE%\.wslconfig` takes a
`[wsl2]` `memory=` line — same file as §7's `kernel=` line. **Not verified:** no memory tuning was
needed or tested here.

---

## 2. Where the repository must live (and why never `/mnt/c`)

**Put the repo at `~/pqbench` (i.e. `/home/<you>/pqbench`) inside the WSL2 filesystem.**

```bash
cd ~
git clone <your-remote> pqbench
cd ~/pqbench
pwd    # must print /home/<you>/pqbench — NOT /mnt/c/...
```

SPEC's environment preamble forbids `/mnt/c` outright, and it is not a style preference:

1. **Timing corruption.** Files under `/mnt/c` are served through the 9p protocol translation
   layer between Linux and the Windows filesystem. Every `open`, `stat` and `write` becomes an
   inter-VM round trip. This harness measures handshakes in *nanoseconds* and writes one SQLite
   row per trial inside the measurement loop; filesystem latency of that magnitude lands directly
   in the numbers the project exists to produce.
2. **Inconsistent permissions.** 9p cannot represent Unix ownership faithfully. The sweep runs as
   root and then `chown`s its outputs back to your uid/gid (§9); on `/mnt/c` that ownership model
   does not exist, so the `chown` is meaningless and the SQLite file can end up in states the
   orchestrator did not intend.
3. **Locking.** SQLite's locking over 9p is not trustworthy. The sweep writes for three hours
   while the dashboard reads the same file.

A practical corollary: **the working directory you launch the sweep from must also not be under
`/mnt/c`**, even if the repo is in `~`. Several paths are resolved relative to the invocation
directory before the sudo re-exec makes them absolute. Always `cd ~/pqbench` first.

Windows can still *see* the repo, which is all you ever need from Windows: Explorer and
PowerShell reach it at `\\wsl.localhost\Ubuntu\home\<you>\pqbench`. That is a read/browse
convenience — do not run the harness from there.

---

## 3. apt packages

**Ubuntu 26.04 ships almost none of what this project needs.** Of the required set,
`build-essential`, `cmake`, `pkg-config`, `tcpdump` and `ethtool` were all absent on a fresh
install; `iproute2` (`ip`, `tc`) and `iputils-ping` were present.

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config git \
                    iproute2 tcpdump ethtool iputils-ping
```

Why each one — every entry here is load-bearing, none is optional:

| package | why the project fails without it |
|---|---|
| `build-essential` (gcc/`cc`, make) | the Rust core links **aws-lc-rs**, whose `aws-lc-sys` crate compiles C. No C compiler, no core binary. (gcc 15.2.0, make 4.4.1 seen) |
| `cmake` | also required by the `aws-lc-sys` build script (4.2.3 seen) |
| `pkg-config` | ditto (2.5.1 seen) |
| `iproute2` | `ip netns`, `ip link`, `tc` — the entire emulation. Must be new enough for `-j` (JSON) and `-n NS`; **and for `ip -d -j link show` to print `gso_max_segs`**, which the segmentation guard reads back (§8.3). 6.19 seen |
| `tcpdump` | one nanosecond-precision pcap per trial on `veth-c`, run as `-Z root` with `--time-stamp-precision=nano`. 4.99.6 seen |
| `ethtool` | `ethtool -K … tso off gso off gro off tx off` on both veth ends. **Mandatory**: with offloads on, the pcap shows 60 KB "frames" and every packet boundary in the dataset is fiction. 6.19 seen |
| `iputils-ping` | the RTT verification before each profile block (median over per-reply times). 20250605 seen. Note its decimal-printing quirk in §16.6 |
| `git` | the run records the repository commit SHA in `runs.environment_json`; a sweep from a non-git tree still runs but the provenance field is weaker |

Notes:

* **`python3-venv`** — README lists it. On Ubuntu 26.04 `python3 -m venv` exists but cannot
  bootstrap pip (§5), and installing `python3-venv` did **not** fix that on this machine. Install
  it if `python3 -m venv --without-pip .venv` fails outright; otherwise §5's route works.
* **`sudo`** — present by default (as **sudo-rs** 0.2.13 on 26.04).
* Do **not** install `rustc`/`cargo` from apt. See §4.

Verify the tools landed where the harness expects:

```bash
command -v ip tc tcpdump ethtool ping cc cmake pkg-config git
```

`check-env` checks exactly this set and **FAILS** on a missing `ip`/`tc`/`tcpdump`/`ethtool`/`ping`
(it only **WARN**s for `cargo`/`cc`/`cmake`/`pkg-config`/`git`, because those matter at build time,
not run time).

---

## 4. Rust, via rustup, inside WSL2

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup component add rustfmt clippy
rustc --version && cargo --version
```

Expect `rustc 1.98.1` / `cargo 1.98.1` or newer (edition 2024 is used, so 1.85+ is the real
floor — **not verified** against an older toolchain; 1.98.1 is what was used). `rustup` installs
into `~/.cargo/bin`, and `source "$HOME/.cargo/env"` puts it on `PATH` for this shell; the
installer also appends it to your shell profile, so new shells pick it up.

### Why it must be the Linux toolchain, installed inside WSL2

This is not a preference either. The failure modes, in the order you would hit them:

1. **A Windows-side Rust produces `.exe` binaries.** The orchestrator runs
   `pqbench-core/target/release/pqbench-core` as a Linux process inside a network namespace
   (`ip netns exec ns_server …`). A PE/COFF `pqbench-core.exe` is not executable there at all.
2. **Windows interop puts `C:\Users\…\.cargo\bin` on your Linux `PATH`.** WSL2 appends the
   Windows `PATH` to the Linux one by default, so if you ever installed Rust on Windows,
   `command -v cargo` inside WSL may resolve to `/mnt/c/Users/…/.cargo/bin/cargo` — a Windows
   executable WSL will happily launch through interop. It builds, slowly, into a `target/`
   directory on a 9p mount, and emits the wrong object format. Check with:

   ```bash
   command -v cargo    # must be /home/<you>/.cargo/bin/cargo, never /mnt/c/...
   ```

   If it is the Windows one, `source "$HOME/.cargo/env"` in front of it, or prepend
   `export PATH="$HOME/.cargo/bin:$PATH"` in `~/.bashrc`.
3. **`sudo` cannot see `~/.cargo/bin`.** `sudo`'s `secure_path` excludes it. This is deliberate:
   `pqbench build-core` and `make build-core` **refuse to run as root**, both because cargo would
   not be found and because a root-owned `target/` is a lasting nuisance. The Makefile sets
   `PATH="$(CARGO_HOME)/bin:$$PATH"` for exactly this reason.

Crate versions the build was verified with (from `docs/DEPENDENCIES.md`): rustls 0.23.45,
aws-lc-rs 1.18.1, rcgen 0.14.10 (with `default-features = false`, `features = ["aws_lc_rs","pem"]`
— rcgen's default `ring` backend **cannot** produce ML-DSA certificates, so that feature selection
is not cosmetic), rustls-pki-types 1.15.1.

---

## 5. The Python virtualenv and the `ensurepip` gotcha

### 5.1 The gotcha

On this Ubuntu, the system `python3` has **no `ensurepip` and no `pip`**. Verified live:

```console
$ python3 --version
Python 3.14.4
$ python3 -c "import ensurepip"
ModuleNotFoundError: No module named 'ensurepip'
$ python3 -m pip --version
/usr/bin/python3: No module named pip
```

Consequence: the plain `python3 -m venv .venv` in README §1 — and therefore **`make venv`**, which
runs `$(SYS_PYTHON) -m venv .venv` without `--without-pip` — **fails on Ubuntu 26.04** with an
error about `ensurepip` not being available. This is a real discrepancy between the README/Makefile
and the machine the project was built on; the venv here was created the way §5.2 describes.

### 5.2 What was actually done

```bash
cd ~/pqbench
python3 -m venv --without-pip .venv
curl -sSLo /tmp/get-pip.py https://bootstrap.pypa.io/get-pip.py
.venv/bin/python /tmp/get-pip.py
.venv/bin/python -m pip --version
```

Expect the last line to print something like
`pip 26.2.1 from /home/<you>/pqbench/.venv/lib/python3.14/site-packages/pip (python 3.14)` — that
exact version was verified on this machine.

`--without-pip` creates the environment (interpreter symlink, `site-packages`, activation scripts)
and skips only the pip bootstrap; `get-pip.py` then installs pip *into the venv*, never
system-wide. Nothing is installed outside `~/pqbench/.venv`.

If your Ubuntu *does* have `ensurepip` (24.04 and earlier normally do, possibly after
`sudo apt install python3-venv`), the shorter route is fine and equivalent:

```bash
python3 -m venv .venv          # or: make venv SYS_PYTHON=python3.12
```

### 5.3 Do not "fix" this with the system pip

Do not `sudo apt install python3-pip` and install dependencies system-wide, and do not use
`--break-system-packages`. The sudo re-exec in §9 runs **an absolute path to the venv
interpreter** (`sudo env PYTHONUNBUFFERED=1 /home/you/pqbench/.venv/bin/python -m pqbench …`), so
root uses the same interpreter and the same `site-packages` as you do. A split between a system
install and a venv install is how you get a sweep that imports a different matplotlib as root than
the one you tested with.

---

## 6. Installing the package (editable)

```bash
cd ~/pqbench
.venv/bin/python -m pip install -e '.[test]'
```

Editable (`-e`) so that `python -m pqbench` and the `pqbench` console script always run the
working tree, not a copy. The `[test]` extra adds pytest.

What lands, with the versions verified on this machine:

| distribution | version | role |
|---|---|---|
| scapy | 2.7.0 | synthetic pcaps in the test suite (`tests/pcap_synth.py`) |
| dpkt | 1.9.8 | pcap frame decoding in `pqbench.capture` |
| matplotlib | 3.11.2 | figures — **Agg backend**, OO `Figure` API only (there is no display in WSL2) |
| numpy | 2.5.3 | percentiles (`method="linear"`) |
| PyYAML | 6.0.3 | `sweep.yaml` (`yaml.safe_load`) |
| pytest | 9.1.1 | tests (the `test` extra) |

Check the entry points exist:

```bash
ls .venv/bin/pqbench
.venv/bin/python -m pqbench --version      # prints: pqbench 0.1.0
.venv/bin/pqbench --version                # identical
```

`pqbench` (the console script) and `python -m pqbench` are the same program. **The sudo re-exec
uses the `python -m pqbench` form verbatim**, so that is the spelling used throughout this
document. Either activate the venv (`source .venv/bin/activate`) or use the `.venv/bin/` prefix —
this document always writes the prefix so nothing depends on your shell state.

Run the test suite now, while nothing needs root:

```bash
.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/
```

Expect **825 passed** (the count verified on this machine; loopback functional tests against the
real binary only run once §10 has built it, so before `make build-core` some are skipped).

---

## 7. The SPEC §1.1 netem kernel gate

**This is the check SPEC §1.1 calls "the first thing you do", and it is the single most common way
this project fails on a new machine.** WSL2 runs a Microsoft-supplied kernel, not the stock Ubuntu
one, so you cannot assume `sch_netem` is present because it would be on a normal Ubuntu box.

### 7.1 The definitive command

```bash
sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root && echo NETEM_OK
```

* **Prints `NETEM_OK`** → the kernel has netem. Continue. (On the reference kernel
  `6.18.33.2-microsoft-standard-WSL2`, `sch_netem.ko` ships as a **module** under
  `/lib/modules/$(uname -r)/kernel/net/sched/` and autoloads on first use. `check-env` reported it
  as `loaded` after this gate ran.)
* **Fails with `Error: Specified qdisc kind is unknown.`** or `Specified qdisc not found` → the
  kernel has no netem. **Do not proceed** — go to §7.3.
* **Prints nothing but you got a password prompt** → you are in a non-interactive shell; see
  §9.4.

This command needs a password and leaves nothing behind (it adds a qdisc on the loopback device
and removes it in the same line). If the `add` succeeds and the `del` fails, remove it manually:

```bash
sudo tc qdisc del dev lo root
```

### 7.2 The non-root pre-check

`pqbench check-env` inspects `/proc/config.gz` and `/lib/modules` without root and prints the
command above as the definitive gate. It is a fast way to see the shape of the problem before you
type a password. On this machine it reported:

```
[PASS] kernel config        NET_SCH_NETEM=m NET_SCH_TBF=m NET_SCH_PRIO=m NET_NS=y VETH=y  (/proc/config.gz)
[PASS] netem module         /lib/modules/6.18.33.2-microsoft-standard-WSL2/kernel/net/sched/sch_netem.ko (loaded)
```

`=y` (built in) and `=m` (module) both pass. A missing `/proc/config.gz` makes this check
inconclusive, not failed — the `tc` gate is the authority.

### 7.3 If the gate fails: a custom WSL2 kernel

The kernel options the harness needs:

```
CONFIG_NET_SCH_NETEM=y   CONFIG_NET_SCH_TBF=y   CONFIG_NET_SCH_PRIO=y
CONFIG_NET_NS=y          CONFIG_VETH=y
```

Build it **inside WSL2** (the kernel build is Linux work; only the final activation is
Windows-side):

```bash
sudo apt install -y build-essential flex bison libssl-dev libelf-dev bc dwarves python3
cd ~
git clone --depth 1 https://github.com/microsoft/WSL2-Linux-Kernel
cd WSL2-Linux-Kernel
cp Microsoft/config-wsl .config
# enable the five options above — either with `make menuconfig`, or by editing .config and
# then reconciling defaults:
scripts/config --enable NET_SCH_NETEM --enable NET_SCH_TBF --enable NET_SCH_PRIO \
               --enable NET_NS --enable VETH
make olddefconfig
make -j"$(nproc)"
ls -l arch/x86/boot/bzImage
```

Then copy the image somewhere **Windows** can read it and point WSL at it:

```bash
mkdir -p /mnt/c/Users/<WindowsUser>/wsl-kernel
cp arch/x86/boot/bzImage /mnt/c/Users/<WindowsUser>/wsl-kernel/bzImage
```

(This is the one time a `/mnt/c` path is correct: the file must live on the Windows filesystem,
because the Windows-side WSL service reads it. The *repository* still must not.)

Create or edit `%USERPROFILE%\.wslconfig` on Windows — i.e.
`C:\Users\<WindowsUser>\.wslconfig` — and add:

```ini
[wsl2]
kernel=C:\\Users\\<WindowsUser>\\wsl-kernel\\bzImage
```

**The `kernel=` value is a Windows-style path, and the backslashes are doubled.** This is the
detail that most often goes wrong. Then, from PowerShell:

```powershell
wsl --shutdown
wsl
```

and re-run §7.1. Inside WSL, `uname -r` should now report your kernel rather than the Microsoft
one. **Do not proceed until `NETEM_OK` prints.**

> **Not verified:** the custom-kernel path was never exercised on this machine — the stock
> Microsoft kernel 6.18.33.2 already had `sch_netem` as a module, so the gate passed on the first
> try. The `.wslconfig` `kernel=` line, the doubled backslashes and the build recipe above are
> reconstructed from the README, SPEC §1.1 and Microsoft's documented behaviour. Check
> Microsoft's current `.wslconfig` documentation for the authoritative syntax before you trust
> the exact spelling, and expect to iterate on the kernel `.config`.

Editing `.wslconfig` is the **single unavoidable Windows-side step** in the whole project, and
only on machines that need a custom kernel. SPEC §1.1 mandates the fallback, and a custom kernel
can only be activated through that file.

---

## 8. `check-env`, twice

`check-env` is the gate between "installed" and "trust the numbers". Run it twice: once as
yourself, once as root. It **never escalates by itself** — as your user it prints the exact `sudo`
commands for the root half and exits.

### 8.1 Non-root

```bash
cd ~/pqbench
.venv/bin/python -m pqbench check-env
```

This is the **actual output from this machine** with everything installed (§10 and §11 done).
Use it as your reference for "it worked":

```
pqbench check-env v0.1.0 — kernel 6.18.33.2-microsoft-standard-WSL2, python 3.14.4 (/home/heliosfr/pqbench/.venv/bin/python), euid 1000 (not root)
[PASS] python version       python 3.14.4 (>= 3.11)
[PASS] kernel config        NET_SCH_NETEM=m NET_SCH_TBF=m NET_SCH_PRIO=m NET_NS=y VETH=y  (/proc/config.gz)
[PASS] netem module         /lib/modules/6.18.33.2-microsoft-standard-WSL2/kernel/net/sched/sch_netem.ko (loaded)
[PASS] tools                ip=/usr/sbin/ip tc=/usr/sbin/tc tcpdump=/usr/bin/tcpdump ethtool=/usr/sbin/ethtool ping=/usr/bin/ping
[PASS] build tools          cargo=/home/heliosfr/.cargo/bin/cargo cc=/usr/bin/cc cmake=/usr/bin/cmake pkg-config=/usr/bin/pkg-config git=/usr/bin/git
[PASS] python deps          scapy 2.7.0, dpkt 1.9.8, matplotlib 3.11.2, numpy 2.5.3, PyYAML 6.0.3
[PASS] pqbench-core         list-groups OK
        pqbench-core 0.1.0, rustls 0.23.45, aws-lc-rs 1.18.1
        named groups offered by the provider:
          X25519MLKEM768         0x11ec   config=hybrid     available=True
          secp256r1MLKEM768      0x11eb   config=-          available=True
          X25519                 0x001d   config=classical  available=True
          secp256r1              0x0017   config=-          available=True
          secp384r1              0x0018   config=-          available=True
          MLKEM768               0x0201   config=pq_only    available=True
          MLKEM1024              0x0202   config=-          available=True
        target key-exchange configurations:
          classical  -> X25519             available
          hybrid     -> X25519MLKEM768     available
          pq_only    -> MLKEM768           available
          cert profile ecdsa_p256  available
          cert profile mldsa44     available
[PASS] certificates         /home/heliosfr/pqbench/fixtures/certs/manifest.json (root_in_chain=False)
          ecdsa_p256  available  (ECDSA_P256_SHA256; depths 1, 2, 3)
          mldsa44     available  (ML_DSA_44; depths 1, 2, 3)
[PASS] loopback handshake   6/6 handshakes succeeded
        functional check over 127.0.0.1 — NOT a benchmark (loopback MTU is unrealistic)
          classical  ecdsa_p256  OK  group=X25519 kind=Full handshake=0.59 ms client_hello=220 B server_flight=756 B chain=462 B
          classical  mldsa44     OK  group=X25519 kind=Full handshake=0.51 ms client_hello=220 B server_flight=6701 B chain=4059 B
          hybrid     ecdsa_p256  OK  group=X25519MLKEM768 kind=Full handshake=0.49 ms client_hello=1404 B server_flight=1844 B chain=462 B
          hybrid     mldsa44     OK  group=X25519MLKEM768 kind=Full handshake=0.53 ms client_hello=1404 B server_flight=7789 B chain=4059 B
          pq_only    ecdsa_p256  OK  group=MLKEM768 kind=Full handshake=0.55 ms client_hello=1372 B server_flight=1811 B chain=462 B
          pq_only    mldsa44     OK  group=MLKEM768 kind=Full handshake=0.49 ms client_hello=1372 B server_flight=7757 B chain=4059 B
[SKIP] root checks          euid 1000 is not root
        Root-only checks skipped. Run the definitive checks with:
          sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root && echo NETEM_OK
          sudo /home/heliosfr/pqbench/.venv/bin/python -m pqbench check-env --full
check-env: OK (9 passed, 0 warnings, 1 skipped, 0 failed)
```

How to read it:

* Exit code is **0 iff nothing that was checked failed**. Warnings and skips do not fail it.
* `[FAIL] pqbench-core` if **`classical` (X25519) or `hybrid` (X25519MLKEM768) is missing** — SPEC
  §3.1 requires both. Only `pq_only` may be absent (that is a WARN).
* The `loopback handshake` rows are a **functional** check, not a benchmark: loopback MTU is
  unrealistic. But the byte counts are real and are a good sanity check against the spec numbers —
  `client_hello` 220 B (Sparrow/classical) / 1404 B (Osprey/hybrid) / 1372 B (Falcon/pq_only), and
  server flights ≈756/1844/1811 B with ECDSA depth 1, 6701/7789/7757 B with ML-DSA-44 depth 1. The
  ECDSA flights move by a few bytes between handshakes because a P-256 signature's DER length does
  (run #1: 753–756 / 1841–1844 / 1810–1812 B, modes 755 / 1843 / 1811); the ML-DSA flights are
  byte-identical every time.
* `--no-loopback` skips those six handshakes if you just want the environment report.
* Handshake times of **~0.5 ms** are correct here. If you see a constant **~17 ms**, you are
  running a build from before the aws-lc RNG-warm-up fix — see §16.5.

The three key-exchange configurations carry display **codenames** in the figures and the
dashboard (source of truth: `pqbench/codenames.py`); the canonical names stay
`classical` / `hybrid` / `pq_only` in YAML, on the command line and in the database:

| codename | config | named group | codepoint | colour |
|---|---|---|---|---|
| **Sparrow** | `classical` | X25519 | `0x001d` | blue `#2a78d6` |
| **Osprey** | `hybrid` | X25519MLKEM768 | `0x11ec` | orange `#eb6834` |
| **Falcon** | `pq_only` | MLKEM768 | `0x0201` | aqua `#1baf7a` |

("Falcon" here is the post-quantum *key exchange* ML-KEM-768 and is unrelated to the
FN-DSA/Falcon signature scheme. The codename carries that disclaimer.)

### 8.2 Root

```bash
sudo /home/$USER/pqbench/.venv/bin/python -m pqbench check-env --full
# or, equivalently:
make check-env-full
```

Use the **absolute path to the venv interpreter** — `sudo`'s `secure_path` will not find
`.venv/bin/python` by a relative path, and `sudo pqbench` will not find the console script either.
`make check-env-full` does the `$(abspath …)` for you.

Run it from an interactive shell so sudo can prompt. It re-runs the whole non-root report (as
root) and then adds:

1. the **§1.1 netem gate** through `tc`;
2. the **namespace self-test** from `docs/research/netns-netem.md` §11, with throwaway names
   (`pqb_st_c`/`pqb_st_s`, `10.99.0.0/24`) so it can never collide with a sweep's `ns_client`/
   `ns_server`.

The self-test steps, each printed as `ok  ` or `FAIL`:

| step | what it proves |
|---|---|
| `namespaces` | two namespaces + veth pair, MTU 1500, offloads off, static ARP |
| `segmentation guard` | **the validity gate — see §8.3** |
| `baseline RTT` | median under 5 ms over 10 pings with no netem |
| `netem 50 ms RTT` | 25 ms installed per direction → ping median lands within tolerance |
| `netem removed` | qdisc back to `noqueue` (`assert_clean`) |
| `netem 20% loss` | netem drop counters actually increase |
| `netem removed` | clean again |
| `frame size` | **max captured Ethernet frame ≤ 1514 B**. A larger frame means segmentation offload is still on and every packet boundary in your data is fake |
| `lossy bulk transfer` | ~1 MiB each way through a lossy link, netem drops > 0 |
| `drop granularity s2c` / `c2s` | one netem drop removed **one** MSS, not two |

Everything the self-test creates is torn down by context managers, including on an exception or
Ctrl-C.

### 8.3 The measurement-validity gate — read this before trusting a new dataset

`check-env --full` contains the project's **measurement-validity gate**. **It has been executed on
this machine, under root, and it PASSED** — 1-MSS drop granularity in both directions (server→client
20 of 21 measurable gaps single-segment, client→server 27 of 27). An earlier version of this section
said it had never been run anywhere; that is no longer true.

**Two caveats that mean you should still run it yourself.** It wrote **no log file**, and the captures
it measured have since been overwritten (`runs/<run_id>/pcaps/` is derived from `run_id`, which
restarts at 1 in every database — see `docs/RESULTS-CLIFF.md` §5.1), so the pass is *recorded* rather
than re-derivable. Run it with its output captured:

```bash
sudo $(pwd)/.venv/bin/python -m pqbench check-env --full 2>&1 | tee docs/qa/check-env-full.log
```

What *is* machine-checkable without re-running it is any post-fix dataset's own guard read-back
(`tcp_min_tso_segs=1` in both namespaces, `gso_max_segs=1` on both veth ends, `verified:true` —
identical in all 50 of `cliff.db`'s blocks) plus zero oversized frames at every MTU. Those are
consistent with 1-MSS granularity; neither is the direct measurement.

The bug it exists to catch: `net.ipv4.tcp_min_tso_segs` defaults to **2**, so TCP hands the stack
two-segment GSO units. The netem qdisc sits *before* those units are segmented into wire frames,
so **one netem drop removes two consecutive segments**. A frame-size check cannot see this and
never could — the surviving frames are a perfectly legal 1514 bytes, because segmentation happens
after the qdisc. The only witness is the size of the holes the first pass leaves in the sequence
space: under honest per-packet loss almost every hole is one MSS; with super-packets every hole is
a multiple of two.

The fix is implemented in `pqbench/netns.py`: `net.ipv4.tcp_min_tso_segs=1` in **both** namespaces
(removes the *floor* in `tcp_tso_autosize`) and `gso_max_segs 1` on **both** veths (removes the
*ceiling* — the `min_t(u32, segs, sk->sk_gso_max_segs)` clamp in `tcp_tso_segs()`), each read back
and verified, and setup fails loudly if either did not take. A sweep that ran with the guard
records `segmentation_guard=one_segment_per_skb/v1` in `runs.notes`, so a dataset says so itself:

```bash
sqlite3 "file:results.db?mode=ro" \
  "SELECT run_id, notes FROM runs WHERE notes LIKE '%segmentation_guard=%';"
```

**So: run `check-env --full` and confirm the `segmentation guard` and both `drop granularity`
steps say `ok` before you believe a sweep.** The existing run #1 (the dataset handed over with
this project) is **pre-fix**: its byte-level loss ran at **≈1.63×** the configured rate (1.625 MSS
removed per drop, measured over the whole run — `docs/RESULTS-RUN-1.md` §5.2), losses are
correlated in pairs, and loss-exposure granularity is 2 segments, which roughly halves the
harness's sensitivity to exactly the packet-count differences the project exists to measure. The
certificate result survives that comfortably (z = 5.75); the key-exchange comparison does **not**,
and must be reported as **NOT RESOLVED** rather than as a null or as "no effect". The post-fix
`cliff.db` answers the key-exchange question on a sharper design — `docs/RESULTS-CLIFF.md`. **The
gate has since been executed under root and it passed** (1 MSS in both directions); it left no log,
so re-run it with its output captured if you need the artefact.

Expected `ok` line, from `docs/IMPLEMENTATION-NOTES.md`:

```
ok   segmentation guard: one_segment_per_skb/v1: net.ipv4.tcp_min_tso_segs=1, gso_max_segs=1 …
```

---

## 9. The sudo / root model

Namespaces, `tc`, `ethtool -K` and `tcpdump` need root. The Rust build and the analysis do not.
The harness never asks you to run the whole thing as root.

### 9.1 Which commands need root

| needs root | does not |
|---|---|
| `sweep`, `smoke` (they re-exec themselves) | `check-env` (without `--full`) |
| `check-env --full` (you invoke it under sudo yourself) | `build-core` — **refuses** to run as root |
| the §7.1 `tc` gate | `generate-certs`, `analyse`, `list-runs`, `init-db` |
| | `watch` — **refuses** to run as root (it needs no privileges) |

### 9.2 Why the CLI re-execs itself

`sweep` and `smoke` do the planning as **you**: load the YAML, capture the environment, validate
the grid against the provider and the certificate manifest, build and shuffle the plan, print the
duration estimate. Then they re-exec:

```
sudo env PYTHONUNBUFFERED=1 <abs venv python> -m pqbench <subcommand> … \
     --invoker-uid U --invoker-gid G --repo-root R --git-commit SHA --invoked-via-sudo
```

Three reasons this shape matters:

1. **Every path is made absolute first**, and output directories are created **by you**, so they
   stay yours.
2. **The plan seed is pinned** on the command line, so the root process reconstructs exactly the
   plan you were shown the estimate for.
3. **One long-lived root process runs the whole sweep**, so sudo's 15-minute timestamp never
   matters. You type your password once, at the start, for a three-hour run.

Everything root creates — the SQLite database, pcaps written by `tcpdump -Z root`, figures, CSVs,
the calibration file — is `chown`ed back to `--invoker-uid`/`--invoker-gid` (falling back to
`SUDO_UID`/`SUDO_GID`, then the owner of the repo root). The database uses
`journal_mode=DELETE` specifically so no root-owned `-wal`/`-shm` sidecars are left behind for you
to trip over.

### 9.3 sudo needs a password here

On the reference machine **`sudo` requires a password and there is no `NOPASSWD` rule**. That is
fine and expected: you are prompted once per command that escalates. Do not add a `NOPASSWD` rule
on this project's account just to make automation easier — the whole point of the re-exec design
is that one prompt covers the whole run.

### 9.4 No TTY → exit code 3, not a hang

If stdin is not a terminal, sudo cannot prompt. Rather than hang, the CLI prints the exact command
and exits **3**:

```
pqbench: this subcommand needs root (network namespaces, tc, tcpdump) and sudo needs a
terminal to ask for your password, but stdin is not a TTY. Run it from an interactive
shell, or run exactly:

  sudo env PYTHONUNBUFFERED=1 /home/you/pqbench/.venv/bin/python -m pqbench sweep …
```

Exit codes across the CLI: `0` OK, `1` failure, `2` configuration error (bad grid, missing
required kex, refused `--resume` because the environment drifted), `3` no TTY.

---

## 10. Building the Rust core

```bash
cd ~/pqbench
make build-core
```

which is `cd pqbench-core && cargo build --release` with `~/.cargo/bin` on `PATH`, followed by
`ls -l` of the binary. Equivalent:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd ~/pqbench/pqbench-core && cargo build --release
ls -l target/release/pqbench-core
```

**The first build takes several minutes** — it compiles `aws-lc-sys`, which is a large C codebase,
which is also why §3's `build-essential`, `cmake` and `pkg-config` are mandatory. Subsequent builds
are seconds.

Never build as root. `pqbench build-core` refuses (cargo is not on sudo's `secure_path`, and a
root-owned `target/` is a nuisance you then have to `chown` out of).

Verify the binary works and reports what the provider offers:

```bash
./pqbench-core/target/release/pqbench-core list-groups
```

Optional but recommended — the full Rust gate (35 unit tests + 10 loopback tests, clippy with
warnings as errors, and a formatting check), all clean on this machine:

```bash
make test-core     # cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```

---

## 11. Generating certificates

```bash
.venv/bin/python -m pqbench generate-certs     # == make certs
```

This runs the core's `gen-certs` and writes, by default, both profiles at all three depths:

```
fixtures/certs/<profile>/depth<N>/{ca.pem,chain.pem,leaf.pem,leaf.key}
fixtures/certs/manifest.json
```

Default profiles `ecdsa_p256,mldsa44`; default depths `1,2,3`. Flags: `--out PATH`,
`--profiles P,...`, `--depths N,...`, `--core PATH`, `--force` (overwrite existing).

Depth N means **N certificates are sent**; the root is never sent (`root_in_chain=False` in the
manifest). `check-env` reads this manifest and reports both profiles as `available` with
`depths 1, 2, 3` when this worked.

If `mldsa44` comes back unavailable, the manifest records the reason, and a sweep will **drop**
that profile (logged, and written into `runs.notes` / `runs.cert_profiles_json`) rather than
silently substitute anything. The usual cause is an rcgen built with its default `ring` backend
instead of `aws_lc_rs` — see §16.4.

`fixtures/certs/` is `.gitignore`d: certificates are generated per machine, never committed.

---

## 12. The smoke test

**Do not skip this, and do not attempt the full sweep before it passes end to end.**

```bash
.venv/bin/python -m pqbench smoke        # == make smoke
```

`smoke` is `sweep --config configs/sweeps/sweep-smoke.yaml` followed by `analyse`. The smoke grid
(`configs/sweeps/sweep-smoke.yaml`) is 3 RTTs `[0, 20, 100]` ms × 2 kex `[classical, hybrid]` × 1 cert
`[ecdsa_p256]` × 5 repetitions = **30 trials**, warm-up 1, `pcap: true`, `capture_packets: true`
(the smoke run is what exercises the per-packet table), `loss_probe: false`. **Estimated duration
≈ 25 s.** It asks for your password once, because it re-execs as root exactly like a real sweep.

What proves it worked:

* it prints the **measured-vs-configured RTT table** for every profile block, and each block's
  verification passes;
* `smoke.db` exists and is populated;
* **five figures** appear in `figures/smoke/`;
* it writes `smoke.db.calibration.json` **and** `calibration.json` — the second one calibrates the
  duration estimate of every later sweep, which is why §13's estimate is worth reading.

Inspect it:

```bash
.venv/bin/python -m pqbench list-runs --db smoke.db
ls figures/smoke/
```

If `smoke` fails, fix that before going further: it exercises every moving part of the full sweep
(namespaces, netem, ping verification, tcpdump, both Rust processes, SQLite writes, the chown-back,
teardown, and the analysis) in 25 seconds instead of three hours.

---

## 13. The full sweep

### 13.1 Dry run first

```bash
.venv/bin/python -m pqbench sweep --config sweep.yaml --dry-run    # == make sweep-dry-run
```

No root needed. It prints the plan size, the first trials and the duration estimate (calibrated by
§12), and the `plan:` line showing the `pcap` / `capture_packets` settings in force.

The default grid in `sweep.yaml` is SPEC §5: latencies `[0, 20, 50, 100, 200]` ms × per-direction
loss `[0, 0.5, 1, 2, 5]` % × kex `[classical, hybrid, pq_only]` × certs `[ecdsa_p256, mldsa44]` ×
`chain_depths: [1]` × 100 repetitions (warm-up 10) = **15,000 trials**. Set
`chain_depths: [1, 2, 3]` for the chain-depth study — that triples it to 45,000 trials.

The uncalibrated estimate on the reference machine is **≈ 2.8 h (range 2.4–4.2 h)**. Run #1
actually took **3 h 02 m 35 s (10,955 s)** for 15,000 trials with **0 failures** and 25/25 emulation
blocks verified ok.

### 13.2 Run it

```bash
.venv/bin/python -m pqbench sweep --config sweep.yaml           # == make sweep
```

You are prompted for your password once, at the re-exec. Then it runs for about three hours. Leave
the shell open; watch it in a second shell with §14.

Useful flags: `--db PATH` (default `results.db`), `--seed N` (the shuffle seed; random and
recorded by default), `--pcap-dir PATH` (default `<repo>/runs`), `--cert-root PATH`, `--core PATH`,
`--notes TEXT` (free text into `runs.notes`), `--calibration PATH`.

What the sweep does, in order:

1. Load the YAML; capture the environment (git commit, `list-groups` versions, kernel, CPU).
2. Validate the grid. `classical` and `hybrid` are **required** (SPEC §3.1) — a provider missing
   either stops the sweep with **exit 2** before anything is planned. `pq_only` and `mldsa44` may
   be dropped (logged and recorded), never substituted.
3. Build the plan — every (profile × kex × cert × depth) cell × repetitions — and **shuffle** it
   with a recorded seed, so thermal and background drift is spread over all conditions rather than
   concentrated in whichever cell ran last.
4. Re-exec as root (§9); create the run row.
5. Per profile block: install netem on both veth ends, **verify the RTT with ping** (median of 20+
   replies within `max(2 ms, 10%)`), run a 1000-ping loss probe on lossy profiles, store the
   verification — and **abort the sweep if the emulation is off**, because an emulator that lies
   produces plausible wrong data.
6. Per trial: flush the TCP metrics cache in both namespaces, start the server in `ns_server`,
   wait for its `READY ip:port` line, start `tcpdump` on `veth-c`, run the client in `ns_client`,
   collect both JSON results, stop the capture, analyse the pcap, and **write the row
   immediately** — a crash three hours in loses nothing.
7. Tear down netem and namespaces (guaranteed, also on Ctrl-C) and `chown` the outputs back to you.

Disk during the run: pcaps under `runs/<run_id>/pcaps/` — budget **0.5 GB** for the default grid,
though run #1 actually wrote **138 MB** (~9 KB per trial). Every number is already in the database,
so the directory is safe to delete after `analyse` if space matters.

### 13.3 If it is interrupted

```bash
.venv/bin/python -m pqbench sweep --config sweep.yaml --resume            # most recent unfinished run
.venv/bin/python -m pqbench sweep --config sweep.yaml --resume 1          # a specific run_id
```

Resume continues under the **same `run_id`**: the YAML must be identical to the stored
`sweep_config_json`, the stored `plan_seed` is reused so the plan is reconstructed exactly, and
every trial already stored — success **or** failure, because failures are data — is skipped.

The environment is re-validated too, because a run must be homogeneous. If the rustls /
aws-lc-rs / `pqbench-core` version, the kernel, the WSL build, the CPU model, the available kex
configs or certificate profiles, `initcwnd` or the git commit SHA differ (typically after
`make build-core`, a WSL update or a checkout), the resume is **refused with exit 2**. Either
start a new run, or pass `--allow-env-drift` to continue anyway — in which case a dated line
`resumed <time> with environment drift: field: old -> new; …` is appended to `runs.notes`, so the
dataset documents its own inhomogeneity. The check runs before the sudo prompt and again in the
root process.

### 13.4 Analyse

```bash
.venv/bin/python -m pqbench analyse --run-id 1 --out figures/      # == make analyse RUN_ID=1
.venv/bin/python -m pqbench list-runs                              # what is in results.db
```

Five figures, each as PNG (300 dpi) + SVG + a tidy CSV holding exactly the plotted numbers:
`fig1_handshake_vs_latency`, `fig2_handshake_vs_loss`, `fig3_bytes_on_wire`,
`fig4_packet_count_distribution`, `fig5_tail_latency`. Statistics are **medians and percentiles,
never means** — network latency is right-skewed and a mean misleads.

`init-db` (`--db PATH`, or `--path PATH`, the SPEC §5 spelling) creates the empty schema up front
if you want it; `sweep` does it anyway.

### 13.5 Sanity-check the result against run #1

Run #1 is in `results.db` as `run_id 1`. **Open it read-only** so you can never disturb a sweep in
progress:

```bash
.venv/bin/python - << 'PY'
import sqlite3
db = sqlite3.connect('file:/home/heliosfr/pqbench/results.db?mode=ro', uri=True)
for row in db.execute("SELECT run_id, status, started_at, finished_at FROM runs"):
    print(row)
PY
```

Headline numbers from run #1, for comparison (all from the pre-fix dataset — §8.3):

* 15,000 trials, 0 failed, 25/25 emulation blocks verified ok, 3 h 02 m 35 s (10,955 s).
* **Key exchange** (retransmission rate from `TCP_INFO`, pooled over 3,600 measured lossy trials
  per arm): Sparrow 9.08%, Osprey 9.64% (+0.56 pp ±1.35, z = 0.81), Falcon 9.75%
  (+0.67 pp ±1.35, z = 0.97) — **NOT RESOLVED, not "no effect"**. The direction matches theory but
  the effect is about half the harness's resolution, and run #1 is pre-fix data whose s2c
  sensitivity was halved besides. The post-fix `cliff.db` shows the key exchange *does* cost
  +3.43 pp once its ClientHello crosses the MSS — `docs/RESULTS-CLIFF.md`.
* **Certificate** (5,400 measured lossy trials per arm): ecdsa_p256 7.87% vs mldsa44 11.11%,
  **+3.24 pp ±1.10, z = 5.75 — significant**.
* Median handshake time is identical across all three key exchanges at every latency/loss cell
  (< ~0.3 ms apart): TLS 1.3 completes in one RTT, and measured handshake time tracks the
  configured RTT almost exactly.
* At 0% loss there are **zero** retransmissions anywhere — nothing to optimise on a clean link.
* ML-KEM's own computation costs **+0.05 ms**, visible only at 0 ms RTT (p50 0.510 ms Sparrow vs
  0.563 ms Osprey, Falcon 0.519 ms) and invisible at every real latency. (The ~0.2 ms / 0.56-vs-0.77 ms
  figure that circulated in the handoff brief is **not reproducible** from run #1 under any slicing —
  see `docs/RESULTS-RUN-1.md` §3.5 and §6.4 #2.)

If your re-run disagrees wildly with these, suspect the emulation before the cryptography: check
the per-block RTT verifications and the §8.3 guard first.

---

## 14. The live dashboard

A sweep prints one line per trial, which is fine for a log and useless for watching 15,000
handshakes.

### 14.1 Start it

In a **second WSL2 shell**, as your **normal user** (it refuses to run as root — it needs no
privileges) while the root sweep writes:

```bash
cd ~/pqbench
.venv/bin/python -m pqbench watch --db results.db       # == make watch
```

Defaults: host `127.0.0.1`, port `8787`, refresh 2 s (minimum 0.5). Ctrl-C stops it. A database
that does not exist yet is **not** an error — the page says *waiting for sweep to start* and picks
the run up as soon as `sweep` creates it. The dashboard opens every database `mode=ro`, so
watching can never corrupt a sweep.

Options: `--run-id N` (default: the latest), `--refresh SECONDS`, `--host ADDR`, `--port N`,
`--open` (best-effort `webbrowser.open`; a WSL2 shell often has no handler, so expect this to do
nothing), `--once` (print one JSON snapshot — the same document `/api/state` serves — and exit),
and `--demo [--demo-rate N] [--demo-config PATH]`.

Try it before you have any data at all:

```bash
.venv/bin/python -m pqbench watch --demo               # == make watch-demo
```

`--demo` writes a deterministic synthetic run — realistic byte counts, RTT-proportional handshake
times, and one deliberately failed RTT verification so you can see what the red row looks like —
into a temporary database that is deleted on exit (or into `--db PATH`, which must not already
exist). It never touches `results.db`.

The page shows: run id and status; progress tiles (trials done/planned, a percentage meter, trials
per minute, ETA, elapsed, failures, current block); the codename legend; one **emulation** row per
network profile with configured vs measured RTT, Δ, tolerance and a `✓ pass` / `✗ fail` /
`… pending` verdict, loss, capture health, netem drops and trials done; three charts (median
handshake time vs RTT with a p25–p75 band — with a median/tail metric toggle — handshake bytes per
group, and the data-packet-count distribution per codename), each with a table view; and a feed of
the last 40 trials, failures highlighted.

### 14.2 From a Windows browser — nothing to configure

Open this in your Windows browser:

```
http://127.0.0.1:8787
```

WSL2 forwards localhost, so the **default loopback bind is already reachable from the Windows PC
this WSL2 instance runs on**. This was verified with Windows `curl.exe` against a loopback-only
bind. No port proxy, no firewall rule, no `--host` change.

### 14.3 From another device — phone, second laptop

Other devices cannot reach it that way, because WSL2 sits behind a NAT on a private Hyper-V
network. Two steps:

1. In WSL, bind every interface:

   ```bash
   .venv/bin/python -m pqbench watch --db results.db --host 0.0.0.0 --port 8787
   # == make watch-lan
   ```

   Any host other than `127.0.0.1` prints a warning, deliberately — see the security note below.

2. In a Windows PowerShell **running as administrator**:

   ```powershell
   powershell -ExecutionPolicy Bypass -File \\wsl.localhost\Ubuntu\home\<you>\pqbench\scripts\wsl-expose.ps1
   ```

   The script asserts it is elevated, asks WSL for its current address (`wsl -- hostname -I`),
   replaces any stale `netsh interface portproxy` entry with one pointing at that address, adds an
   inbound TCP firewall rule named `pqbench watch <port>` **scoped to private networks only**, and
   prints every URL the machine is reachable on.

   Parameters: `-Port N` (default 8787), `-Remove` (tear down the port proxy entry and the
   firewall rule).

**Re-run the script after every WSL restart** — the WSL2 address changes on `wsl --shutdown`, and
the port proxy then points at nothing.

**Security:** the JSON API is **unauthenticated**. It is read-only and never writes to the results
database, but it exposes the run configuration and results to anyone who can reach the port. Keep
the default loopback bind unless you actually need another device, and prefer a trusted network
(or a Tailscale/VPN address) over a public one.

---

## 15. WSL2-specific caveats

### 15.1 Namespaces vanish on `wsl --shutdown`

`wsl --shutdown` (and a Windows reboot, and WSL's own idle shutdown) destroys the VM, and with it
`/run/netns`. Nothing in this project is expected to survive that, and nothing has to be: SPEC
requires all namespace setup to be **idempotent and re-creatable from scratch**, and it is —
`NamespaceManager` deletes stale `ns_client`/`ns_server` namespaces and veths **first**, then
builds fresh ones. Teardown is guaranteed by context managers, including on Ctrl-C and on an
exception.

The practical consequences:

* A sweep interrupted by a shutdown is resumed with `--resume` (§13.3), not repaired by hand.
* If you ever do find a stale namespace after an unclean kill, `check-env --full` and the next
  sweep will clean it up. To do it by hand:

  ```bash
  sudo ip netns list
  sudo ip netns del ns_client; sudo ip netns del ns_server
  sudo tc qdisc show dev lo          # should be noqueue/mq, with no netem
  ```
* A port proxy created by `wsl-expose.ps1` survives the shutdown but now points at the old
  address — re-run the script (§14.3).

### 15.2 The Hyper-V clock

WSL2 is a VM on a Hyper-V synthetic clock, and the guest clock can drift or jump relative to
Windows — most visibly after the host sleeps or hibernates. The harness is built so this does not
contaminate the measurements:

* Every duration in the dataset comes from **`std::time::Instant`** in the Rust processes — a
  monotonic clock, in nanoseconds — never from wall-clock subtraction. Wall-clock timestamps
  appear only as run metadata (`started_at`, `finished_at`) and in pcap frame times.
* The emulation is **verified against itself**, not against an absolute clock: `ping` medians are
  compared to the configured RTT before every profile block, and stored in
  `profile_verifications` and `trials.measured_rtt_ms`.

What to do about it anyway, since a three-hour run is a long time to leave to chance:

* **Disable Windows sleep/hibernate for the duration of the sweep.** A suspend mid-run is the one
  event most likely to produce an odd block: the guest clock resynchronises afterwards and, worse,
  the whole VM was frozen in the middle of a handshake.
* Run on AC power, not battery — the run records power state, and CPU frequency scaling is a real
  source of drift across a shuffled three-hour grid.
* If a block's RTT verification fails right after a resume from sleep, do not "fix" it by widening
  `rtt_tolerance`. Re-run the block.

> **Not verified:** no clock-drift incident was observed on this machine during run #1, so the
> mitigations above are precautions, not lessons learned.

### 15.3 Never run the sweep from a `/mnt/c` working directory

§2 covers the repository. The *working directory* deserves its own warning because it is a
separate mistake: even with the repo correctly at `~/pqbench`, launching from a `/mnt/c` cwd means
relative paths (`--db results.db`, `--out figures/`, `--config sweep.yaml`) resolve onto the 9p
mount before the sudo re-exec makes them absolute. You then get the database, the pcaps
and every figure written across the translation layer, inside the measurement loop, with
permissions the `chown`-back cannot express.

```bash
cd ~/pqbench      # always, before sweep / smoke / watch
pwd               # /home/<you>/pqbench
```

### 15.4 Two other WSL2 habits worth having

* **WSL appends the Windows `PATH` to yours.** That is how a Windows `cargo`, `python`, or
  `curl.exe` ends up shadowing the Linux one. `command -v <tool>` before you debug anything
  strange; anything under `/mnt/c/` is the wrong tool (§4).
* **`sudo` inside WSL2 is ordinary `sudo`** (sudo-rs on 26.04) and works normally. There is no
  WSL-specific privilege trick in this project.

---

## 16. Troubleshooting

Each entry starts with the symptom as you would actually see it.

### 16.1 `Error: Specified qdisc kind is unknown.` from `tc … netem`

**Symptom:** the §7.1 gate fails; `check-env` shows `netem module` not found or `kernel config`
missing `NET_SCH_NETEM`.
**Cause:** your WSL2 kernel has no `sch_netem`.
**Fix:** §7.3 — build a custom WSL2 kernel with `CONFIG_NET_SCH_NETEM` (plus `TBF`, `PRIO`,
`NET_NS`, `VETH`) and activate it with a `kernel=` line in Windows' `%USERPROFILE%\.wslconfig`
(a **Windows-style path with doubled backslashes**), then `wsl --shutdown`. Nothing else in the
project works until the gate prints `NETEM_OK`.

### 16.2 The sweep aborts seconds after launch, on the first lossy profile

**Symptom:** you start a three-hour sweep, and it dies almost immediately while verifying the
first profile that has loss > 0 — a timed-out 1000-packet loss probe.
**Cause (a real bug, fixed):** `ping` does not honour its send interval when replies are delayed.
Measured on this machine: 5.03 ms per packet at 0 ms RTT versus 9.79 ms per packet at 24 ms. The
penalty is a flat ~+4.8 ms per send and **saturates** — it does not scale with RTT. So the
1000-ping probe needed ~10 s against a 10.04 s timeout, and lost the race.
**Fix (already in the code):** a hard 12 s ping deadline, a timeout derived from it, and — more
importantly — a failed loss probe is now recorded as a **warning** instead of aborting a
three-hour run.
**If you still see it:** you are on a build from before that fix. Confirm with
`git log --oneline -- pqbench/netns.py`, and as a stopgap set `loss_probe: false` in your YAML
(the RTT verification, which is the load-bearing check, is unaffected).

### 16.3 A stored median RTT below the stored minimum

**Symptom:** `profile_verifications` (or the dashboard's emulation row) shows a median RTT that is
*lower than the minimum* for the same block, usually at 100 ms or 200 ms.
**Cause (a real bug, fixed):** iputils `ping` prints **fewer decimals as RTT grows** — whole
milliseconds at ≥ 100 ms — while its summary line keeps 3 decimal places. The verifier mixed the
two sources, so a coarsely-quantised per-reply median could fall below a finely-printed minimum.
**Fix (already in the code):** the reply-line resolution is derived from the printed digits,
recorded as `profile_verifications.rtt_quantum_ms`, and order statistics are projected onto the
measured range. This bumped `SCHEMA_VERSION` to 2.
**If you still see it:** your database predates schema version 2. Do not mix it with newer data.

### 16.4 `cert profile mldsa44 unavailable`

**Symptom:** `check-env` reports `mldsa44` unavailable (with a reason), or a sweep logs that it
dropped the `mldsa44` cert profile and recorded that in `runs.notes`.
**Cause:** the certificate generator could not produce ML-DSA-44. The usual reason is an **rcgen
built with its default `ring` backend**, which cannot do ML-DSA. This project pins rcgen 0.14.10
with `default-features = false, features = ["aws_lc_rs","pem"]` precisely to avoid that.
**Fix:** check `pqbench-core/Cargo.toml` for that feature selection, `cargo clean` in
`pqbench-core`, `make build-core`, then `make certs --force` (`pqbench generate-certs --force`).
**Note:** a sweep will happily continue without `mldsa44` — but then you lose the *one*
statistically significant result the project has (§13.5), so fix it rather than proceed.

### 16.5 Every handshake reads a constant ~17 ms

**Symptom:** loopback handshakes in `check-env` (or every trial in a sweep) take ~17 ms regardless
of configuration, instead of the 0.4–0.6 ms `check-env` shows above.
**Cause (a real bug, fixed):** **aws-lc seeds its RNG lazily** — the first `SecureRandom::fill` in
a process costs ~16.5 ms, versus ~2 µs afterwards. Because every trial spawns a fresh server
process, that one-off cost landed *inside the timed handshake* and dominated every measurement.
**Fix (already in the code):** the crypto is warmed **before** the server prints `READY` and
before the client connects. Loopback handshakes went from ~17 ms to 0.4–0.6 ms.
**If you still see it:** you are running a pre-fix core. `make build-core` from a current
checkout, then re-run `check-env`.

### 16.6 The bytes chart labels look wrong

**Symptom:** the dashboard's bytes chart describes application-level TLS byte counts as "wire
bytes".
**Cause:** a labelling bug, since fixed (labels only — no number was ever wrong).
**Fix:** update the checkout. Note the distinction is real and worth keeping straight:
`bytes_c2s` / `bytes_s2c` are TLS record bytes including 5-byte headers but **no TCP/IP headers**,
measured by a `CountingStream` below the TLS layer; true wire facts (frame counts, `max_packet_size`)
come from the pcap.

### 16.7 `ensurepip is not available` / `make venv` fails

**Symptom:** `python3 -m venv .venv` or `make venv` fails complaining about `ensurepip`, or the
new `.venv` has no `pip`.
**Cause:** Ubuntu 26.04's `python3` ships neither `ensurepip` nor `pip` (verified — §5.1). The
Makefile's `venv` target does not pass `--without-pip`, so it hits this.
**Fix:** §5.2 — `python3 -m venv --without-pip .venv`, then bootstrap pip with `get-pip.py` into
the venv. Do not install dependencies system-wide instead (§5.3).

### 16.8 `sudo: pqbench: command not found`, or root imports different packages

**Symptom:** `sudo pqbench check-env --full` cannot find the command; or as root the harness
complains a Python dependency is missing although `check-env` passed as you.
**Cause:** `sudo`'s `secure_path` does not include `~/pqbench/.venv/bin`, and `sudo` does not
inherit your `PATH`.
**Fix:** always give root the **absolute path to the venv interpreter**:

```bash
sudo /home/$USER/pqbench/.venv/bin/python -m pqbench check-env --full
# or simply:
make check-env-full
```

### 16.9 The command hangs, or exits with code 3 and prints a sudo command

**Symptom:** `sweep`/`smoke` exits 3 with a message ending in "run exactly: sudo env
PYTHONUNBUFFERED=1 …".
**Cause:** stdin is not a TTY, so sudo cannot prompt for a password. There is no `NOPASSWD` rule
on this machine (§9.3).
**Fix:** run it from an interactive shell, or paste the exact command it printed into one. Do not
wrap the sweep in something that detaches stdin.

### 16.10 `max frame … > 1514` in the self-test, or trials flagged `MTU_OVERSIZE`

**Symptom:** `check-env --full`'s `frame size` step fails, or `trials` rows carry the
`MTU_OVERSIZE` guard.
**Cause:** segmentation offload is still enabled on a veth end, so the capture shows aggregated
super-frames and **every packet boundary in the data is fiction**.
**Fix:** confirm `ethtool` is installed (§3) and that setup applied `-K tso off gso off gro off
tx off` to **both** ends. This is a hard stop: the project exists to measure packet boundaries.

### 16.11 `segmentation guard` FAILs, or `drop granularity` FAILs

**Symptom:** in `check-env --full`, `FAIL segmentation guard: …` (a read-back of
`net.ipv4.tcp_min_tso_segs` that is not `1`, or a `gso_max_segs` still at `65535`), or
`FAIL drop granularity s2c: … 2.0 MSS …`.
**Cause:** the 2-MSS super-packet artefact of §8.3 — one netem drop is removing two segments.
**Fix:** two sub-cases.

* **`gso_max_segs` read-back missing or unparsed:** only `ip -d -j link show` prints
  `gso_max_segs`; the plain `ip -j link show` does not. An `ip` too old to report the field at all
  raises here by design. Upgrade `iproute2` (6.19 was used).
* **The value did not take:** setup fails loudly rather than continuing, which is correct. Check
  that `pqbench/netns.py` sets `tcp_min_tso_segs=1` in both namespaces and `gso_max_segs 1` on
  both veths, and that you are not running a pre-fix checkout.

By hand, the equivalent of what the harness does:

```bash
sudo ip netns exec ns_client sysctl -q -w net.ipv4.tcp_min_tso_segs=1
sudo ip netns exec ns_server sysctl -q -w net.ipv4.tcp_min_tso_segs=1
sudo ip -n ns_client link set dev veth-c gso_max_segs 1
sudo ip -n ns_server link set dev veth-s gso_max_segs 1
sudo ip netns exec ns_client sysctl -n net.ipv4.tcp_min_tso_segs        # must print 1
sudo ip -n ns_client -d -j link show dev veth-c | grep -o '"gso_max_segs":[0-9]*'   # must be 1
```

**Never treat a failing drop-granularity step as noise.** It is the only check that can see this
class of error, and run #1 was produced before it existed.

### 16.12 A profile block's RTT verification fails and the sweep aborts

**Symptom:** the sweep stops with an emulation error; the dashboard's emulation row shows
`✗ fail` with measured vs configured RTT and the tolerance.
**Cause:** netem is not delivering the configured RTT. The most common self-inflicted version is
installing the **full** `latency_ms` on both veth ends instead of half — that silently doubles
every latency number, which is exactly why this verification exists and is stored.
**Remember the half-delay rule:** `latency_ms` in the YAML is the target **round-trip** time;
netem is an *egress* qdisc and each packet crosses the veth pair once per direction, so
`NetemController` installs `latency_ms / 2` on **each** end (`tc … netem … delay 25000us` on both
ends gives a 50 ms RTT — note the explicit unit: a bare number in `tc` is **nanoseconds**). Loss is
configured **per direction**, so end-to-end round-trip loss is ≈ 2p and is recorded alongside as
`loss_pct_e2e_roundtrip`.
**Other causes worth checking:** the host slept mid-run (§15.2); heavy background load on the
Windows host; a stale netem qdisc from a killed run (`sudo tc qdisc show dev veth-c`).
**Do not** widen `rtt_tolerance` to make it pass. An emulation that lies produces plausible wrong
data, which is worse than no data.

### 16.13 `--resume` refused with exit 2

**Symptom:** `pqbench sweep --resume` exits 2 complaining the environment differs from the stored
run.
**Cause:** by design — a run must be homogeneous. Typically you rebuilt the core, WSL updated its
kernel, or you changed branch (§13.3).
**Fix:** start a new run, or `--allow-env-drift` if you accept the inhomogeneity — the drift is
then recorded in `runs.notes` so the dataset documents itself. Also check the YAML is byte-for-byte
the one the run was started with; a changed grid cannot be resumed.

### 16.14 `pqbench watch` refuses to start

**Symptom:** it exits complaining it is running as root; or the port is in use.
**Cause / fix:** run it as your **normal user** in a second shell — it needs no privileges and
refuses root deliberately. For a busy port, pass `--port N` (and `-Port N` to
`wsl-expose.ps1` if you are forwarding it).

### 16.15 The dashboard is unreachable from Windows

**Symptom:** `http://127.0.0.1:8787` in a Windows browser does not load.
**Checks, in order:**

1. Is `watch` actually running in WSL? `curl -sS http://127.0.0.1:8787/api/state | head -c 200`
   inside WSL.
2. Right port? `watch` prints it; default 8787.
3. This should need **no** setup from the Windows PC itself (§14.2). If localhost forwarding is
   broken, `wsl --shutdown` then restart, or check for a `[wsl2] localhostForwarding=false` line in
   `%USERPROFILE%\.wslconfig`.
4. From **another** device instead? That genuinely needs `--host 0.0.0.0` plus an elevated
   `scripts/wsl-expose.ps1` (§14.3) — and re-running the script after every WSL restart, because
   the WSL2 address changes.

### 16.16 First `cargo build --release` fails in `aws-lc-sys`

**Symptom:** the build dies in the `aws-lc-sys` build script — a missing compiler, `cmake` not
found, or `pkg-config` not found.
**Cause:** `aws-lc-sys` compiles C. Ubuntu 26.04 ships none of `build-essential`, `cmake`,
`pkg-config` by default (§3).
**Fix:** `sudo apt install -y build-essential cmake pkg-config`, then `make build-core` again.
Expect several minutes for the first successful build.

### 16.17 `cargo` resolves to a Windows executable

**Symptom:** `command -v cargo` prints something under `/mnt/c/`; the build is bizarrely slow, or
produces `.exe` files the orchestrator cannot run.
**Cause:** WSL appends the Windows `PATH`, and you have Rust installed on Windows (§4).
**Fix:** `source "$HOME/.cargo/env"`, or add `export PATH="$HOME/.cargo/bin:$PATH"` to
`~/.bashrc`, and re-check `command -v cargo` → `/home/<you>/.cargo/bin/cargo`.

---

## 17. Final acceptance checklist

Tick every line before you believe a dataset produced on this machine.

```
[ ] pwd is /home/<you>/pqbench            (never /mnt/c — §2, §15.3)
[ ] command -v cargo -> /home/<you>/.cargo/bin/cargo      (§4)
[ ] .venv/bin/python -m pip --version     prints a pip inside .venv     (§5)
[ ] sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root
       -> NETEM_OK                                                       (§7)
[ ] make build-core                        binary exists                 (§10)
[ ] make certs                             manifest lists both profiles, depths 1,2,3   (§11)
[ ] .venv/bin/python -m pqbench check-env  -> check-env: OK (… 0 failed) (§8.1)
[ ] sudo <abs>/.venv/bin/python -m pqbench check-env --full
       -> netem gate ok, segmentation guard ok, BOTH drop granularity steps ok,
          frame size <= 1514                                             (§8.2, §8.3)
[ ] .venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/   -> 825 passed  (§6)
[ ] make test-core                         cargo test + clippy -D warnings + fmt clean  (§10)
[ ] .venv/bin/python -m pqbench smoke      smoke.db populated, 5 figures in figures/smoke/  (§12)
[ ] sweep --dry-run                        15,000 trials, estimate printed  (§13.1)
[ ] sweep                                  0 failures, every block verified ok  (§13.2)
[ ] runs.notes contains segmentation_guard=one_segment_per_skb/v1        (§8.3)
```

That last line is the one that separates a trustworthy dataset from run #1. Run #1 is **pre-fix**
and carries no `segmentation_guard` marker; a corrected re-run takes about three hours and is the
obvious next step.

---

### Related reading

| document | what it is for |
|---|---|
| `README.md` | the short operator's guide (and its Status block + documentation index); this document is its long form |
| `docs/HANDOFF.md` | project state, next actions and the fourteen gotchas — read it first if you are picking the project up cold |
| `docs/RESULTS-RUN-1.md` | run #1's verdicts re-derived from `results.db`; the authority for every number §13.5 quotes |
| `docs/SETUP-MACOS.md` | the companion for a Mac: what works natively (the Rust core does **not** compile there as shipped) and four ways to run the sweep elsewhere |
| `docs/SPEC.md` | what was asked for, including the §1.1 kernel gate and the environment rules |
| `docs/DESIGN.md` | every interface, column and contract, plus §13's decisions log (31 entries) |
| `docs/IMPLEMENTATION-NOTES.md` | every deviation from the design and every bug fixed, including all four in §16 |
| `docs/DEPENDENCIES.md` | the exact verified versions of every apt, Rust and Python dependency |
| `docs/research/netns-netem.md` | the namespace/netem research the self-test and the segmentation guard come from |
| `docs/RESEARCH-DIRECTION.md` | prior art, why a measurement study alone is not a contribution, and the HS-RTO / FLARE-minimal proposals |

### Summary of what this document could not verify

* The literal output of `wsl --version` / `wsl --status` / `wsl --list --verbose` on your Windows
  build, and the minimum Windows version for `wsl --install` (§1.2, §1.3).
* The entire custom-kernel fallback in §7.3, including the exact `.wslconfig` `kernel=` syntax —
  the stock Microsoft kernel 6.18.33.2 already had `sch_netem` as a module, so the fallback was
  never exercised here. Check Microsoft's `.wslconfig` documentation for the authoritative
  spelling.
* Ubuntu 22.04's deadsnakes route for Python 3.11 (§1.4) — never used on this machine.
* WSL2 memory tuning (§1.5) — never needed here.
* The Hyper-V clock mitigations in §15.2 — precautions, not observed incidents.
* A minimum Rust version below 1.98.1 (§4).
* **`check-env --full`'s step list and expected output above are read from the code and from
  `docs/IMPLEMENTATION-NOTES.md`, not transcribed from a live run** (§8.3). The gate *has* since been
  executed under root and it passed (1 MSS in both directions), but it left no log, so the printed
  output below is still reconstructed rather than captured. Re-run it with `tee`.
