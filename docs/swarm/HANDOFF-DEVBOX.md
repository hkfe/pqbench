# Handoff: real-server tests on the H7 devbox (run from the Windows laptop)

For a new Claude Code session on the owner's Windows laptop. Read this, then `CLAUDE.md`, then the files named below. The owner has confirmed the devbox may be used for both tests below, including the long sweep.

## State of the project (2027-01-01)

- **Finding:** a 2-segment hybrid X25519MLKEM768 ClientHello that loses segment 2 gets a quick partial ACK from the server, and the Linux client's TLP then waits `2·SRTT + tcp_rto_min` (~250 ms at 20 ms RTT). Losing segment 1 costs ~1.25 RTT. Prior art: `PRIOR-ART-FINDING.md`; the mechanism was not found published.
- **Fix:** `ack_hold2`, a server tc/eBPF egress filter (`bpf/pqtc.bpf.c`, DESIGN §13.45) that withholds that one ACK only when the ClientHello head is fresh (`fresh_ms = 50`).
- **Evidence:**
  - `RESULTS-OVERNIGHT-FINAL.md`: P1–P3 pass, P4 fails (the original ack_hold).
  - `ACKHOLD-REGRESSION.md`: mechanism and repair.
  - `RESULTS-ACKHOLD2-CONFIRM.md`: H1 pass, H2 underpowered.
  - `RESULTS-DOUBLE-LOSS.md`: all 4 pre-registered hypotheses pass; the regression is fixed.
  - `REALNET-MEASUREMENT.md`: 96.8 % of the top-1,000 sites impose the penalty, median 252 ms.
- **Gap these tests close:** ack_hold2 has never run on a real server over a real path, and no population-mean benefit has ever been pre-registered and passed for ack_hold2.
- **Exhibition:** RDS, 6–9 January 2027. Finish test 1 first.

## Onboarding (the owner's steps, Windows PowerShell)

1. `tailscale status`: you should see `h7-devbox` (100.84.122.108). If it's logged out, the owner runs `tailscale up`.
2. `ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\h7-devbox" -C "agent-$env:COMPUTERNAME"`
3. `Get-Content "$env:USERPROFILE\.ssh\h7-devbox.pub"`: send the owner **only** that `ssh-ed25519 …` line. Wait for DEVBOX_USER.
4. Add a `Host h7-devbox` block to `~/.ssh/config`: HostName 100.84.122.108, User DEVBOX_USER, IdentityFile ~/.ssh/h7-devbox, IdentitiesOnly yes, ServerAliveInterval 30.
5. `ssh h7-devbox`, and accept the host key.
6. `whoami; hostname; sudo -n true && echo "sudo: yes" || echo "sudo: needs password or no"; df -h / | tail -1; nproc; free -h | head -2`: report this to the owner.

Hard limits, whatever else is allowed:
- never print, copy or send a private key;
- don't delete other users' files, containers or keys;
- run long jobs in `tmux` and stop them when done.

## Devbox setup

- Clone `https://github.com/hkfe/pqbench` into `~/pqbench`. Follow `docs/DEPENDENCIES.md`: Rust, clang/llvm, libbpf, bpftool, tcpdump, tshark, python3.11+ venv, iproute2, `make build-core`, `make bpf`, `pip install -e '.[test]'`.
- Check that the kernel is ≥ 6.6 (ack_hold2's BPF was tested on 7.0; the prog-test is in `tests/`). Run `pqbench check-env --full --timer-keeper on`.
- The sweep CLI's sudo re-exec needs a TTY; inside tmux the plain `sudo` form works.

## Test 1: ack_hold2 on a real server over a real path (priority)

**The client must be Linux.** The penalty is a Linux/Android client behaviour; a Windows client uses a different TCP stack and would not show it. Use one of:
- WSL2 on the laptop, with `networkingMode=mirrored` in `.wslconfig` if possible, so the path isn't double-NATed (see `docs/SETUP-WSL.md`);
- another Linux machine.

Verify that the ClientHello leaves as 2 segments with GSO/TSO off, as in `scripts/realnet/README.md`.

**Path:** the devbox's public IP if a port can be reached; otherwise the Tailscale IP. If Tailscale, label every result "over a WireGuard tunnel (Tailscale MTU 1280)". The smaller MTU changes the segment boundaries, so confirm that the ClientHello is still 2 segments and that segment 2 is the one dropped.

**Method:**
- Server on the devbox: `pqbench-core server` (rustls, hybrid, rsa2048 depth 2 certs from `fixtures/certs`), on one port, with the tc program attached to the devbox's real egress interface.
- Arms: `base` and `ack_hold2`, alternating by block.
- Client: reuse `scripts/realnet/rn_drop.bpf.c` to drop its own ClientHello tail once per connection, plus controls.
- n ≈ 200 per arm per condition, politely paced.
- Pre-register before running: yaml/md header, a frozen analysis script, and a PR merged first.
- Hypotheses:
  - **H1:** drop-case time to ServerHello, ack_hold2 < base (median, one-sided).
  - **H2:** the ack_hold2 drop-case penalty is ≤ 2·RTT + 50 ms.
  - **H3:** on controls, ack_hold2 is within ±1 ms of base (TOST).
- Report the RTT, the pcaps of 2–3 example timelines, and the partial-ACK timing seen at the client.

## Test 2: big natural-loss sweep in netns on the devbox (32 cores)

Pre-register a population test for ack_hold2, mirroring `PREREG-OVERNIGHT.md` P4 (mean excess over ALL trials, failures imputed at the timeout, stratified bootstrap).
- Arms: base, ack_hold2, rto_low, tlp_floor_cs.
- Cells: RTT 20/100 × GE burst-2 2 %/5 %, with waves.
- Size it from the overnight variance so P4 has ~80 % power for a 10 ms difference.
- The netns harness is single-host, so shard across cores only if `pqbench` supports parallel namespaces safely. Otherwise run it serially and just use the time.
- Stop rule: SIGTERM on the python PID, with an anchored pattern (SIGINT did not stop earlier sweeps promptly).

## Reporting

Write `docs/swarm/RESULTS-DEVBOX-REALSERVER.md` and `RESULTS-DEVBOX-POPULATION.md`: verdicts exactly as pre-registered, data as `.db.gz` in `data/`, then PR and merge. Commit trailer:
```
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
```
When done, shut the long jobs down and tell the owner the box can be released.
