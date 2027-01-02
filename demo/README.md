# pqbench live demo: post-quantum chat

A small chat app for the exhibition stand. Two Macs chat through a Linux server, and every message
shows **how long it took to open a secure connection**. Visitors can switch between three kinds of
connection and press **"Simulate a lost packet"** to see the problem and the fix.

![The demo page](docs/screenshot-online.png)

*Above: a real run from a Mac's Linux VM to the test server (round trip about 88 ms), 25 connections
per row. With the simulated loss, post-quantum takes **+382 ms**; with ack_hold2 the same loss costs
**+181 ms**; classical is not affected (+0 ms).*

---

## Part 1: on the day (start here)

### Online (two Macs, with internet)

1. On **each** Mac, open **Terminal** and type (use the server address you were given):

   ```
   cd ~/pqbench
   demo/mac/start-demo.sh 20.123.45.67 --name "Ana"
   ```

   The browser opens at **http://localhost:8480**. After the first time, `demo/mac/start-demo.sh` on its
   own reuses the last server.
2. At the top right the page should say **"connected to ..."**. Type a message and press Enter: it
   appears on both Macs.
3. **Before visitors arrive**, check everything works (about 2 minutes):

   ```
   demo/mac/selftest.sh
   ```

   All four lines should say `[ok]`. Then press **"Clear measurements"** on the page.

### Offline backup (one Mac, no internet at all)

If the Wi-Fi fails or blocks the connection:

```
cd ~/pqbench
demo/mac/start-demo.sh --offline
```

Everything (the server too) then runs inside the Mac's Linux VM, with a simulated 60 ms round trip.
The page is the same; the chat just has one laptop in it. Go back online with
`demo/mac/start-demo.sh <server-address>`.

### Stopping

```
demo/mac/stop-demo.sh
```

### What to show a visitor (about a minute)

1. Pick **Post-quantum**. Send a message: connecting takes a couple of round trips (the big number).
2. Tick **"Simulate a lost packet"** and send again: the number jumps by about **2 round trips +
   200 ms**. Say clearly: *"we drop this packet on purpose, so the demo works every time"*.
3. Pick **Classical** and send (drop still on): fast. Its hello is one packet, so there is nothing to
   lose in this test. But it is not safe against quantum computers.
4. Pick **Post-quantum + ack_hold2** and send: the loss now costs only about **2 round trips**.
5. Press **"Auto-test: 5 connections of each kind"** to fill the chart and the table.
6. Untick **"Reconnect for every message"** and send twice: the second message says *reused
   connection, 0 ms*. The delay only happens when an app connects or reconnects.

The explainer panel at the bottom of the page says all this for visitors reading on their own.

### If something goes wrong

| What you see | What to do |
|---|---|
| `Lima is not installed` / `no VM called ...` | Run the one-time setup (Part 2) |
| Page says **"server unreachable"** | Check the Mac's internet. Venue Wi-Fi may block ports 18444-18446: try a phone hotspot, or use the offline mode |
| The browser says it cannot connect to localhost:8480 | Run `demo/mac/start-demo.sh` again |
| A red *"simulation did not fire"* warning | Run `demo/mac/start-demo.sh` again; if it stays, use the offline mode |
| Numbers look strange | `demo/mac/selftest.sh`, then "Clear measurements" |
| Anything else | `demo/mac/start-demo.sh --offline` always works without a network |

---

## Part 2: one-time setup

### Each Mac (about 10 minutes, needs internet)

1. Install Homebrew if the Mac does not have it: follow https://brew.sh.
2. Put the `pqbench` folder **inside your home folder** (e.g. `~/pqbench`):
   `git clone https://github.com/hkfe/pqbench.git ~/pqbench` (or copy the folder from the other Mac).
3. In Terminal:

   ```
   cd ~/pqbench
   demo/mac/setup-mac.sh
   ```

   This installs Lima and creates a small Linux VM called `pqdemo` (Ubuntu 26.04, 2 CPUs, 3 GB of
   memory, 15 GB of disk) from `demo/lima/pqdemo.yaml`. On the Mac that already has the project's
   `pqbench` VM, the demo uses that VM instead (it has the same tools). To force a VM, set
   `PQDEMO_VM=<name>` before the commands.
4. Try the offline mode once: `demo/mac/start-demo.sh --offline`, then `demo/mac/selftest.sh`.

### The server: a small Azure VM (about 20 minutes)

A tiny VM is enough (it relays a few chat messages). The 32-core devbox is only for development.

1. Create the VM, e.g. with the Azure CLI (or the same choices in the portal):

   ```
   az group create -n pqdemo -l northeurope
   az vm create -g pqdemo -n pqdemo --image Canonical:ubuntu-24_04-lts:server:latest \
       --size Standard_B2ats_v2 --admin-username azureuser --generate-ssh-keys --public-ip-sku Standard
   az vm open-port -g pqdemo -n pqdemo --port 18444-18446 --priority 900
   ```

   - **Region North Europe (Dublin)** gives a short round trip from the RDS. The demo works at any
     round trip: the extra wait is always about 2 round trips + 200 ms, and ack_hold2 removes the
     200 ms part.
   - Ubuntu **26.04** images work too, and set up faster (no Nix needed).
   - The kernel must be **6.6 or newer** (24.04 on Azure ships 6.8; 26.04 ships 7.0).
2. Log in and install the demo server:

   ```
   ssh azureuser@<public-ip>
   git clone https://github.com/hkfe/pqbench.git && cd pqbench
   sudo demo/server/deploy-ubuntu.sh
   ```

   The script installs what is needed and creates the `pqdemo` systemd service, which starts at every
   boot. On Ubuntu 24.04 it installs Nix, because 24.04's OpenSSL 3.0 has no post-quantum key
   exchange.
3. From a Mac: `demo/mac/start-demo.sh <public-ip>` and `demo/mac/selftest.sh`.
4. After the exhibition, delete the VM so it stops costing money: `az group delete -n pqdemo`.

Server commands (on the server): `sudo systemctl stop pqdemo`, `sudo systemctl start pqdemo`,
`demo/server/server.sh status`, `demo/server/server.sh log`.

---

## Part 3: how it works (for judges and developers)

```
 Mac (browser) --localhost:8480--> Linux VM on the Mac            Linux server
                                   pqdemo_client.py  --TLS 1.3-->  pqdemo_server.py
                                   rn_drop (the deliberate drop)   18444 classical   (X25519)
                                                                   18445 PQ baseline (X25519MLKEM768)
                                                                   18446 PQ + ack_hold2 (same + tc/eBPF)
```

- **Why the client is Linux.** After a loss, Linux's tail-loss probe waits 2·SRTT, plus about
  200 ms (`tcp_rto_min`) when only one segment is outstanding. The server's immediate ACK of the
  first ClientHello segment leaves exactly one outstanding. macOS and Windows clients do not show this
  penalty (`docs/swarm/REALNET-MEASUREMENT.md`). Android runs Linux's TCP.
- **Server** (`server/pqdemo_server.py`): Python's ssl module on OpenSSL >= 3.5. Three listeners are
  up at once; messages are relayed to every client on every port. The classical port only accepts
  X25519; the PQ ports only X25519MLKEM768.
- **ack_hold2** (`bpf/pqtc.bpf.c`, attached with `scripts/realserver/rs_tc.py`'s helpers) withholds
  the server's partial ACK of the ClientHello head, once per connection. The client then keeps two
  segments outstanding and probes after about 2·SRTT. It is attached to port 18446 only.
- **The deliberate drop** (`scripts/realnet/rn_drop.bpf.c`) runs on the VM's egress. It steals the
  first transmission of the ClientHello's 2nd segment on exactly one connection: the one whose source
  port the client configured just before connecting. A classical ClientHello (about 0.3 kB) is one
  segment, so nothing is dropped. The PQ ClientHello is about 1.5 kB (OpenSSL's default key shares,
  X25519MLKEM768 + X25519), which is 2 segments.
- **Timing.** The numbers are not browser timers. The VM client times TCP connect (SYN to SYN-ACK)
  and the TLS handshake, from just before the call that writes the ClientHello until the handshake
  completes, with `perf_counter_ns` around non-blocking `SSL_do_handshake` calls. The number of
  ClientHello segments is the send-queue bytes after the first call (SIOCOUTQ), divided by the TCP
  MSS. Checked against a packet capture: connect 88.8 ms (pcap 88.4), handshake 478.6 ms (pcap:
  476.2 ms from the ClientHello head to the server's flight, plus 1.9 ms until the client's
  Finished).
- **Each message is a cold start**: a new source port, and the kernel's cached metrics for the server
  are deleted (`ip tcp_metrics delete`), as in the real-server test.
- **Offline mode** (`offline/offline.sh`): the server runs in a network namespace `pqdemo<ID>` behind
  a veth pair, with netem adding half the RTT in each direction. The client stays in the VM's main
  namespace. `--worker-id N` gives separate names (`pqdemo<N>`, `pqd<N>h/s`, `10.77.<N>.0/24`).

### Sharing an interface with other experiments

The demo's tc filters may sit next to other experiments' filters on the same interface (test 1 on
the devbox's tailscale0, realnet's rn_drop on the VM's lima0). With direct-action tc filters, a
`TC_ACT_OK` from the first filter ends the chain, so a second filter would never see a packet.

The demo therefore uses pass-through builds of the two programs (`bpf/*_passthru.bpf.c`). These are
the original sources, included unchanged, with `TC_ACT_OK` redefined as `TC_ACT_UNSPEC` ("not mine:
next filter"). They are attached at a lower preference (they run first):
- server: pref 4901;
- client: pref 4903.

Verified: an original rn_drop at pref 4917 still dropped its packet behind the demo's filter.

Each instance also has:
- its own bpffs pins (`/sys/fs/bpf/pqdemo_*`);
- a watchdog or pre-connection check that re-attaches its filter if someone removes the clsact qdisc.

On exit it removes only its own filters. It deletes the clsact qdisc only if it created it and no
other filter is left.

The client also sets `gso_max_segs 1` on its interface, so each skb is one segment at the tc hook;
the stack hands tc multi-segment skbs even with GSO "off". It restores the old value on exit, unless
another drop filter is still attached.

### Verified results (2027-01-01)

Medians of connect + handshake, in ms (raw data in `docs/verify-*.jsonl`; 22 connections per cell):

| setup | classical | classical + drop | PQ | PQ + drop | PQ + ack_hold2 | PQ + ack_hold2 + drop |
|---|---|---|---|---|---|---|
| Devbox over Tailscale (RTT ~88 ms), client in the Mac's Lima VM | 180 | 180 (+0) | 183 | 565 (**+382**) | 182 | 361 (**+180**) |
| Offline netns in the VM (netem 60 ms; measured RTT ~66 ms) | 139 | 142 (+3) | 140 | 488 (**+347**) | 141 | 276 (**+135**) |

Expected: PQ + drop ≈ +2·RTT + 200 ms, and PQ + ack_hold2 + drop ≈ +2·RTT. Every drop connection did
drop exactly one segment (22/22 per cell) and was recovered by one retransmission (the tail-loss
probe). The server withheld the partial ACK on the ack_hold2 port (its counter is returned to the
client with every message).

![Offline mode](docs/screenshot-offline.png)

### Running the server on the devbox (development only)

```
ssh h7-devbox
cd ~/work/adam/demo/pqbench
demo/server/server.sh start --iface tailscale0 --bind 100.84.122.108 --cpus 0-3
demo/server/server.sh status
demo/server/server.sh stop        # also detaches the ack_hold2 filter (pref 4901)
```

On NixOS the tools come from `demo/server/shell.nix` (nothing is installed system-wide). The
tailnet ACL allows the Mac (100.75.27.27) to reach ports 18443-18446. 18443 belongs to test 1, so
the demo uses 18444-18446. Then on the Mac: `demo/mac/start-demo.sh 100.84.122.108`.

### Honest limits

- **The loss is simulated**, one chosen segment per connection, so the demo is reliable. It shows the
  cost of one loss event, not how often losses happen. The population numbers are in
  `docs/swarm/RESULTS-DEVBOX-REALSERVER.md` and `docs/swarm/REALNET-MEASUREMENT.md`.
- **The demo fixes the client**: a Linux VM with OpenSSL 3.5's default ClientHello. Browsers and
  apps send other ClientHellos (usually bigger, so also two segments).
- **The server is a demo relay**, not a production server.
- **ack_hold2 is attached to one port** so that the three modes can be compared side by side.
- **Venue networks** may block ports 18444-18446. Keep the offline mode ready.
- **The Ubuntu deploy script has not yet been run on a real Azure VM.** Its Ubuntu 26.04 path
  (system packages) was tested in a 26.04 VM; the 24.04 path (Nix) was not. Run
  `demo/mac/selftest.sh` against the Azure VM well before the exhibition.
- **Trust on first use.** The demo CA is generated on the server, and its private key never leaves
  it. The client fetches the CA certificate once, over the first connection, and then verifies every
  connection against it. Pass `--ca` to `client/pqdemo_client.py` for a CA copied by hand.

### Files

| file | what it is |
|---|---|
| `mac/setup-mac.sh`, `mac/start-demo.sh`, `mac/stop-demo.sh`, `mac/selftest.sh` | the scripts the student runs on a Mac |
| `lima/pqdemo.yaml` | the Lima VM (Ubuntu 26.04, vzNAT, port 8480 forwarded) |
| `client/pqdemo_client.py`, `client/static/` | the VM client backend and the web page (plain HTML/JS) |
| `client/client.sh`, `client/selftest.py` | start/stop in the VM; the self-test |
| `server/pqdemo_server.py`, `server/server.sh` | the relay server; start/stop/status (NixOS or Ubuntu) |
| `server/deploy-ubuntu.sh`, `server/shell.nix`, `server/make-certs.sh` | Ubuntu setup plus systemd unit; Nix tools; the demo CA |
| `offline/offline.sh` | offline backup mode (network namespace plus netem) |
| `common/tlsgroups.py` | per-connection TLS group choice and the negotiated-group name (ctypes on Python's own OpenSSL) |
| `bpf/*_passthru.bpf.c` | pass-through builds of `bpf/pqtc.bpf.c` and `scripts/realnet/rn_drop.bpf.c` |
