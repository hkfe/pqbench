# PRELIMINARY: server-flight trailer (SIDE-PROPOSAL Tier 1 #2), netns lab

**Status: PRELIMINARY / exploratory. Not pre-registered. Lab only (Lima VM netns, netem). n = 58 measured per cell.**
Run 2027-01-01 18:18–18:21 UTC, commit 8d65c0b, workers 21 (control) and 22 (trailer) in parallel, pinned to CPUs 6 and 7.
At the same time the four variant-size workers were running on CPUs 1–4.

## Prototype (what was built)

This is the smallest change that tests the mechanism. It is **not a recovery arm**: there is no enum value, schema change or DB column.
- `pqbench-core/src/handshake/server.rs`: when the server's environment has `PQBENCH_SRV_TRAILER=1`, the server sets rustls
  `send_half_rtt_data = true` and drives the handshake with `drive_handshake_with_trailer`. That function does the same I/O,
  except that right after the first write round (the whole first flight, ServerHello..Finished) it queues **1 byte of
  0.5-RTT application data**. It writes that record (23 B on the wire) in a separate `write()`. The socket has TCP_NODELAY,
  so the record leaves as **its own segment behind the flight**, once per connection. With the variable unset the code path is the old one.
- The pcap check passed: the trailer is its own 23-byte PSH segment after the flight's last segment (`seq 3256:3279`). In srv_tail
  trials the client dupACKs it, and the server's RACK resends the stolen tail about 1 RTT later.
- The real-world equivalents are a server that sends HTTP/2 SETTINGS or an early stateless NewSessionTicket as 0.5-RTT data in
  its own segment, rather than coalesced into the flight as Go and picotls do (SIDE-PROPOSAL).

## Sweep

`srv-trailer/sweep-prelim-trailer.yaml`: hybrid (X25519MLKEM768, CH 1,749 B), rsa2048 depth 2, arm `base`, RTT 20/100, 0 %
loss, drop targets `none` and `srv_tail` (the server flight's last segment is stolen once). The same YAML ran twice in parallel:
plain (control) and with `PQBENCH_SRV_TRAILER=1` (`srv-trailer/run_trailer.sh`).
Analysis: `python -I scripts/analyse_prelim_lab.py control=control.db trailer=trailer.db`.

## Results (handshake_ns at the client; excess = cell median − same-file RTT 0 %-no-drop median)

| | RTT | drop | n | fail | median | p90 | excess median |
|---|---|---|---|---|---|---|---|
| control | 20 | none | 58 | 0 | 21 | 22 | 0 |
| control | 20 | srv_tail | 58 | 0 | 267 | 270 | **246** |
| trailer | 20 | none | 58 | 0 | 21 | 22 | 0 |
| trailer | 20 | srv_tail | 58 | 0 | 50 | 51 | **29** |
| control | 100 | none | 58 | 0 | 101 | 102 | 0 |
| control | 100 | srv_tail | 58 | 0 | 507 | 511 | **406** |
| trailer | 100 | none | 58 | 0 | 101 | 102 | 0 |
| trailer | 100 | srv_tail | 58 | 0 | 230 | 231 | **129** |

Full table: `srv-trailer/trailer-table.md`. Data: `srv-trailer/prelim-trailer-{control,on}.db.gz`.

- A lost server-flight tail costs **246 → 29 ms at RTT 20** and **406 → 129 ms at RTT 100**. The control reproduces
  the earlier measurement (246 / 406), and the trailer matches SIDE-PROPOSAL's derived estimate for the eager trailer (about 30 / 130).
- No cost was visible on loss-free handshakes (median 21 / 101 ms in both). There were 0 failures in 464 trailer-run trials, and the
  client (rustls) accepted the 0.5-RTT byte.
- The distributions are very tight (p90 − median ≤ 4 ms), as expected with deterministic forced drops.

## What this suggests

A server can remove most of its own flight-tail penalty alone, with one extra small segment and no client change. At
RTT 100 the trailer leaves about 1.3 RTT, against 4 RTT for the control.

## Limits, and what this does NOT show

- The control and trailer ran as **separate parallel sweeps** (no interleaving within a block), told apart by an environment
  variable that is **not recorded in the DB** (only in `runs.notes`). A proper test needs a real arm.
- Only a single forced tail loss was tested: no GE/natural loss, no case where the trailer is lost as well, no lazy trailer, no server TLP floor.
- It was tested only against the pqbench rustls client. Real browsers, middleboxes, HTTP stacks and 0.5-RTT policy
  (data sent before client authentication) were not tested. `server_flight_bytes` includes the 23 trailer bytes.
- One kex (hybrid), one certificate (rsa2048 depth 2), MTU 1500, Lima VM.

## What a proper version would take

A `srv_trailer` recovery arm (Rust and Python enums, a schema bump for the arm CHECK list, tests), a DB column for
`trailer_sent`, a lazy variant (send only if no client Finished by max(1.25·RTT, RTT+10 ms)), and a `srv_trailer_only` drop
target for the case where only the trailer is lost. Then run the PREREG I21 grid from SIDE-PROPOSAL.
