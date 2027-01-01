# Progress log: large replication of devbox test 1 (health and counts only)

Pre-registration: `PREREG-DEVBOX-REALSERVER-REPLICATION.md` (PR #40, merged 2027-01-01 14:25:33Z). Run launched 14:25:58Z; 500 blocks of 20 planned; ETA about 17:20Z (cap 20:26Z).
This log deliberately contains **no outcome values** (no handshake or ServerHello times), only counts and health, so nothing here can steer a decision about the run. Results come in `RESULTS-DEVBOX-REALSERVER-REPLICATION.md`.

Columns: client connections logged, complete blocks, last block, by arm (base/ack_hold2), by condition (D/C), handshakes ok, client errors, drop-manipulation mismatches (D without exactly one steal or C with one); server records, server idle timeouts, devbox load; Tailscale path.

| time (UTC) | conns | complete blocks | last block | base/ack_hold2 | D/C | ok | errors | drop mismatch | server | path |
|---|---|---|---|---|---|---|---|---|---|---|
| 14:27Z 63 | 3 | 3 | 40/23 | 31/32 | 63 | - | 0 | 64 idle timeouts 0 load average: 6.20, 6.98, 6.90  | active; direct 104.41.139.243:41641 |
| 15:27Z 3486 | 174 | 174 | 1746/1740 | 1745/1741 | 3486 | - | 0 | 3487 idle timeouts 0 load average: 6.97, 6.76, 6.94  | active; direct 104.41.139.243:41641 |
| 15:40Z 4240 | 212 | 211 | 2120/2120 | 2120/2120 | 4240 | - | 0 | 4240 idle timeouts 0 load average: 10.04, 7.59, 7.13  | active; direct 104.41.139.243:41641 |
| 16:41Z 7667 | 383 | 383 | 3840/3827 | 3832/3835 | 7667 | - | 0 | 7668 idle timeouts 1 load average: 10.30, 7.89, 7.39  | active; direct 104.41.139.243:41641 |
| 17:22Z 10000 | 500 | 499 | 5000/5000 | 5000/5000 | 10000 | - | 0 | 10000 idle timeouts 3 load average: 5.64, 6.68, 7.25  | active; direct 104.41.139.243:41641 |
