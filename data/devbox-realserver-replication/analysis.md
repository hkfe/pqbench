# Real-server test of ack_hold2: frozen analysis output

Real Azure server (NixOS, kernel 6.12), over a Tailscale WireGuard tunnel via a DERP relay, MTU 1280; one client vantage point (home network, Ireland; Linux 7.0 VM).

Connections logged 10000; in complete blocks 10000 (500 blocks); server records 10000; joined 10000.

Status counts: valid 10000

## Manipulation checks

- M1 (server withheld on ack_hold2 drop trials): 2500/2500 = 100.0% (need >= 90 %): **PASS**
- M2 (base drop trials with an immediate partial ACK that reached the client): 2499/2500 = 100.0% (need >= 90 %): **PASS**

## Pre-registered hypotheses (fixed sequence H1 -> H2 -> H3, each at alpha 0.05)

| test | claim | estimate | bound | verdict |
|---|---|---|---|---|
| H1 | drop: median time-to-ServerHello ack_hold2 < base | -202.1 ms | one-sided 95 % upper -201.6 ms < 0 | **PASS** |
| H2 | ack_hold2 drop penalty <= 2 RTT + 50 ms | penalty 183.0 ms, 2 RTT 175.6 ms, excess 7.4 ms | one-sided 95 % upper 7.8 ms <= 50 | **PASS** |
| H3 | control: ack_hold2 within +-2 ms of base (TOST) | 0.11 ms | 90 % [-0.09, 0.32] inside (-2, 2) | **PASS** |

## Descriptives (valid trials)

| arm | cond | n | failures | median | p10 | p90 | partial ACK at client | partial ACK - RTT (median) | server withheld | TLP / RTO / none | tail resend (median, ms after head) | tail resend - 2 RTT (median) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| base | D | 2500 | 0 | 478.9 | 469.7 | 489.5 | 2499/2500 | 4.2 | 0/2500 | 2500 / 0 / 0 | 388.6 | 212.5 |
| base | C | 2500 | 0 | 93.7 | 90.2 | 99.0 | 1747/2500 | 3.3 | 0/2500 | 6 / 0 / 2494 | - | - |
| ack_hold2 | D | 2500 | 0 | 276.7 | 266.1 | 289.7 | 0/2500 | n/a | 2500/2500 | 2500 / 0 / 0 | 186.8 | 10.3 |
| ack_hold2 | C | 2500 | 0 | 93.8 | 89.9 | 99.5 | 0/2500 | n/a | 1790/2500 | 4 / 0 / 2496 | - | - |

Median RTT (SYN -> SYN-ACK at the client, all valid trials): 87.8 ms (p10 84.0, p90 93.1).
ClientHello record / first segment / server MSS combinations: [(1555, 1228, 1240)].
