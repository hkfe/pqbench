# Real-server test of ack_hold2: frozen analysis output

Real Azure server (NixOS, kernel 6.12), over a Tailscale WireGuard tunnel via a DERP relay, MTU 1280; one client vantage point (home network, Ireland; Linux 7.0 VM).

Connections logged 800; in complete blocks 800 (40 blocks); server records 800; joined 800.

Status counts: valid 800

## Manipulation checks

- M1 (server withheld on ack_hold2 drop trials): 200/200 = 100.0% (need >= 90 %): **PASS**
- M2 (base drop trials with an immediate partial ACK that reached the client): 200/200 = 100.0% (need >= 90 %): **PASS**

## Pre-registered hypotheses (fixed sequence H1 -> H2 -> H3, each at alpha 0.05)

| test | claim | estimate | bound | verdict |
|---|---|---|---|---|
| H1 | drop: median time-to-ServerHello ack_hold2 < base | -204.3 ms | one-sided 95 % upper -202.7 ms < 0 | **PASS** |
| H2 | ack_hold2 drop penalty <= 2 RTT + 50 ms | penalty 182.1 ms, 2 RTT 176.8 ms, excess 5.3 ms | one-sided 95 % upper 6.5 ms <= 50 | **PASS** |
| H3 | control: ack_hold2 within +-2 ms of base (TOST) | 0.42 ms | 90 % [-0.15, 0.85] inside (-2, 2) | **PASS** |

## Descriptives (valid trials)

| arm | cond | n | failures | median | p10 | p90 | partial ACK at client | partial ACK - RTT (median) | server withheld | TLP / RTO / none | tail resend (median, ms after head) | tail resend - 2 RTT (median) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| base | D | 200 | 0 | 480.5 | 472.5 | 487.6 | 200/200 | 3.1 | 0/200 | 200 / 0 / 0 | 389.4 | 211.5 |
| base | C | 200 | 0 | 93.7 | 91.5 | 97.6 | 89/200 | 4.8 | 0/200 | 0 / 0 / 200 | - | - |
| ack_hold2 | D | 200 | 0 | 276.3 | 268.3 | 287.4 | 0/200 | n/a | 200/200 | 200 / 0 / 0 | 186.5 | 9.8 |
| ack_hold2 | C | 200 | 0 | 94.2 | 91.6 | 97.7 | 0/200 | n/a | 104/200 | 0 / 0 / 200 | - | - |

Median RTT (SYN -> SYN-ACK at the client, all valid trials): 88.4 ms (p10 84.9, p90 93.0).
ClientHello record / first segment / server MSS combinations: [(1555, 1228, 1240)].
